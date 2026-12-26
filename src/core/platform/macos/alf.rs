//! 앱 방화벽(`socketfilterfw`)

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;

use super::root::{self, WATCH};
use super::{app_of, tool};
use crate::core::error::Result;
use crate::core::model::{
    App, AppState, Change, Check, CheckState, Listener, Section, State, app_name, same_path,
};
use crate::core::protect::{Item, found_error};

const TOOL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

/// 시험에서는 이 부분만 가짜 도구로 바꾼다.
const PATHS: &str = r#"FW=/usr/libexec/ApplicationFirewall/socketfilterfw
LSOF=/usr/sbin/lsof
"#;

/// 인자: 할 일, 값, 권한을 얻은 뒤 다시 볼 보호 포트(없으면 빈 글).
/// 전체를 끄면 모두 차단과 은신 모드도 꺼져, `switches`는 전체부터 맞춘다.
const SET: &str = r#"
op=$1 value=$2; shift 2
if [ "$op" = blocked ]; then
  i=0
  for port in "$@"; do
    if [ -n "$port" ]; then while IFS= read -r p; do
      if [ -n "$p" ]; then
        if inside "$p" "$value" || inside "$value" "$p"; then found $i; fi
      fi
    done <<END
$(holders "$port")
END
    fi
    i=$((i + 1))
  done
fi
case $op in
  --setglobalstate|--setblockall|--setstealthmode) "$FW" "$op" "$value" ;;
  switches)
    set -- $value
    "$FW" --setglobalstate $1 || exit 1
    if [ $1 = on ]; then "$FW" --setblockall $2 || exit 1; fi
    "$FW" --setstealthmode $3 ;;
  allowed) "$FW" --add "$value" && "$FW" --unblockapp "$value" ;;
  blocked) "$FW" --add "$value" && "$FW" --blockapp "$value" ;;
  unlisted) "$FW" --remove "$value" ;;
  *) exit 1 ;;
esac"#;

/// 읽지 못한 값은 `None`이며 추측하지 않는다.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub struct AppFirewall {
    #[serde(rename = "state", serialize_with = "on_off")]
    pub enabled: Option<bool>,
    pub block_all: Option<bool>,
    pub stealth: Option<bool>,
}

pub fn on_off<S: serde::Serializer>(
    value: &Option<bool>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(match value {
        Some(true) => "on",
        Some(false) => "off",
        None => "not_checked",
    })
}

impl AppFirewall {
    pub fn read() -> Self {
        Self {
            enabled: parse_enabled(&tool(TOOL, &["--getglobalstate"])),
            block_all: parse_block_all(&tool(TOOL, &["--getblockall"])),
            stealth: parse_stealth(&tool(TOOL, &["--getstealthmode"])),
        }
    }
}

fn parse_enabled(text: &str) -> Option<bool> {
    let (_, state) = text.split_once("(State = ")?;
    match state.split_once(')')?.0 {
        "0" => Some(false),
        "1" | "2" => Some(true),
        _ => None,
    }
}

fn parse_block_all(text: &str) -> Option<bool> {
    if text.contains("block all state set to disabled") || text.contains("Block all DISABLED") {
        Some(false)
    } else if text.contains("all non-essential incoming connections") {
        Some(true)
    } else {
        None
    }
}

fn parse_stealth(text: &str) -> Option<bool> {
    match text.trim().trim_end_matches('.') {
        "Firewall stealth mode is on" | "Stealth mode enabled" => Some(true),
        "Firewall stealth mode is off" | "Stealth mode disabled" => Some(false),
        _ => None,
    }
}

/// 앱 방화벽 목록. 목록에 없는 앱도 `--getappblocked`는 「허용」으로 답해, 목록에 있는지를 먼저 본다.
pub struct Listed<A> {
    apps: Option<Vec<App>>,
    ask: A,
    /// 앱마다 도구를 불러야 해서 한 번 물은 것은 다시 묻지 않는다.
    asked: RefCell<HashMap<String, AppState>>,
}

pub fn listed() -> Listed<impl Fn(&str) -> AppState> {
    Listed::new(&tool(TOOL, &["--listapps"]), |path| {
        parse_app_state(&tool(TOOL, &["--getappblocked", path]))
    })
}

impl<A: Fn(&str) -> AppState> Listed<A> {
    fn new(list: &str, ask: A) -> Self {
        Self {
            apps: parse_apps(list),
            ask,
            asked: RefCell::default(),
        }
    }

    fn ask(&self, path: &str) -> AppState {
        let mut asked = self.asked.borrow_mut();
        *asked.entry(path.into()).or_insert_with(|| (self.ask)(path))
    }

    fn entry(&self, path: &str) -> Option<&App> {
        let apps = self.apps.as_ref()?;
        apps.iter()
            .find(|a| a.path.as_deref().is_some_and(|p| same_path(p, path)))
    }

    pub fn state(&self, path: &str) -> AppState {
        let Some(apps) = &self.apps else {
            return AppState::NotChecked;
        };
        if let Some(app) = self.entry(path)
            && app.state != AppState::NotChecked
        {
            return app.state;
        }
        // 판에 따라 경로 없이 이름만 나온다.
        let named = |a: &App| a.path.is_none() && same_path(&a.name, app_name(path));
        match self.ask(path) {
            state if self.entry(path).is_some() || apps.iter().any(named) => state,
            AppState::Blocked => AppState::Blocked,
            _ => AppState::Unlisted,
        }
    }

    /// 실행 파일과 그것을 감싼 `.app`을 함께 본다. 하나라도 막혔으면 막힌 것이다.
    /// 막혔으면 실제로 막힌 경로를 낸다. 다른 쪽을 허용해도 풀리지 않는다.
    fn program<'a>(&self, program: &'a str) -> (AppState, &'a str) {
        let app = app_of(program);
        let (own, around) = (self.state(program), self.state(app));
        match (own, around) {
            (AppState::Blocked, _) => (AppState::Blocked, program),
            (_, AppState::Blocked) => (AppState::Blocked, app),
            (AppState::Allowed, _) | (_, AppState::Allowed) => (AppState::Allowed, app),
            _ => (around, app),
        }
    }

    pub fn allows(&self, program: &str) -> bool {
        self.program(program).0 == AppState::Allowed
    }

    /// `.app`과 그 주 실행 파일은 한쪽만 목록에 오르고, 다른 쪽으로 바꾸면 조용히 무시된다.
    /// 이미 오른 쪽이 있으면 그 경로를 낸다.
    pub fn target(&self, path: String, main: impl Fn(&str) -> Option<String>) -> String {
        if self.entry(&path).is_some() {
            return path;
        }
        let app = app_of(&path);
        let other = match main(app) {
            Some(program) if app == path => Some(program),
            Some(program) if same_path(&program, &path) => Some(app.into()),
            _ => None,
        };
        other
            .filter(|other| self.entry(other).is_some())
            .unwrap_or(path)
    }
}

/// `.app`의 주 실행 파일
pub fn main_program(app: &str) -> Option<String> {
    let info = format!("{app}/Contents/Info.plist");
    if !Path::new(&info).exists() {
        return None;
    }
    let args = ["-extract", "CFBundleExecutable", "raw", &info];
    let name = tool("/usr/bin/plutil", &args);
    Some(format!("{app}/Contents/MacOS/{}", name.trim()))
}

fn parse_app_state(text: &str) -> AppState {
    let text = text.trim().trim_end_matches('.');
    if text.ends_with("not part of the firewall") {
        AppState::Unlisted
    } else if text.ends_with("is blocked") {
        AppState::Blocked
    } else if text.ends_with("is permitted") {
        AppState::Allowed
    } else {
        AppState::NotChecked
    }
}

pub fn check<A: Fn(&str) -> AppState>(
    listeners: &[&Listener],
    firewall: &AppFirewall,
    listed: &Listed<A>,
) -> Check {
    let new = |state, reason| Check::new("app_firewall", state, reason);
    match (firewall.enabled, firewall.block_all) {
        (Some(false), _) => return new(CheckState::Ok, Some("firewall_off")),
        (None, _) | (_, None) => return new(CheckState::NotChecked, Some("unknown_output")),
        (_, Some(true)) => return new(CheckState::Blocked, Some("block_all")),
        _ => {}
    }
    let programs: Vec<&str> = listeners
        .iter()
        .filter_map(|l| l.program.as_deref())
        .collect();
    if programs.is_empty() {
        return new(CheckState::NotChecked, Some("unknown_program"));
    }
    let states: Vec<_> = programs.iter().map(|p| listed.program(p)).collect();
    let find = |wanted| states.iter().find(|(s, _)| *s == wanted);
    let (program, state, reason) = if let Some((_, p)) = find(AppState::Blocked) {
        (p, CheckState::Blocked, None)
    } else if let Some((_, p)) = find(AppState::Unlisted) {
        // 목록에 없는 앱은 서명과 설정에 따라 달라져 단정하지 않는다.
        (p, CheckState::NotChecked, Some("not_registered"))
    } else if let Some((_, p)) = find(AppState::NotChecked) {
        (p, CheckState::NotChecked, Some("unknown_output"))
    } else {
        (&states[0].1, CheckState::Ok, None)
    };
    new(state, reason).program(Some(program.to_string()))
}

pub fn apps<A: Fn(&str) -> AppState>(listed: &Listed<A>) -> Section<App> {
    let Some(apps) = &listed.apps else {
        return Section::new(vec![], Some("unknown_output"));
    };
    let mut apps = apps.clone();
    for app in &mut apps {
        if let Some(path) = &app.path {
            app.state = listed.state(path);
        }
    }
    let unknown = apps.iter().any(|a| a.state == AppState::NotChecked);
    Section::new(apps, unknown.then_some("unknown_output"))
}

/// `번호 : 경로나 이름` 줄 다음에 허용·차단 줄이 온다. 판에 따라 경로 없이 이름만 나온다.
fn parse_apps(text: &str) -> Option<Vec<App>> {
    let mut apps: Vec<App> = Vec::new();
    let mut known = false;
    for line in text.lines().map(str::trim) {
        if line.to_lowercase().contains("total number of apps") {
            known = true;
        } else if line.contains("Allow incoming connections") {
            apps.last_mut()?.state = AppState::Allowed;
        } else if line.contains("Block incoming connections") {
            apps.last_mut()?.state = AppState::Blocked;
        } else if let Some((number, entry)) = line.split_once(':')
            && number.trim().parse::<u32>().is_ok()
        {
            let entry = entry.split(" (state:").next().unwrap_or(entry).trim();
            apps.push(App {
                name: app_name(entry).into(),
                path: entry.starts_with('/').then(|| entry.into()),
                state: AppState::NotChecked,
                limited: None,
            });
        }
    }
    known.then_some(apps)
}

/// `watch`는 사람에게 보이지 않은 보호 대상. 권한을 얻은 뒤 막히는 것이 보이면 바꾸지 않는다.
pub fn set(change: &Change, to: &State, prompt: &str, watch: &[Item]) -> Result<()> {
    let on = |enabled: &bool| if *enabled { "on" } else { "off" };
    let (what, value) = match (change, to) {
        (Change::FirewallSet { .. }, State::Toggle { enabled }) => {
            ("--setglobalstate", on(enabled).into())
        }
        (Change::BlockAllSet { .. }, State::Toggle { enabled }) => {
            ("--setblockall", on(enabled).into())
        }
        (Change::StealthSet { .. }, State::Toggle { enabled }) => {
            ("--setstealthmode", on(enabled).into())
        }
        (
            _,
            State::Switches {
                enabled,
                block_all,
                stealth,
            },
        ) => ("switches", [enabled, block_all, stealth].map(on).join(" ")),
        (Change::AppAllow { path } | Change::AppBlock { path }, State::App { app, .. }) => (
            match app {
                AppState::Allowed => "allowed",
                AppState::Blocked => "blocked",
                AppState::Unlisted | AppState::NotChecked => "unlisted",
            },
            path.clone(),
        ),
        _ => return Err(super::unreadable()),
    };
    let ports = watch.iter().map(|item| match item {
        Item::Port { port, .. } => port.to_string(),
        Item::App { .. } => String::new(),
    });
    let args: Vec<String> = [what.into(), value].into_iter().chain(ports).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = root::run(prompt, &[PATHS, WATCH, SET].concat(), &args, "")?;
    if let Some(item) = out.found(watch) {
        return Err(found_error(item));
    }
    out.ok("set_failed", "앱 방화벽을 바꾸지 못했습니다.")
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_known_outputs_only() {
        assert_eq!(
            parse_enabled("Firewall is enabled. (State = 1) \n"),
            Some(true)
        );
        assert_eq!(
            parse_enabled("Firewall is disabled. (State = 0)\n"),
            Some(false)
        );
        assert_eq!(parse_enabled("새 출력"), None);
        assert_eq!(
            parse_block_all("Firewall has block all state set to disabled.\n"),
            Some(false)
        );
        assert_eq!(
            parse_block_all("Firewall is set to block all non-essential incoming connections \n"),
            Some(true)
        );
        assert_eq!(
            parse_block_all("Firewall has unknown block all state"),
            None
        );
        assert_eq!(parse_stealth("Firewall stealth mode is on\n"), Some(true));
        assert_eq!(parse_stealth("Stealth mode disabled \n"), Some(false));
    }

    #[test]
    fn app_path_does_not_change_the_answer() {
        let state = |text| parse_app_state(text);
        assert_eq!(
            state("Incoming connection to /opt/is blocked/example-api is permitted.\n"),
            AppState::Allowed
        );
        assert_eq!(
            state("Incoming connection to the application is blocked \n"),
            AppState::Blocked
        );
        assert_eq!(
            state("The application is not part of the firewall \n"),
            AppState::Unlisted
        );
        assert_eq!(state(""), AppState::NotChecked);
    }

    #[test]
    fn reads_apps_with_and_without_paths() {
        let apps = parse_apps(
            "Total number of apps = 2 \n1 : /Applications/예시서버.app \n\
             \t ( Block incoming connections )\n\n2 : example-api (state: 4)\n",
        )
        .unwrap();
        assert_eq!(apps[0].name, "예시서버.app");
        assert_eq!(apps[0].state, AppState::Blocked);
        assert_eq!(
            (apps[1].name.as_str(), &apps[1].path),
            ("example-api", &None)
        );
        assert_eq!(apps[1].state, AppState::NotChecked);
        assert!(parse_apps("새 출력").is_none());
    }

    const LIST: &str = "Total number of apps = 4 \n\
        1 : /Applications/예시서버.app \n ( Allow incoming connections )\n\
        2 : /Applications/예시서버.app/Contents/MacOS/helper \n ( Block incoming connections )\n\
        3 : /Applications/예시원격.app/Contents/MacOS/remote \n ( Block incoming connections )\n\
        4 : example-api (state: 4)\n";

    /// macOS는 목록에 없는 앱에도 허용이라고 답한다.
    fn listed(list: &str) -> Listed<fn(&str) -> AppState> {
        Listed::new(list, |_| AppState::Allowed)
    }

    #[test]
    fn an_app_outside_the_list_is_not_allowed() {
        let apps = listed(LIST);
        assert_eq!(apps.state("/Applications/예시서버.app"), AppState::Allowed);
        assert_eq!(apps.state("/opt/example/none"), AppState::Unlisted);
        assert_eq!(apps.state("/opt/example-api"), AppState::Allowed);
        assert!(!apps.allows("/opt/example/none"));
        assert_eq!(listed("새 출력").state("/opt/a"), AppState::NotChecked);
    }

    #[test]
    fn diagnosis_points_at_the_blocked_path() {
        let helper = "/Applications/예시서버.app/Contents/MacOS/helper";
        let listener = Listener {
            port: 8080,
            protocol: crate::core::model::Proto::Tcp,
            address: "*".into(),
            local_only: false,
            program: Some(helper.into()),
        };
        let on = AppFirewall {
            enabled: Some(true),
            block_all: Some(false),
            stealth: Some(false),
        };
        let check = check(&[&listener], &on, &listed(LIST));
        assert_eq!(check.state, CheckState::Blocked);
        assert_eq!(check.program.as_deref(), Some(helper));
    }

    #[test]
    fn a_change_goes_to_the_name_already_listed() {
        let main = |app: &str| {
            let name = if app.ends_with("서버.app") {
                "server"
            } else {
                "remote"
            };
            Some(format!("{app}/Contents/MacOS/{name}"))
        };
        let target = |path: &str| listed(LIST).target(path.into(), main);
        let server = "/Applications/예시서버.app";
        let remote = "/Applications/예시원격.app/Contents/MacOS/remote";
        assert_eq!(target(&format!("{server}/Contents/MacOS/server")), server);
        assert_eq!(target("/Applications/예시원격.app"), remote);
        // 보조 실행 파일은 따로 오른다.
        let other = "/Applications/예시서버.app/Contents/MacOS/other";
        assert_eq!(target(other), other);
        assert_eq!(target("/Applications/없음.app"), "/Applications/없음.app");
    }

    /// 가짜 도구로 스크립트를 돌린다. 무엇을 불렀는지와 종료 코드를 낸다.
    fn run(args: &[&str]) -> (String, Option<i32>) {
        let paths = r#"FW=fw; fw() { echo "$@"; }
LSOF=lsof; lsof() { case "$*" in *:7000*) echo 7 ;; *"-p 7 "*) printf 'p7\nftxt\nn/A/예시.app/run\nn/lib\n' ;; esac; }
"#;
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &[paths, WATCH, SET].concat(), "test"])
            .args(args)
            .output()
            .unwrap();
        (String::from_utf8(out.stdout).unwrap(), out.status.code())
    }

    #[test]
    fn a_hidden_protected_port_stops_the_block() {
        let (text, code) = run(&["blocked", "/A/예시.app", "", "22", "7000"]);
        assert_eq!((text.as_str(), code), ("@@protected 2\n", Some(6)));
        assert_eq!(run(&["blocked", "/A/예", "7000"]).1, Some(0));
        assert_eq!(run(&["allowed", "/A/예시.app", "7000"]).1, Some(0));
    }

    #[test]
    fn switches_come_back_together() {
        let (text, _) = run(&["switches", "off off on"]);
        assert_eq!(text, "--setglobalstate off\n--setstealthmode on\n");
        let (text, _) = run(&["switches", "on on off"]);
        let all = "--setglobalstate on\n--setblockall on\n--setstealthmode off\n";
        assert_eq!(text, all);
    }
}
