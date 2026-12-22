//! 앱 방화벽(`socketfilterfw`)

use serde::Serialize;

use super::root::{self, Auth};
use super::{app_of, tool};
use crate::core::error::Result;
use crate::core::model::{
    App, AppState, Change, Check, CheckState, Listener, Section, State, app_name,
};

const TOOL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

const SET: &str = r#"FW=/usr/libexec/ApplicationFirewall/socketfilterfw
case $1 in
  --setglobalstate|--setblockall|--setstealthmode) "$FW" "$1" "$2" ;;
  allowed) "$FW" --add "$2" && "$FW" --unblockapp "$2" ;;
  blocked) "$FW" --add "$2" && "$FW" --blockapp "$2" ;;
  unlisted) "$FW" --remove "$2" ;;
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

pub fn app_state(path: &str) -> AppState {
    parse_app_state(&tool(TOOL, &["--getappblocked", path]))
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

/// 실행 파일과 그것을 감싼 `.app`을 함께 본다. 하나라도 막혔으면 막힌 것이다.
pub fn program_state(program: &str) -> AppState {
    let own = app_state(program);
    let app = app_of(program);
    if app == program || own == AppState::Blocked {
        return own;
    }
    match (own, app_state(app)) {
        (_, AppState::Blocked) => AppState::Blocked,
        (AppState::Allowed, _) | (_, AppState::Allowed) => AppState::Allowed,
        (_, app) => app,
    }
}

pub fn check(listeners: &[&Listener]) -> Check {
    let new = |state, reason| Check::new("app_firewall", state, reason);
    let firewall = AppFirewall::read();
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
    let states: Vec<_> = programs.iter().map(|p| (*p, program_state(p))).collect();
    let find = |wanted| states.iter().find(|(_, s)| *s == wanted);
    let (program, state, reason) = if let Some((p, _)) = find(AppState::Blocked) {
        (p, CheckState::Blocked, None)
    } else if let Some((p, _)) = find(AppState::Unlisted) {
        // 목록에 없는 앱은 서명과 설정에 따라 달라져 단정하지 않는다.
        (p, CheckState::NotChecked, Some("not_registered"))
    } else if let Some((p, _)) = find(AppState::NotChecked) {
        (p, CheckState::NotChecked, Some("unknown_output"))
    } else {
        (&programs[0], CheckState::Ok, None)
    };
    new(state, reason).program(Some(app_of(program).into()))
}

pub fn apps() -> Result<Section<App>> {
    let text = tool(TOOL, &["--listapps"]);
    let Some(mut apps) = parse_apps(&text) else {
        return Ok(Section::new(vec![], Some("unknown_output")));
    };
    for app in &mut apps {
        if let (AppState::NotChecked, Some(path)) = (app.state, &app.path) {
            app.state = app_state(path);
        }
    }
    let unknown = apps.iter().any(|a| a.state == AppState::NotChecked);
    Ok(Section::new(apps, unknown.then_some("unknown_output")))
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
            });
        }
    }
    known.then_some(apps)
}

pub fn set(change: &Change, to: &State, auth: Auth, prompt: &str) -> Result<()> {
    let on = |enabled: &bool| if *enabled { "on" } else { "off" };
    let (what, value) = match (change, to) {
        (Change::FirewallSet { .. }, State::Toggle { enabled }) => {
            ("--setglobalstate", on(enabled))
        }
        (Change::BlockAllSet { .. }, State::Toggle { enabled }) => ("--setblockall", on(enabled)),
        (Change::StealthSet { .. }, State::Toggle { enabled }) => ("--setstealthmode", on(enabled)),
        (Change::AppAllow { path } | Change::AppBlock { path }, State::App { app, .. }) => (
            match app {
                AppState::Allowed => "allowed",
                AppState::Blocked => "blocked",
                AppState::Unlisted | AppState::NotChecked => "unlisted",
            },
            path.as_str(),
        ),
        _ => return Err(super::unreadable()),
    };
    root::run(auth, prompt, SET, &[what, value], "")?
        .ok("set_failed", "앱 방화벽을 바꾸지 못했습니다.")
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
}
