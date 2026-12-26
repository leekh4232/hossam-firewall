mod alf;
mod listeners;
mod owner;
mod pf;
mod root;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, TimeZone};
use serde::Serialize;

use super::Set;
use crate::core::error::{Error, Result};
use crate::core::model::*;
use crate::core::protect::Item;
use pf::KEEP_FILES;

pub use alf::{AppFirewall, apps};
pub use owner::with_user_files;
pub use pf::set_port;

pub const NAME: &str = "macos";

const SHARED_DIR: &str = "/Library/Application Support/hossam-firewall";

/// 내용은 표준 입력으로 받아, 쓰는 도중에 바뀔 수 있는 임시 파일을 거치지 않는다.
const SAVE_PROTECTED: &str = r#"DIR="/Library/Application Support/hossam-firewall"
mkdir -p "$DIR" && chown root:wheel "$DIR" && chmod 755 "$DIR" || exit 1
cat > "$DIR/protected.json.new" && mv -f "$DIR/protected.json.new" "$DIR/protected.json""#;

#[derive(Debug, Serialize)]
pub struct Status {
    pub app_firewall: AppFirewall,
    pub pf: PfStatus,
}

#[derive(Debug, Serialize)]
pub struct PfStatus {
    #[serde(rename = "state", serialize_with = "alf::on_off")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<PortRule>,
}

/// `with_pf`면 관리자 인증을 받아 포트 규칙을 새로 읽는다. 아니면 이 앱이 앞서 읽은 값을 쓴다.
fn reading(with_pf: bool) -> Result<Option<pf::Reading>> {
    if with_pf {
        pf::read()?;
    }
    Ok(pf::last())
}

pub fn status(with_pf: bool) -> Result<Status> {
    let app_firewall = AppFirewall::read();
    let pf = match reading(with_pf)? {
        Some(pf::Reading { pf, .. }) => PfStatus {
            enabled: pf.enabled,
            reason: pf.incomplete.then_some("unparsed_rules"),
            blocked: pf.rules,
        },
        None => PfStatus {
            enabled: None,
            reason: Some("needs_admin"),
            blocked: vec![],
        },
    };
    Ok(Status { app_firewall, pf })
}

/// 관리자 권한 없이는 이 사용자의 프로그램만 보인다.
pub fn listeners() -> Section<Listener> {
    let mut found = listeners::read();
    let hidden = pf::last().and_then(|r| r.hidden);
    let missing = hidden.is_none().then_some("needs_admin");
    for listener in hidden.unwrap_or_default() {
        if !found.contains(&listener) {
            found.push(listener);
        }
    }
    found.sort_by_key(|l| l.port);
    Section::new(found, missing)
}

pub fn ports(with_pf: bool) -> Result<Ports> {
    let rules = port_rules(reading(with_pf)?.as_ref());
    Ok(Ports {
        rules,
        listeners: listeners(),
    })
}

fn port_rules(reading: Option<&pf::Reading>) -> Section<PortRule> {
    match reading {
        Some(pf::Reading { pf, .. }) => Section::new(
            [&pf.rules[..], &pf.reopened].concat(),
            pf.incomplete.then_some("unparsed_rules"),
        ),
        None => Section::new(vec![], Some("needs_admin")),
    }
}

pub fn diagnose(port: u16, with_pf: bool) -> Result<Diagnosis> {
    let pf = reading(with_pf)?;
    let listeners = listeners();
    let here: Vec<_> = listeners.items.iter().filter(|l| l.port == port).collect();
    let complete = listeners.state == CheckState::Ok;
    let firewall = AppFirewall::read();
    Ok(checks(
        port,
        &here,
        complete,
        pf.as_ref(),
        alf::check(&here, &firewall, alf::program_state),
    ))
}

fn checks(
    port: u16,
    here: &[&Listener],
    complete: bool,
    pf: Option<&pf::Reading>,
    app_firewall: Check,
) -> Diagnosis {
    let mut protocols: Vec<_> = here.iter().map(|l| l.protocol).collect();
    if protocols.is_empty() {
        protocols = Proto::Both.parts().to_vec();
    }
    let pf_check = match pf {
        None => Check::new("pf", CheckState::NotChecked, Some("needs_admin")),
        Some(pf::Reading { pf, .. }) => {
            let sources = pf.blocking(port, &protocols);
            let (state, reason) = match pf.enabled {
                Some(false) => (CheckState::Ok, Some("pf_off")),
                _ if !sources.is_empty() => (CheckState::Blocked, None),
                Some(true) if !pf.incomplete => (CheckState::Ok, None),
                _ => (CheckState::NotChecked, Some("unparsed_rules")),
            };
            Check::new("pf", state, reason).sources(sources)
        }
    };
    let checks = vec![listener_check(here, complete), pf_check, app_firewall];
    Diagnosis::new(port, checks)
}

/// 화면에 보일 값. 인증을 받지 않는다. `step`은 다음 단계로 넘어갈 때마다 부른다.
pub fn overview(step: &dyn Fn()) -> Result<Overview<Status>> {
    let status = status(false)?;
    step();
    let listeners = listeners();
    step();
    let apps = apps()?;
    step();
    let pf = pf::last();
    let complete = listeners.state == CheckState::Ok;
    // 프로그램마다 도구를 불러야 해서 한 번 본 것은 다시 묻지 않는다.
    let known = RefCell::new(HashMap::new());
    let state_of = |program: &str| {
        *known
            .borrow_mut()
            .entry(program.to_string())
            .or_insert_with(|| alf::program_state(program))
    };
    let rows = waiting(&listeners.items, app_of, |port, here| {
        let app_firewall = alf::check(here, &status.app_firewall, state_of);
        checks(port, here, complete, pf.as_ref(), app_firewall)
    });
    Ok(Overview {
        rules: port_rules(pf.as_ref()),
        waiting: Section::new(rows, listeners.reason),
        apps,
        pf_read_at: pf.map(|r| r.at),
        status,
    })
}

/// 이 변경이 처음 만드는 시스템 파일
pub fn installs(change: &Change, keep: bool) -> Vec<&'static str> {
    let first = !Path::new(KEEP_FILES[1]).exists();
    if keep && first && matches!(change, Change::PortClose { .. }) {
        KEEP_FILES.to_vec()
    } else {
        vec![]
    }
}

/// 켜면 새로 막히는 보호 대상. 허용으로 확인된 것만 뺀다.
pub fn cut_by_firewall_on(
    mut items: Vec<Item>,
    _: Option<Profile>,
    listeners: &[Listener],
) -> Vec<Item> {
    if AppFirewall::read().block_all != Some(false) {
        return items;
    }
    items.retain(|item| match item {
        Item::App { path, .. } => alf::app_state(path) != AppState::Allowed,
        Item::Port { port, .. } => {
            let here: Vec<_> = listeners.iter().filter(|l| l.port == *port).collect();
            here.is_empty()
                || here.iter().any(|l| {
                    l.program
                        .as_deref()
                        .is_none_or(|p| alf::program_state(p) != AppState::Allowed)
                })
        }
    });
    items
}

/// 명령에 적은 값을 이 운영체제의 대상으로 바꾼다.
pub fn resolve(change: Change) -> Result<Change> {
    let check = |path: String| -> Result<String> {
        let full = fs::canonicalize(&path)
            .map_err(|e| Error::usage(format!("앱 경로를 찾지 못했습니다: {path} ({e})")))?;
        let full = full.into_os_string().into_string();
        full.ok()
            .filter(|p| !p.chars().any(char::is_control))
            .ok_or_else(|| Error::usage("앱 경로에 쓸 수 없는 글자가 있습니다."))
    };
    Ok(match change {
        Change::AppAllow { path } => Change::AppAllow { path: check(path)? },
        Change::AppBlock { path } => Change::AppBlock { path: check(path)? },
        Change::FirewallSet {
            profile: Some(_), ..
        } => {
            return Err(Error::usage("--profile은 윈도우에서만 쓸 수 있습니다."));
        }
        other => other,
    })
}

pub fn read_state(change: &Change) -> Result<State> {
    let toggle = |value: Option<bool>| {
        value
            .map(|enabled| State::Toggle { enabled })
            .ok_or_else(unreadable)
    };
    let firewall = AppFirewall::read;
    match change {
        Change::AppAllow { path } | Change::AppBlock { path } => match alf::app_state(path) {
            AppState::NotChecked => Err(unreadable()),
            app => Ok(State::App { app, rules: vec![] }),
        },
        Change::FirewallSet { .. } => toggle(firewall().enabled),
        Change::BlockAllSet { .. } => toggle(firewall().block_all),
        Change::StealthSet { .. } => toggle(firewall().stealth),
        _ => Err(unreadable()),
    }
}

fn unreadable() -> Error {
    Error::failed(
        "unreadable_state",
        "지금 상태를 읽지 못해 바꾸지 않았습니다.",
    )
}

pub fn wanted(change: &Change, _keep: bool, _record: u64) -> Result<State> {
    let app = |app| State::App { app, rules: vec![] };
    Ok(match change {
        Change::AppAllow { .. } => app(AppState::Allowed),
        Change::AppBlock { .. } => app(AppState::Blocked),
        Change::FirewallSet { enabled, .. }
        | Change::BlockAllSet { enabled }
        | Change::StealthSet { enabled } => State::Toggle { enabled: *enabled },
        _ => return Err(unreadable()),
    })
}

pub fn set_state(set: Set) -> Result<()> {
    let prompt = if set.undo {
        format!("되돌리기: {}", set.change.label())
    } else {
        set.change.label()
    };
    alf::set(&set.change, &set.to, &prompt)
}

pub fn save_protected(text: &str) -> Result<()> {
    root::run("보호 목록을 저장합니다.", SAVE_PROTECTED, &[], text)?
        .ok("save_failed", "보호 목록을 저장하지 못했습니다.")
        .map(|_| ())
}

pub fn shared_dir() -> Result<PathBuf> {
    Ok(SHARED_DIR.into())
}

pub fn user_dir() -> Result<PathBuf> {
    std::env::home_dir()
        .map(|home| home.join("Library/Application Support/hossam-firewall"))
        .ok_or_else(|| Error::failed("no_home", "홈 폴더를 찾지 못했습니다."))
}

/// 파일과 그 폴더를 root만 쓸 수 있는지
pub fn only_admin_writes(path: &Path) -> io::Result<bool> {
    let safe = |path: &Path| -> io::Result<bool> {
        let meta = fs::symlink_metadata(path)?;
        Ok(!meta.is_symlink() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
    };
    Ok(safe(path)? && path.parent().map_or(Ok(false), safe)?)
}

pub fn is_system_path(path: &str) -> bool {
    ["/System", "/usr", "/bin", "/sbin"]
        .iter()
        .any(|dir| Path::new(path).starts_with(dir))
}

/// 실행 파일을 감싼 `.app`. 없으면 받은 경로 그대로임
pub fn app_of(program: &str) -> &str {
    program
        .find(".app/")
        .map_or(program, |at| &program[..at + ".app".len()])
}

pub fn boot_time() -> Option<DateTime<Local>> {
    let out = tool("/usr/sbin/sysctl", &["-n", "kern.boottime"]);
    parse_boot_time(&out).and_then(|sec| Local.timestamp_opt(sec, 0).single())
}

fn parse_boot_time(text: &str) -> Option<i64> {
    let rest = text.split_once("sec = ")?.1;
    rest.split_once(',')?.0.parse().ok()
}

/// 일반 권한으로 읽는 도구. 실패하면 빈 글이라 읽는 쪽에서 「확인 못 함」이 된다.
fn tool(path: &str, args: &[&str]) -> String {
    Command::new(path)
        .args(args)
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_app_around_a_program() {
        let app = "/Applications/예시서버.app";
        assert_eq!(app_of(&format!("{app}/Contents/MacOS/server")), app);
        assert_eq!(
            app_of("/opt/example/bin/example-api"),
            "/opt/example/bin/example-api"
        );
    }

    #[test]
    fn reads_boot_time() {
        let text = "{ sec = 1797900000, usec = 123 } Tue Dec 22 08:00:00 2026";
        assert_eq!(parse_boot_time(text), Some(1_797_900_000));
    }
}
