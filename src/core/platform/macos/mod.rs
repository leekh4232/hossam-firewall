mod alf;
mod listeners;
mod owner;
mod pf;
mod root;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, TimeZone};
use serde::Serialize;

use super::Set;
use crate::core::Goal;
use crate::core::error::{Error, Result};
use crate::core::model::*;
use crate::core::protect::{self, Item};
use pf::KEEP_FILES;

pub use alf::AppFirewall;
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

pub fn apps() -> Result<Section<App>> {
    Ok(alf::apps(&alf::listed()))
}

/// 다른 사용자의 것까지 읽지 못하면, 포트 규칙을 읽을 때 본 것을 더하고 일부만 읽은 것으로 둔다.
pub fn listeners() -> Section<Listener> {
    let all = listeners::read_all();
    let missing = all.is_none().then_some("needs_admin");
    let hidden = all.or_else(|| pf::last()?.hidden).unwrap_or_default();
    Section::new(merge(listeners::read(), hidden), missing)
}

/// 같은 연결 대기를 두 도구가 주소만 다르게 적기도 한다.
fn merge(mut found: Vec<Listener>, others: Vec<Listener>) -> Vec<Listener> {
    for other in others {
        let known = found.iter().any(|l| {
            (l.port, l.protocol) == (other.port, other.protocol)
                && (other.program.is_none()
                    || (&l.program, l.local_only) == (&other.program, other.local_only))
        });
        if !known {
            found.push(other);
        }
    }
    found.sort_by_key(|l| l.port);
    found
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

pub fn diagnose(port: u16, protocol: Option<Proto>, with_pf: bool) -> Result<Diagnosis> {
    let pf = reading(with_pf)?;
    let listeners = listeners();
    let here = listeners.on(port, protocol);
    let complete = listeners.state == CheckState::Ok;
    let firewall = AppFirewall::read();
    let listed = alf::listed();
    Ok(Diagnosis::worst(&here, |here| {
        let app_firewall = alf::check(here, &firewall, &listed);
        checks(port, here, complete, pf.as_ref(), app_firewall)
    }))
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
    let listed = alf::listed();
    let apps = alf::apps(&listed);
    step();
    let pf = pf::last();
    let complete = listeners.state == CheckState::Ok;
    let rows = waiting(&listeners.items, app_of, |port, here| {
        let app_firewall = alf::check(here, &status.app_firewall, &listed);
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
pub fn installs(change: &Change, keep: bool, goal: &Goal) -> Vec<&'static str> {
    if closes_at_boot(change, keep, goal) && !Path::new(KEEP_FILES[1]).exists() {
        KEEP_FILES.to_vec()
    } else {
        vec![]
    }
}

/// 되돌릴 때는 되살릴 값에 부팅 규칙이 있는지로 가린다.
fn closes_at_boot(change: &Change, keep: bool, goal: &Goal) -> bool {
    match goal {
        Goal::Do => keep && matches!(change, Change::PortClose { .. }),
        Goal::Restore { want, .. } => {
            matches!(want, State::Port { rules, .. } if rules.iter().any(|r| r.starts_with("boot/")))
        }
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
    let listed = alf::listed();
    let allowed = |path: &str| listed.allows(&listed.target(path.into(), alf::main_program));
    items.retain(|item| match item {
        Item::App { path, .. } => !allowed(path),
        Item::Port { port, .. } => {
            let here: Vec<_> = listeners.iter().filter(|l| l.port == *port).collect();
            here.is_empty()
                || here
                    .iter()
                    .any(|l| l.program.as_deref().is_none_or(|p| !listed.allows(p)))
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
            .map(|full| alf::listed().target(full, alf::main_program))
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
    match change {
        Change::AppAllow { path } | Change::AppBlock { path } => match alf::listed().state(path) {
            AppState::NotChecked => Err(unreadable()),
            app => Ok(State::App { app, rules: vec![] }),
        },
        // 하나를 바꾸면 macOS가 다른 값도 함께 바꾼다.
        Change::FirewallSet { .. } | Change::BlockAllSet { .. } | Change::StealthSet { .. } => {
            let now = AppFirewall::read();
            match (now.enabled, now.block_all, now.stealth) {
                (Some(enabled), Some(block_all), Some(stealth)) => Ok(State::Switches {
                    enabled,
                    block_all,
                    stealth,
                }),
                _ => Err(unreadable()),
            }
        }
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
    let watch = protect::not_shown(&set.change, set.undo, &set.shown)?;
    alf::set(&set.change, &set.to, &prompt, &watch)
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

    #[test]
    fn restoring_a_boot_rule_installs_the_boot_task() {
        let open = Change::PortOpen {
            port: 8080,
            protocol: Proto::Tcp,
        };
        let state = |rules: &[&str]| State::Port {
            blocked: !rules.is_empty(),
            rules: rules.iter().map(|r| r.to_string()).collect(),
        };
        let restore = |want| Goal::Restore {
            expect: state(&[]),
            want,
        };
        assert!(closes_at_boot(
            &open,
            false,
            &restore(state(&["keep/tcp", "boot/tcp"]))
        ));
        assert!(!closes_at_boot(
            &open,
            false,
            &restore(state(&["temp/tcp"]))
        ));
        assert!(!closes_at_boot(&open, true, &Goal::Do));
    }

    #[test]
    fn two_tools_do_not_repeat_the_same_listener() {
        let listener = |port, address: &str, program: Option<&str>| Listener {
            port,
            protocol: Proto::Tcp,
            address: address.into(),
            local_only: address == "127.0.0.1",
            program: program.map(Into::into),
        };
        let mine = vec![listener(80, "*", Some("/a"))];
        let all = vec![
            listener(80, "192.0.2.1", Some("/a")),
            listener(80, "*", None),
            listener(80, "127.0.0.1", Some("/b")),
            listener(22, "*", None),
        ];
        let found = merge(mine, all);
        let found: Vec<_> = found
            .iter()
            .map(|l| (l.port, l.program.as_deref()))
            .collect();
        assert_eq!(found, [(22, None), (80, Some("/a")), (80, Some("/b"))]);
    }
}
