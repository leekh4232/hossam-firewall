mod admin;
mod boot;
mod firewall;
mod net;
mod rules;

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::{DateTime, Local, TimeDelta};
use serde::Serialize;
use windows::Win32::System::SystemInformation::GetTickCount64;

use super::Set;
use crate::core::error::{Error, Kind, Result};
use crate::core::model::*;
use crate::core::protect::Item;
use admin::Task;
use firewall::{ALL_PROFILES, Firewall, mask};
use rules::{ANY, Match, Own, Rule, Rules, TCP, UDP, Wish};

pub use admin::{only_admin_writes, shared_dir};

pub const NAME: &str = "windows";

/// 관리자로 다시 뜰 때만 쓰는 숨은 인자
const ELEVATED: &str = "__elevated";
/// 부팅 때 예약 작업이 쓰는 숨은 인자
const CLEAN: &str = "__clean-temporary";

/// 숨은 인자로 떴으면 그 일만 하고 종료 코드를 낸다.
/// 관리자 작업과 예약 작업은 지금 실행 파일을 다시 부르므로, 이 기능을 쓰는 실행 파일은 `main`에서 맨 먼저 불러야 한다.
pub fn run_hidden() -> Option<ExitCode> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        [ELEVATED, order] => admin::elevated(order),
        [CLEAN] => boot::clean(),
        _ => return None,
    };
    Some(done.map_or_else(|e| ExitCode::from(e.kind as u8), |()| ExitCode::SUCCESS))
}

const PROFILES: [Profile; 3] = [Profile::Domain, Profile::Private, Profile::Public];

#[derive(Debug, Serialize)]
pub struct Status {
    pub profiles: Vec<ProfileStatus>,
    /// 그룹 정책이 있어 실제 적용된 값과 다를 수 있음
    pub group_policy: bool,
}

#[derive(Debug, Serialize)]
pub struct ProfileStatus {
    pub profile: Profile,
    pub enabled: bool,
    pub current: bool,
    pub block_all: bool,
}

pub fn status(_with_pf: bool) -> Result<Status> {
    let firewall = Firewall::open()?;
    let current = firewall.current()?;
    let profiles = PROFILES
        .into_iter()
        .map(|profile| {
            Ok(ProfileStatus {
                profile,
                enabled: firewall.enabled(profile)?,
                current: current & mask(profile) != 0,
                block_all: firewall.blocks_all(profile)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Status {
        profiles,
        group_policy: firewall.group_policy(),
    })
}

pub fn listeners() -> Section<Listener> {
    match net::listeners() {
        Some(items) => Section::new(items, None),
        None => Section::new(vec![], Some("read_failed")),
    }
}

pub fn ports(_with_pf: bool) -> Result<Ports> {
    Ok(Ports {
        rules: port_rules(&Firewall::open()?.rules()?),
        listeners: listeners(),
    })
}

fn port_rules(rules: &Rules) -> Section<PortRule> {
    let shown = [
        "name",
        "direction",
        "enabled",
        "action",
        "protocol",
        "local_ports",
    ];
    let (rules, unread) = rules.enabled_with(&shown);
    let rules = rules
        .into_iter()
        .filter(|r| !r.all_ports())
        .filter_map(|r| {
            Some(PortRule {
                protocol: r.proto()?,
                blocks: !r.allow?,
                own: r.own(),
                keep: !rules::temporary(&r.name),
                port: r.ports.clone(),
                source: r.name.clone(),
            })
        })
        .collect();
    Section::with_unread(rules, unread)
}

fn protocol_number(protocol: Proto) -> i32 {
    match protocol {
        Proto::Tcp => TCP,
        Proto::Udp => UDP,
        Proto::Both => ANY,
    }
}

pub fn diagnose(port: u16, _with_pf: bool) -> Result<Diagnosis> {
    let firewall = Firewall::open()?;
    let all = listeners();
    let here: Vec<_> = all.items.iter().filter(|l| l.port == port).collect();
    let complete = all.state == CheckState::Ok;
    let rules = firewall.rules()?;
    Ok(checks(
        port,
        &here,
        complete,
        &Active::read(&firewall)?,
        &rules,
    ))
}

/// 지금 네트워크에 켜져 있는 프로필을 합친 값
struct Active {
    profiles: i32,
    blocks_all: bool,
    allows_by_default: bool,
    group_policy: bool,
}

impl Active {
    fn read(firewall: &Firewall) -> Result<Self> {
        let current = firewall.current()?;
        let mut active = Self {
            profiles: 0,
            blocks_all: false,
            allows_by_default: true,
            group_policy: firewall.group_policy(),
        };
        for profile in PROFILES {
            if current & mask(profile) != 0 && firewall.enabled(profile)? {
                active.profiles |= mask(profile);
                active.blocks_all |= firewall.blocks_all(profile)?;
                active.allows_by_default &= firewall.allows_by_default(profile)?;
            }
        }
        Ok(active)
    }
}

fn checks(
    port: u16,
    here: &[&Listener],
    complete: bool,
    active: &Active,
    rules: &Rules,
) -> Diagnosis {
    let mut checks = vec![listener_check(here, complete)];
    if active.profiles == 0 {
        checks.push(Check::new("profile", CheckState::Ok, Some("firewall_off")));
        return Diagnosis::new(port, checks);
    }
    checks.push(if active.blocks_all {
        Check::new("profile", CheckState::Blocked, Some("block_all"))
    } else if active.group_policy {
        Check::new("profile", CheckState::NotChecked, Some("group_policy"))
    } else {
        Check::new("profile", CheckState::Ok, None)
    });

    let targets: Vec<(i32, Option<&str>)> = if here.is_empty() {
        vec![(TCP, None), (UDP, None)]
    } else {
        here.iter()
            .map(|l| (protocol_number(l.protocol), l.program.as_deref()))
            .collect()
    };
    let find = |allow: bool, wanted: Match| -> Vec<&Rule> {
        rules
            .list
            .iter()
            .filter(|r| r.may_be(allow))
            .filter(|r| {
                targets.iter().any(|(protocol, program)| {
                    r.matches(port, *protocol, *program, active.profiles) == wanted
                })
            })
            .collect()
    };
    let names = |found: &[&Rule]| found.iter().map(|r| r.name.clone()).collect();
    let unsure = |name, found: &[&Rule]| {
        let unread = !rules.skipped.is_empty() || found.iter().any(|r| !r.unread.is_empty());
        let reason = if unread {
            "unreadable_rules"
        } else {
            "conditional_rules"
        };
        Check::new(name, CheckState::NotChecked, Some(reason)).sources(names(found))
    };

    let blocking = find(false, Match::Yes);
    let maybe = find(false, Match::Maybe);
    checks.push(if !blocking.is_empty() {
        let mut check =
            Check::new("block_rule", CheckState::Blocked, None).sources(names(&blocking));
        check.rules = blocking.iter().map(|r| r.id()).collect();
        check
    } else if !maybe.is_empty() || !rules.skipped.is_empty() {
        unsure("block_rule", &maybe)
    } else {
        Check::new("block_rule", CheckState::Ok, None)
    });

    let allowing = find(true, Match::Yes);
    let maybe = find(true, Match::Maybe);
    checks.push(if active.allows_by_default {
        Check::new("allow_rule", CheckState::Ok, Some("allowed_by_default"))
    } else if !allowing.is_empty() {
        Check::new("allow_rule", CheckState::Ok, None).sources(names(&allowing))
    } else if !maybe.is_empty() || !rules.skipped.is_empty() {
        unsure("allow_rule", &maybe)
    } else {
        Check::new("allow_rule", CheckState::Blocked, Some("no_allow_rule"))
    });
    Diagnosis::new(port, checks)
}

pub fn apps() -> Result<Section<App>> {
    Ok(app_rules(&Firewall::open()?.rules()?))
}

fn app_rules(rules: &Rules) -> Section<App> {
    let mut apps: Vec<App> = Vec::new();
    let shown = ["direction", "enabled", "action", "program"];
    let (rules, unread) = rules.enabled_with(&shown);
    for rule in rules {
        if rule.program.is_empty() || is_system_path(&rule.program) {
            continue;
        }
        // 차단 규칙이 허용 규칙보다 우선한다.
        let state = if rule.allow == Some(true) {
            AppState::Allowed
        } else {
            AppState::Blocked
        };
        let same = |a: &&mut App| {
            a.path
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&rule.program))
        };
        match apps.iter_mut().find(same) {
            Some(app) if state == AppState::Blocked => app.state = state,
            Some(_) => {}
            None => apps.push(App {
                name: app_name(&rule.program).into(),
                path: Some(rule.program.clone()),
                state,
            }),
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    Section::with_unread(apps, unread)
}

/// 화면에 보일 값. `step`은 다음 단계로 넘어갈 때마다 부른다.
pub fn overview(step: &dyn Fn()) -> Result<Overview<Status>> {
    let firewall = Firewall::open()?;
    let status = status(false)?;
    let active = Active::read(&firewall)?;
    step();
    let listeners = listeners();
    step();
    let rules = firewall.rules()?;
    step();
    let complete = listeners.state == CheckState::Ok;
    let rows = waiting(&listeners.items, app_of, |port, here| {
        checks(port, here, complete, &active, &rules)
    });
    Ok(Overview {
        status,
        pf_read_at: None,
        waiting: Section::new(rows, listeners.reason),
        rules: port_rules(&rules),
        apps: app_rules(&rules),
    })
}

pub fn installs(_change: &Change, _keep: bool) -> Vec<&'static str> {
    vec![]
}

/// 켜면 새로 막히는 보호 대상. 허용 규칙이 분명히 있는 것만 뺀다.
pub fn cut_by_firewall_on(
    mut items: Vec<Item>,
    profile: Option<Profile>,
    listeners: &[Listener],
) -> Vec<Item> {
    let Some((profile, rules)) = profile.and_then(|p| {
        let firewall = Firewall::open().ok()?;
        let usable = !firewall.blocks_all(p).ok()? && !firewall.group_policy();
        usable.then(|| Some((mask(p), complete(firewall.rules().ok()?).ok()?)))?
    }) else {
        return items;
    };
    let open = |port: u16, protocol: i32, program: Option<&str>| {
        let matches = |r: &Rule| r.matches(port, protocol, program, profile);
        rules
            .iter()
            .any(|r| r.may_be(true) && matches(r) == Match::Yes)
            && !rules
                .iter()
                .any(|r| r.may_be(false) && matches(r) != Match::No)
    };
    items.retain(|item| match item {
        Item::Port { port, .. } => {
            let holder = listeners.iter().find(|l| l.port == *port);
            !open(*port, TCP, holder.and_then(|l| l.program.as_deref()))
        }
        Item::App { path, .. } => {
            let mut used = listeners
                .iter()
                .filter(|l| l.program.as_deref() == Some(path))
                .peekable();
            used.peek().is_none()
                || used.any(|l| !open(l.port, protocol_number(l.protocol), Some(path)))
        }
    });
    items
}

pub fn resolve(change: Change) -> Result<Change> {
    let check = |path: String| -> Result<String> {
        let full = std::path::absolute(&path)?;
        if !full.is_file() {
            return Err(Error::usage(format!(
                "프로그램 파일을 찾지 못했습니다: {path}"
            )));
        }
        full.into_os_string()
            .into_string()
            .map_err(|_| Error::usage("프로그램 경로에 쓸 수 없는 글자가 있습니다."))
    };
    Ok(match change {
        Change::AppAllow { path } => Change::AppAllow { path: check(path)? },
        Change::AppBlock { path } => Change::AppBlock { path: check(path)? },
        Change::FirewallSet {
            profile: None,
            enabled,
        } => {
            let current = Firewall::open()?.current()?;
            let mut used = PROFILES.into_iter().filter(|p| current & mask(*p) != 0);
            match (used.next(), used.next()) {
                (profile @ Some(_), None) => Change::FirewallSet { profile, enabled },
                _ => {
                    return Err(Error::usage(
                        "지금 사용 중인 프로필이 하나가 아닙니다. --profile로 고르세요.",
                    ));
                }
            }
        }
        Change::BlockAllSet { .. } | Change::StealthSet { .. } => {
            return Err(Error::usage("맥에서만 쓸 수 있는 기능입니다."));
        }
        other => other,
    })
}

/// 바꾸기 전에는 규칙을 빠짐없이 읽어야 한다. 이 앱의 규칙은 속성까지 모두 읽어야 한다.
fn complete(rules: Rules) -> Result<Vec<Rule>> {
    let unread = rules.list.iter().filter(|r| r.own() || r.lacks(&["name"]));
    if rules.skipped.is_empty() && unread.flat_map(|r| &r.unread).next().is_none() {
        return Ok(rules.list);
    }
    Err(Error::failed(
        "unreadable_rules",
        "읽지 못한 방화벽 규칙이 있어 바꾸지 않았습니다.",
    ))
}

/// 이 앱이 그 포트나 프로그램에 넣은 규칙
fn own_rules(rules: &[Rule], change: &Change) -> Vec<Own> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .filter(|r| match change {
            Change::PortOpen { port, .. } | Change::PortClose { port, .. } => {
                r.program.is_empty() && r.ports == port.to_string()
            }
            Change::AppAllow { path } | Change::AppBlock { path } => {
                r.program.eq_ignore_ascii_case(path)
            }
            _ => false,
        })
        .filter_map(Rule::as_own)
        .collect()
}

/// 규칙 순서가 달라도 같은 상태로 보이게 늘 정렬한다.
fn own_state(change: &Change, own: &[Own]) -> State {
    let mut rules: Vec<String> = own.iter().map(Own::encode).collect();
    rules.sort();
    let blocked = own.iter().any(|r| !r.allow);
    if change.is_port() {
        return State::Port { blocked, rules };
    }
    let app = if blocked {
        AppState::Blocked
    } else if own.is_empty() {
        AppState::Unlisted
    } else {
        AppState::Allowed
    };
    State::App { app, rules }
}

pub fn read_state(change: &Change) -> Result<State> {
    let firewall = Firewall::open()?;
    Ok(match change {
        Change::FirewallSet {
            profile: Some(profile),
            ..
        } => State::Toggle {
            enabled: firewall.enabled(*profile)?,
        },
        Change::RuleDisable { rules } => {
            let states = firewall.block_rules_enabled(rules)?;
            if states.is_empty() || states.iter().any(|s| *s != states[0]) {
                return Err(Error::failed(
                    "unreadable_state",
                    "차단 규칙이 없어졌거나 일부만 켜져 있어 바꾸지 않았습니다.",
                ));
            }
            State::Toggle { enabled: states[0] }
        }
        _ => own_state(change, &own_rules(&complete(firewall.rules()?)?, change)),
    })
}

pub fn wanted(change: &Change, keep: bool, record: u64) -> Result<State> {
    let (allow, protocols) = match change {
        Change::FirewallSet { enabled, .. } => return Ok(State::Toggle { enabled: *enabled }),
        Change::RuleDisable { .. } => return Ok(State::Toggle { enabled: false }),
        Change::PortOpen { protocol, .. } | Change::PortClose { protocol, .. } => (
            matches!(change, Change::PortOpen { .. }),
            protocol
                .parts()
                .iter()
                .map(|p| protocol_number(*p))
                .collect(),
        ),
        _ => (matches!(change, Change::AppAllow { .. }), vec![ANY]),
    };
    let firewall = Firewall::open()?;
    let current = firewall.current()?;
    let rules = complete(firewall.rules()?)?;
    let others = |allow: bool, protocol: i32| {
        rules.iter().filter(move |r| {
            r.enabled
                && !r.own()
                && r.may_be(allow)
                && r.profiles & current != 0
                && match change {
                    Change::PortOpen { port, .. } | Change::PortClose { port, .. } => {
                        r.program.is_empty()
                            && r.matches(*port, protocol, None, current) != Match::No
                    }
                    Change::AppAllow { path } | Change::AppBlock { path } => r.may_be_for(path),
                    _ => false,
                }
        })
    };
    if allow {
        // 차단 규칙이 우선하므로 허용 규칙을 더해도 열리지 않는다.
        let blocking: Vec<RuleId> = protocols
            .iter()
            .flat_map(|p| others(false, *p))
            .map(Rule::id)
            .collect();
        if !blocking.is_empty() {
            return Err(Error::failed(
                "blocked_by_other_rule",
                "다른 프로그램이 넣은 차단 규칙이 있어 허용 규칙을 더하지 않았습니다.",
            )
            .next("사람이 Hossam Firewall 앱의 원인 찾기에서 그 차단 규칙을 끌 수 있습니다.")
            .details(serde_json::to_value(blocking)?));
        }
    }
    let own = own_rules(&rules, change);
    let kept_block = |r: &Own| !r.allow && !r.temporary() && protocols.contains(&r.protocol);
    if allow && !keep && own.iter().any(kept_block) {
        // 차단 규칙을 지우면 재부팅 뒤에 되살릴 수 없어 「재부팅까지」를 지키지 못한다.
        return Err(Error::failed(
            "kept_block_exists",
            "이 앱이 「계속」으로 닫은 포트라 재부팅까지만 열 수 없습니다.",
        )
        .next("「계속」(--keep)으로 열거나, 닫은 기록을 되돌리세요."));
    }
    let wish = Wish {
        record,
        keep,
        allow,
        protocols,
        // 허용은 지금 쓰는 프로필에만, 차단은 모든 프로필에 넣는다.
        profiles: if allow { current } else { ALL_PROFILES },
    };
    let own = rules::wanted(&own, &wish, |protocol| {
        others(true, protocol).next().is_none()
    });
    Ok(own_state(change, &own))
}

pub fn set_state(set: Set) -> Result<()> {
    admin::run(Task::Set(set))
}

pub fn save_protected(text: &str) -> Result<()> {
    admin::run(Task::SaveProtected(text.into()))
}

/// 관리자로 다시 뜬 쪽에서만 부른다.
fn set_as_admin(set: &Set) -> Result<()> {
    if read_state(&set.change)? != set.from {
        return Err(Error::new(
            Kind::Changed,
            "changed_elsewhere",
            "그 사이 다른 곳에서 바뀌었습니다.",
        ));
    }
    let firewall = Firewall::open()?;
    let (from, to) = match (&set.from, &set.to) {
        (State::Toggle { .. }, State::Toggle { enabled }) => {
            return match &set.change {
                Change::FirewallSet {
                    profile: Some(profile),
                    ..
                } => firewall.set_enabled(*profile, *enabled),
                Change::RuleDisable { rules } => firewall.enable_block_rules(rules, *enabled),
                _ => Err(Error::usage("잘못된 요청입니다.")),
            };
        }
        (State::Port { rules: from, .. }, State::Port { rules: to, .. })
        | (State::App { rules: from, .. }, State::App { rules: to, .. }) => (from, to),
        _ => return Err(Error::usage("잘못된 요청입니다.")),
    };
    let decode =
        |text: &String| Own::decode(text).ok_or_else(|| Error::usage("잘못된 규칙입니다."));
    let (port, program) = match &set.change {
        Change::PortOpen { port, .. } | Change::PortClose { port, .. } => (Some(*port), None),
        Change::AppAllow { path } | Change::AppBlock { path } => (None, Some(path.as_str())),
        _ => return Err(Error::usage("잘못된 요청입니다.")),
    };
    let added = to.iter().filter(|r| !from.contains(r));
    let added = added.map(decode).collect::<Result<Vec<_>>>()?;
    if added.iter().any(Own::temporary) {
        boot::install()?;
    }
    // 더하기를 먼저 해서, 실패해도 원래 규칙이 남게 한다.
    for rule in &added {
        firewall.add(rule, port, program)?;
    }
    let mut removed = Vec::new();
    for rule in from.iter().filter(|r| !to.contains(r)) {
        let name = decode(rule)?.name;
        firewall.remove(&name)?;
        removed.push(name);
    }
    if removed.iter().any(|name| rules::temporary(name)) {
        // 규칙은 이미 바뀌었으므로 여기서 실패해도 오류로 알리지 않는다. 남은 작업은 다음 부팅 때 스스로 없어진다.
        let _ = boot::uninstall_if_unused(&firewall, &removed);
    }
    Ok(())
}

pub fn user_dir() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|dir| Path::new(&dir).join("hossam-firewall"))
        .ok_or_else(|| Error::failed("no_home", "사용자 폴더를 찾지 못했습니다."))
}

/// 관리자 작업은 따로 띄운 프로세스가 해서, 이 폴더는 늘 사용자 권한으로 다룬다.
pub fn with_user_files<T>(_: &Path, work: impl FnOnce() -> io::Result<T>) -> Result<T> {
    Ok(work()?)
}

pub fn is_system_path(path: &str) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    path.to_lowercase()
        .starts_with(&(root.to_lowercase() + "\\"))
}

pub fn app_of(program: &str) -> &str {
    program
}

pub fn boot_time() -> Option<DateTime<Local>> {
    let up = i64::try_from(unsafe { GetTickCount64() }).ok()?;
    Some(Local::now() - TimeDelta::milliseconds(up))
}
