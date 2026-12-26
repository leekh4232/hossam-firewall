use std::fs;

use serde::{Deserialize, Serialize};
use serde_json::json;
use unicode_normalization::UnicodeNormalization;

use super::error::{Error, Kind, Result};
use super::model::{
    Change, CheckState, Listener, RuleId, Section, Via, app_name, inside, same_path,
};
use super::platform;

/// 막으면 원격으로 다시 들어오지 못하는 포트나 앱
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Item {
    Port {
        port: u16,
        note: String,
        builtin: bool,
    },
    App {
        path: String,
        note: String,
        builtin: bool,
    },
}

impl Item {
    /// 사람이 다시 입력해야 하는 글
    pub fn label(&self) -> String {
        match self {
            Item::Port { port, .. } => port.to_string(),
            Item::App { path, .. } => app_name(path).nfc().collect(),
        }
    }

    pub fn note(&self) -> &str {
        match self {
            Item::Port { note, .. } | Item::App { note, .. } => note,
        }
    }

    pub fn builtin(&self) -> bool {
        match self {
            Item::Port { builtin, .. } | Item::App { builtin, .. } => *builtin,
        }
    }

    pub fn same_target(&self, other: &Item) -> bool {
        match (self, other) {
            (Item::Port { port: a, .. }, Item::Port { port: b, .. }) => a == b,
            (Item::App { path: a, .. }, Item::App { path: b, .. }) => same_path(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Setup {
    Registered,
    /// 등록 전이라 내장값만 보호함
    Pending,
    /// 일반 사용자가 고칠 수 있거나 깨진 파일이라 믿지 않음
    Untrusted,
}

#[derive(Clone, Debug, Serialize)]
pub struct List {
    pub setup: Setup,
    pub protected: Vec<Item>,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    protected: Vec<Item>,
}

fn builtins() -> Vec<Item> {
    [(22, "SSH"), (3389, "원격 데스크톱")]
        .map(|(port, note)| Item::Port {
            port,
            note: note.into(),
            builtin: true,
        })
        .into()
}

fn merge(own: Vec<Item>) -> Vec<Item> {
    let mut items = builtins();
    for item in own {
        if !items.iter().any(|i| i.same_target(&item)) {
            items.push(item);
        }
    }
    items
}

pub fn load() -> Result<List> {
    let path = platform::shared_dir()?.join("protected.json");
    let stored = match platform::only_admin_writes(&path) {
        Ok(true) => fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Stored>(&text).ok()),
        Ok(false) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(List {
                setup: Setup::Pending,
                protected: builtins(),
            });
        }
        Err(_) => None,
    };
    Ok(match stored {
        Some(s) => List {
            setup: Setup::Registered,
            protected: merge(s.protected),
        },
        None => List {
            setup: Setup::Untrusted,
            protected: builtins(),
        },
    })
}

/// 사람이 쓰는 화면에서만 부른다. 매번 관리자 인증을 새로 받는다.
pub fn save(items: Vec<Item>, seen: &[Item]) -> Result<()> {
    unchanged(&load()?.protected, seen)?;
    let stored = Stored {
        protected: merge(items),
    };
    platform::save_protected(&serde_json::to_string_pretty(&stored)?)?;
    let list = load()?;
    if list.setup == Setup::Registered && list.protected == stored.protected {
        Ok(())
    } else {
        Err(Error::failed(
            "verify_failed",
            "보호 목록을 저장했지만 다시 읽은 값이 다릅니다.",
        ))
    }
}

fn unchanged(now: &[Item], seen: &[Item]) -> Result<()> {
    if now == seen {
        return Ok(());
    }
    Err(Error::new(
        Kind::Changed,
        "protect_changed",
        "그 사이 다른 창에서 보호 목록이 바뀌어 저장하지 않았습니다.",
    )
    .next("새로 읽은 목록을 보고 다시 하세요."))
}

/// 이 변경이 막는 쪽으로 움직이는지. 되돌리기는 원래 변경의 반대로 본다.
fn may_block(change: &Change, undo: bool) -> bool {
    match change {
        Change::PortClose { .. } | Change::AppBlock { .. } => !undo,
        Change::PortOpen { .. } | Change::AppAllow { .. } | Change::RuleDisable { .. } => undo,
        Change::FirewallSet { enabled, .. } | Change::BlockAllSet { enabled } => *enabled != undo,
        // 은신 모드는 허용된 앱의 접속을 막지 않는다.
        Change::StealthSet { .. } | Change::Undo { .. } => false,
    }
}

/// 막히는 보호 대상
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Hit {
    #[serde(flatten)]
    pub item: Item,
    /// 쓰는 프로그램이나 포트를 볼 수 없어 막히는 것으로 다룸
    pub unsure: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Cut {
    No,
    /// 볼 수 없어 막히는 것으로 다룬다.
    Unsure,
    Yes,
}

/// 이 변경으로 새로 막히는 보호 대상. 판단하지 못하면 막히는 것으로 넣는다.
/// `found`는 관리자 권한으로 다시 검사해 찾은 것이다.
pub fn hits(change: &Change, undo: bool, found: &[Item]) -> Result<Vec<Hit>> {
    if !may_block(change, undo) {
        return Ok(Vec::new());
    }
    let list = load()?;
    if list.setup == Setup::Untrusted {
        return Err(Error::new(
            Kind::Protected,
            "protected_list_untrusted",
            "보호 목록 파일을 믿을 수 없어 막는 변경을 모두 거절합니다.",
        )
        .next("사람이 Hossam Firewall 앱의 보호 목록 화면에서 다시 등록해야 합니다."));
    }
    let mut seen = platform::listeners();
    for listener in &mut seen.items {
        listener.program = listener.program.as_deref().map(real);
    }
    let cuts = cuts(&list.protected, change, &seen);
    Ok(list
        .protected
        .into_iter()
        .zip(cuts)
        .map(|(item, cut)| match found.contains(&item) {
            true => (item, Cut::Yes),
            false => (item, cut),
        })
        .filter(|(_, cut)| *cut != Cut::No)
        .map(|(item, cut)| Hit {
            item,
            unsure: cut == Cut::Unsure,
        })
        .collect())
}

/// 보호 대상마다 막히는지. 짧은 이름이나 링크로 적은 경로는 실제 경로로 편다.
fn cuts(items: &[Item], change: &Change, seen: &Section<Listener>) -> Vec<Cut> {
    let items: Vec<Item> = items.iter().map(real_item).collect();
    let each = |cut: &dyn Fn(&Item) -> Cut| items.iter().map(cut).collect();
    match change {
        Change::PortOpen { port, .. } | Change::PortClose { port, .. } => {
            each(&|item| port_cuts(item, *port, seen))
        }
        Change::AppAllow { path } | Change::AppBlock { path } => {
            let path = real(path);
            each(&|item| app_cuts(item, &path, seen))
        }
        Change::RuleDisable { rules } => each(&|item| {
            let cuts = rules.iter().map(|rule| rule_cuts(item, rule, seen));
            cuts.max().unwrap_or(Cut::No)
        }),
        Change::FirewallSet { profile, .. } => {
            let cut = platform::cut_by_firewall_on(items.clone(), *profile, &seen.items);
            each(&|item| match cut.contains(item) {
                true => Cut::Yes,
                false => Cut::No,
            })
        }
        // 모두 차단은 보호 대상 전부를 막는다.
        _ => each(&|_| Cut::Yes),
    }
}

/// 링크를 풀고 대소문자와 자모를 디스크에 적힌 대로 맞춘 경로. 없는 파일이면 받은 그대로임
pub fn real(path: &str) -> String {
    let full = fs::canonicalize(path).ok();
    let full = full.and_then(|full| full.into_os_string().into_string().ok());
    // 윈도우는 앞에 `\\?\`를 붙여 내는데 방화벽 규칙에는 없다.
    match full
        .as_deref()
        .map(|p| p.strip_prefix(r"\\?\").unwrap_or(p))
    {
        Some(full) if !full.starts_with(r"UNC\") => full.into(),
        _ => path.into(),
    }
}

fn real_item(item: &Item) -> Item {
    let mut item = item.clone();
    if let Item::App { path, .. } = &mut item {
        *path = real(path);
    }
    item
}

/// 사람에게 보이지 않은 보호 대상. 관리자 권한을 얻은 뒤 이것이 막히면 멈춘다.
pub fn not_shown(change: &Change, undo: bool, shown: &[Item]) -> Result<Vec<Item>> {
    if !may_block(change, undo) {
        return Ok(Vec::new());
    }
    let mut items = load()?.protected;
    items.retain(|item| !shown.contains(item));
    Ok(items)
}

/// 관리자 권한으로 다시 검사해 찾았을 때. 화면은 이 대상을 보이고 다시 입력받는다.
pub fn found_error(item: &Item) -> Error {
    Error::new(
        Kind::Protected,
        "protected_found",
        format!(
            "관리자 권한으로 다시 보니 보호 대상이 막혀 멈췄습니다. 아무것도 바꾸지 않았습니다: {}({})",
            item.label(),
            item.note()
        ),
    )
    .next("사람이 Hossam Firewall 앱에서 직접 해야 합니다.")
    .details(json!([item]))
}

/// 보호 목록 규칙. 핵심 기능 안에 있어 어느 통로로 와도 거친다. 사람에게 보인 보호 대상을 낸다.
pub fn guard(
    change: &Change,
    undo: bool,
    via: Via,
    typed: Option<&str>,
    found: &[Item],
) -> Result<Vec<Item>> {
    let hits = hits(change, undo, found)?;
    check_typed(&hits, via, typed)?;
    Ok(hits.into_iter().map(|hit| hit.item).collect())
}

/// 윈도우의 관리자 쪽에서 다시 하는 검사. 사람에게 보이지 않은 대상이 막히면 입력값과 관계없이 멈춘다.
pub fn guard_again(
    change: &Change,
    undo: bool,
    via: Via,
    typed: Option<&str>,
    shown: &[Item],
) -> Result<()> {
    let hits = hits(change, undo, shown)?;
    match hits.iter().find(|hit| !shown.contains(&hit.item)) {
        Some(hit) => Err(found_error(&hit.item)),
        None => check_typed(&hits, via, typed),
    }
}

fn check_typed(hits: &[Hit], via: Via, typed: Option<&str>) -> Result<()> {
    let Some(first) = hits.first() else {
        return Ok(());
    };
    let names: Vec<_> = hits
        .iter()
        .map(|Hit { item, unsure }| {
            let reason = if *unsure {
                ", 쓰는 포트나 프로그램을 볼 수 없음"
            } else {
                ""
            };
            format!("{}({}{reason})", item.label(), item.note())
        })
        .collect();
    let names = names.join(", ");
    match via {
        Via::Command => Err(Error::new(
            Kind::Protected,
            "protected_target",
            format!("보호 대상이 막힐 수 있어 명령으로 할 수 없습니다: {names}"),
        )
        .next("사람이 Hossam Firewall 앱에서 직접 해야 합니다.")),
        Via::Gui if typed == Some(first.item.label().as_str()) => Ok(()),
        Via::Gui => Err(Error::new(
            Kind::Protected,
            "protected_confirm",
            format!("다시 입력한 값이 보호 대상과 다릅니다: {names}"),
        )),
    }
}

/// 그 포트를 쓰는 프로그램 가운데 모르는 것이 있는지
fn hidden(here: &[&Listener], seen: &Section<Listener>) -> bool {
    here.iter().any(|l| l.program.is_none()) || (here.is_empty() && seen.state != CheckState::Ok)
}

fn port_cuts(item: &Item, port: u16, seen: &Section<Listener>) -> Cut {
    let Item::App { path, .. } = item else {
        return match item {
            Item::Port { port: p, .. } if *p == port => Cut::Yes,
            _ => Cut::No,
        };
    };
    let here: Vec<_> = seen.items.iter().filter(|l| l.port == port).collect();
    let uses = |l: &&Listener| l.program.as_deref().is_some_and(|p| inside(p, path));
    // 보호 앱이 그 포트로 접속을 받고 있으면 앱이 끊긴다.
    if here.iter().any(uses) {
        Cut::Yes
    } else if hidden(&here, seen) {
        Cut::Unsure
    } else {
        Cut::No
    }
}

fn app_cuts(item: &Item, blocked: &str, seen: &Section<Listener>) -> Cut {
    let overlaps = |path: &str| inside(path, blocked) || inside(blocked, path);
    let (port, builtin) = match item {
        Item::App { path, .. } if overlaps(path) => return Cut::Yes,
        Item::App { .. } => return Cut::No,
        Item::Port { port, builtin, .. } => (port, builtin),
    };
    let here: Vec<_> = seen.items.iter().filter(|l| l.port == *port).collect();
    // 시스템 포트는 launchd나 서비스가 대신 받아 다른 시스템 프로그램에 넘긴다.
    let system = platform::is_system_path(blocked);
    let uses = |l: &&Listener| {
        let program = l.program.as_deref();
        program.is_some_and(|p| overlaps(p) || (system && platform::is_system_path(p)))
    };
    if here.iter().any(uses) {
        Cut::Yes
    } else if hidden(&here, seen) {
        // 내장 포트는 시스템 프로그램이 쓴다. 다른 앱까지 묻으면 등록하지 않은 사람도 늘 묻게 된다.
        if system || !builtin {
            Cut::Unsure
        } else {
            Cut::No
        }
    } else if here.is_empty() && system {
        Cut::Yes
    } else {
        Cut::No
    }
}

fn rule_cuts(item: &Item, rule: &RuleId, seen: &Section<Listener>) -> Cut {
    if !rule.program.is_empty() {
        return app_cuts(item, &real(&rule.program), seen);
    }
    match rule.ports.parse() {
        Ok(port) => port_cuts(item, port, seen),
        // 범위, 이름(`Teredo` 등), 전체 포트 규칙은 막히는 것으로 다룬다.
        Err(_) => Cut::Yes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::Proto;

    fn port(port: u16) -> Item {
        Item::Port {
            port,
            note: String::new(),
            builtin: false,
        }
    }

    fn app(path: &str) -> Item {
        Item::App {
            path: path.into(),
            note: String::new(),
            builtin: false,
        }
    }

    fn all(items: Vec<Listener>) -> Section<Listener> {
        Section::new(items, None)
    }

    fn some(items: Vec<Listener>) -> Section<Listener> {
        Section::new(items, Some("needs_admin"))
    }

    fn listener(port: u16, program: Option<&str>) -> Listener {
        Listener {
            port,
            protocol: Proto::Tcp,
            address: "*".into(),
            local_only: false,
            program: program.map(Into::into),
        }
    }

    #[test]
    fn builtins_always_stay() {
        let items = merge(vec![port(22), port(7000)]);
        assert_eq!(items.len(), 3);
        assert!(items[0].builtin());
    }

    #[test]
    fn a_list_changed_elsewhere_is_not_overwritten() {
        let seen = builtins();
        assert!(unchanged(&seen, &seen).is_ok());
        let error = unchanged(&merge(vec![port(7000)]), &seen).unwrap_err();
        assert_eq!(error.code, "protect_changed");
    }

    #[test]
    fn undo_is_judged_as_the_opposite_change() {
        let close = Change::PortClose {
            port: 22,
            protocol: Proto::Tcp,
        };
        assert!(may_block(&close, false) && !may_block(&close, true));
        let off = Change::FirewallSet {
            profile: None,
            enabled: false,
        };
        assert!(!may_block(&off, false) && may_block(&off, true));
    }

    #[test]
    fn closing_a_port_cuts_the_protected_app_behind_it() {
        let remote = app("/Applications/예시원격.app");
        let inner = "/applications/예시원격.app/Contents/MacOS/remote";
        let seen = some(vec![
            listener(7000, Some(inner)),
            listener(8080, Some("/a")),
        ]);
        assert_eq!(port_cuts(&remote, 7000, &seen), Cut::Yes);
        assert_eq!(port_cuts(&remote, 8080, &seen), Cut::No);
        assert_eq!(port_cuts(&port(22), 22, &all(vec![])), Cut::Yes);
        assert_eq!(port_cuts(&port(22), 80, &some(vec![])), Cut::No);
    }

    #[test]
    fn an_unseen_program_may_be_the_protected_one() {
        let remote = app("/Applications/예시원격.app");
        let unknown = all(vec![listener(7000, None)]);
        assert_eq!(port_cuts(&remote, 7000, &unknown), Cut::Unsure);
        assert_eq!(port_cuts(&remote, 8080, &unknown), Cut::No);
        assert_eq!(port_cuts(&remote, 8080, &some(vec![])), Cut::Unsure);

        let editor = "/Applications/예시편집기.app";
        assert_eq!(app_cuts(&port(7000), editor, &unknown), Cut::Unsure);
        assert_eq!(app_cuts(&port(7000), editor, &some(vec![])), Cut::Unsure);
        assert_eq!(app_cuts(&port(7000), editor, &all(vec![])), Cut::No);
        // 등록한 것이 없으면 내장 포트 때문에 앱마다 묻지는 않는다.
        for seen in [some(vec![]), all(vec![listener(22, None)])] {
            assert_eq!(app_cuts(&builtins()[0], editor, &seen), Cut::No);
        }
    }

    #[test]
    fn disabling_a_rule_without_one_port_number_counts_as_a_cut() {
        let rule = |ports: &str| RuleId {
            name: "예시 규칙".into(),
            program: String::new(),
            protocol: 6,
            ports: ports.into(),
        };
        let seen = all(vec![]);
        assert_eq!(rule_cuts(&port(22), &rule("80"), &seen), Cut::No);
        for ports in ["", "20-30", "Teredo", "RPC-EPMap"] {
            assert_eq!(rule_cuts(&port(22), &rule(ports), &seen), Cut::Yes);
        }
    }

    #[test]
    fn blocking_a_program_cuts_its_protected_port() {
        let server = "/Applications/예시서버.app";
        let inner = "/Applications/예시서버.app/Contents/MacOS/s";
        let seen = all(vec![listener(7000, Some(inner))]);
        let other = "/Applications/예시편집기.app";
        assert_eq!(app_cuts(&port(7000), server, &seen), Cut::Yes);
        assert_eq!(app_cuts(&port(7000), other, &seen), Cut::No);
        assert_eq!(app_cuts(&app(server), server, &seen), Cut::Yes);
        // 방화벽 규칙에 소문자로 적힌 경로도 같은 앱이다.
        let remote = app("C:\\Program Files\\Example\\Remote.exe");
        let lower = "c:\\program files\\example\\remote.exe";
        assert_eq!(app_cuts(&remote, lower, &seen), Cut::Yes);
        assert_eq!(merge(vec![remote, app(lower)]).len(), 3);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn launchd_hands_its_ports_to_other_system_programs() {
        let seen = all(vec![listener(22, Some("/sbin/launchd"))]);
        let ssh = "/usr/libexec/sshd-keygen-wrapper";
        assert_eq!(app_cuts(&builtins()[0], ssh, &seen), Cut::Yes);
    }

    #[test]
    fn typed_text_must_match_the_first_hit() {
        let hits = [Hit {
            item: port(7000),
            unsure: true,
        }];
        let code = |via, typed| check_typed(&hits, via, typed).map_err(|e| e.code);
        assert_eq!(code(Via::Gui, Some("7000")), Ok(()));
        assert_eq!(code(Via::Gui, None), Err("protected_confirm"));
        assert_eq!(code(Via::Command, Some("7000")), Err("protected_target"));
        assert!(check_typed(&[], Via::Command, None).is_ok());
    }
}
