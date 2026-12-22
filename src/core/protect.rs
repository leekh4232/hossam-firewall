use std::path::Path;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use super::error::{Error, Kind, Result};
use super::model::{Change, Listener, RuleId, Via, app_name};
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
            (Item::App { path: a, .. }, Item::App { path: b, .. }) => a == b,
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
        Ok(true) => std::fs::read_to_string(&path)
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
pub fn save(items: Vec<Item>) -> Result<()> {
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

/// 이 변경으로 새로 막히는 보호 대상. 판단하지 못하면 막히는 것으로 넣는다.
pub fn hits(change: &Change, undo: bool) -> Result<Vec<Item>> {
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
        .next(
            "보호 목록은 사람이 화면에서 다시 등록해야 합니다. 등록 화면(GUI)은 아직 없습니다.",
        ));
    }
    let listeners = platform::listeners().items;
    let mut hits = list.protected;
    match change {
        Change::PortOpen { port, .. } | Change::PortClose { port, .. } => {
            hits.retain(|item| port_cuts(item, *port, &listeners));
        }
        Change::AppAllow { path } | Change::AppBlock { path } => {
            hits.retain(|item| app_cuts(item, path, &listeners));
        }
        Change::RuleDisable { rules } => {
            hits.retain(|item| rules.iter().any(|r| rule_cuts(item, r, &listeners)));
        }
        Change::FirewallSet { profile, .. } => {
            hits = platform::cut_by_firewall_on(hits, *profile, &listeners);
        }
        // 모두 차단은 보호 대상 전부를 막는다.
        _ => {}
    }
    Ok(hits)
}

/// 보호 목록 규칙. 핵심 기능 안에 있어 어느 통로로 와도 거친다.
pub fn guard(change: &Change, undo: bool, via: Via, typed: Option<&str>) -> Result<()> {
    let hits = hits(change, undo)?;
    let Some(first) = hits.first() else {
        return Ok(());
    };
    let names: Vec<_> = hits
        .iter()
        .map(|i| format!("{}({})", i.label(), i.note()))
        .collect();
    let names = names.join(", ");
    match via {
        Via::Command => Err(Error::new(
            Kind::Protected,
            "protected_target",
            format!("보호 대상이 막힐 수 있어 명령으로 할 수 없습니다: {names}"),
        )
        .next("사람이 화면에서 직접 해야 합니다. 화면(GUI)은 아직 없습니다.")),
        Via::Menu if typed == Some(first.label().as_str()) => Ok(()),
        Via::Menu => Err(Error::new(
            Kind::Protected,
            "protected_confirm",
            format!("다시 입력한 값이 보호 대상과 다릅니다: {names}"),
        )),
    }
}

fn inside(path: &str, parent: &str) -> bool {
    Path::new(path).starts_with(parent)
}

fn port_cuts(item: &Item, port: u16, listeners: &[Listener]) -> bool {
    match item {
        Item::Port { port: p, .. } => *p == port,
        // 보호 앱이 그 포트로 접속을 받고 있으면 앱이 끊긴다.
        Item::App { path, .. } => listeners
            .iter()
            .filter(|l| l.port == port)
            .any(|l| l.program.as_deref().is_some_and(|p| inside(p, path))),
    }
}

fn app_cuts(item: &Item, blocked: &str, listeners: &[Listener]) -> bool {
    match item {
        Item::App { path, .. } => inside(path, blocked) || inside(blocked, path),
        Item::Port { port, .. } => {
            let mut holders = listeners.iter().filter(|l| l.port == *port).peekable();
            if holders.peek().is_none() {
                // 다른 사용자의 프로그램은 안 보인다. 시스템 프로그램이면 그 포트를 쓸 수 있다고 본다.
                return platform::is_system_path(blocked);
            }
            holders.any(|l| match &l.program {
                Some(program) => inside(program, blocked) || inside(blocked, program),
                None => platform::is_system_path(blocked),
            })
        }
    }
}

fn rule_cuts(item: &Item, rule: &RuleId, listeners: &[Listener]) -> bool {
    if !rule.program.is_empty() {
        return app_cuts(item, &rule.program, listeners);
    }
    match rule.ports.parse() {
        Ok(port) => port_cuts(item, port, listeners),
        // 범위, 이름(`Teredo` 등), 전체 포트 규칙은 막히는 것으로 다룬다.
        Err(_) => true,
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
        let inner = "/Applications/예시원격.app/Contents/MacOS/remote";
        let listeners = [listener(7000, Some(inner))];
        assert!(port_cuts(&remote, 7000, &listeners));
        assert!(!port_cuts(&remote, 8080, &listeners));
        assert!(port_cuts(&port(22), 22, &[]));
    }

    #[test]
    fn disabling_a_rule_without_one_port_number_counts_as_a_cut() {
        let rule = |ports: &str| RuleId {
            name: "예시 규칙".into(),
            program: String::new(),
            protocol: 6,
            ports: ports.into(),
        };
        assert!(!rule_cuts(&port(22), &rule("80"), &[]));
        for ports in ["", "20-30", "Teredo", "RPC-EPMap"] {
            assert!(rule_cuts(&port(22), &rule(ports), &[]));
        }
    }

    #[test]
    fn blocking_a_program_cuts_its_protected_port() {
        let server = "/Applications/예시서버.app";
        let listeners = [listener(
            7000,
            Some("/Applications/예시서버.app/Contents/MacOS/s"),
        )];
        assert!(app_cuts(&port(7000), server, &listeners));
        assert!(!app_cuts(
            &port(7000),
            "/Applications/예시편집기.app",
            &listeners
        ));
        assert!(app_cuts(&app(server), server, &[]));
    }
}
