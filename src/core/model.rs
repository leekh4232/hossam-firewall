use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Both,
}

impl Proto {
    pub fn parts(self) -> &'static [Proto] {
        match self {
            Proto::Tcp => &[Proto::Tcp],
            Proto::Udp => &[Proto::Udp],
            Proto::Both => &[Proto::Tcp, Proto::Udp],
        }
    }

    /// pf 규칙에 적는 이름
    #[cfg(target_os = "macos")]
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Both => "both",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
            Proto::Both => "TCP·UDP",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Domain,
    Private,
    Public,
}

impl Profile {
    pub fn label(self) -> &'static str {
        match self {
            Profile::Domain => "도메인",
            Profile::Private => "개인",
            Profile::Public => "공용",
        }
    }
}

/// 변경을 부른 통로. 보호 목록 규칙이 달라진다.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    /// 사람이 쓰는 화면
    Gui,
    Command,
}

/// 윈도우 규칙은 이름이 겹칠 수 있어 여러 값을 함께 견준다.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RuleId {
    pub name: String,
    pub program: String,
    pub protocol: i32,
    pub ports: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "action", content = "target", rename_all = "snake_case")]
pub enum Change {
    PortOpen {
        port: u16,
        protocol: Proto,
    },
    PortClose {
        port: u16,
        protocol: Proto,
    },
    AppAllow {
        path: String,
    },
    AppBlock {
        path: String,
    },
    RuleDisable {
        rules: Vec<RuleId>,
    },
    FirewallSet {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<Profile>,
        enabled: bool,
    },
    BlockAllSet {
        enabled: bool,
    },
    StealthSet {
        enabled: bool,
    },
    Undo {
        record: u64,
    },
}

impl Change {
    pub fn label(&self) -> String {
        let on = |enabled: &bool| if *enabled { "켜기" } else { "끄기" };
        match self {
            Change::PortOpen { port, .. } => format!("포트 {port} 열기"),
            Change::PortClose { port, .. } => format!("포트 {port} 닫기"),
            Change::AppAllow { path } => format!("{} 허용", app_name(path)),
            Change::AppBlock { path } => format!("{} 차단", app_name(path)),
            Change::RuleDisable { rules } => format!("차단 규칙 {}개 끄기", rules.len()),
            Change::FirewallSet { profile, enabled } => match profile {
                Some(p) => format!("{} 프로필 {}", p.label(), on(enabled)),
                None => format!("앱 방화벽 {}", on(enabled)),
            },
            Change::BlockAllSet { enabled } => format!("모두 차단 {}", on(enabled)),
            Change::StealthSet { enabled } => format!("은신 모드 {}", on(enabled)),
            Change::Undo { record } => format!("기록 {record}번 되돌리기"),
        }
    }

    pub fn is_port(&self) -> bool {
        matches!(self, Change::PortOpen { .. } | Change::PortClose { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppState {
    Allowed,
    Blocked,
    /// 앱 방화벽 목록이나 규칙에 없음
    Unlisted,
    NotChecked,
}

impl AppState {
    pub fn label(self) -> &'static str {
        match self {
            AppState::Allowed => "허용",
            AppState::Blocked => "차단",
            AppState::Unlisted => "등록 안 됨",
            AppState::NotChecked => "확인 못 함",
        }
    }
}

/// 변경 대상의 상태. 기록의 `before`·`after`이며 되돌리기 전에 지금 값과 견준다.
/// `rules`는 이 앱이 넣은 규칙이고 플랫폼마다 형식이 다르다.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum State {
    Port {
        blocked: bool,
        rules: Vec<String>,
    },
    App {
        app: AppState,
        rules: Vec<String>,
    },
    /// 맥 앱 방화벽의 세 스위치. 하나를 바꾸면 macOS가 다른 것도 함께 바꾼다.
    /// 읽을 때 [`State::Toggle`]보다 먼저 맞춰 보도록 앞에 둔다.
    Switches {
        enabled: bool,
        block_all: bool,
        stealth: bool,
    },
    Toggle {
        enabled: bool,
    },
}

impl State {
    /// `other`가 스위치 하나만 적은 값이면 그 스위치만 견준다.
    /// 바꾸기 전에는 macOS가 함께 바꿀 값을 모르고, 0.1.3 이하의 기록도 하나만 적었다.
    pub fn matches(&self, other: &State, change: &Change) -> bool {
        let (
            State::Switches {
                enabled,
                block_all,
                stealth,
            },
            State::Toggle { enabled: wanted },
        ) = (self, other)
        else {
            return self == other;
        };
        let now = match change {
            Change::BlockAllSet { .. } => block_all,
            Change::StealthSet { .. } => stealth,
            _ => enabled,
        };
        now == wanted
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Listener {
    pub port: u16,
    pub protocol: Proto,
    pub address: String,
    /// 이 컴퓨터 안에서만 받는 주소인지
    pub local_only: bool,
    pub program: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PortRule {
    pub port: String,
    pub protocol: Proto,
    pub blocks: bool,
    /// 이 앱이 넣은 규칙인지
    pub own: bool,
    /// pf 앵커나 윈도우 규칙 이름
    pub source: String,
    pub keep: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct App {
    pub name: String,
    pub path: Option<String>,
    pub state: AppState,
    /// 지금 네트워크의 모든 접속에 맞는 규칙이 아님. `conditional`이나 `other_profile`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limited: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Ok,
    Blocked,
    NotChecked,
}

/// 여러 개를 읽은 결과. `not_checked`면 `items`에 빠진 것이 있을 수 있다.
#[derive(Clone, Debug, Serialize)]
pub struct Section<T> {
    pub state: CheckState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    pub items: Vec<T>,
    /// 읽지 못한 규칙 속성
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<Unread>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Unread {
    /// 규칙 이름. 이름도 못 읽었으면 비어 있음
    pub rule: String,
    /// 못 읽은 속성. 규칙을 통째로 못 읽었으면 `rule`
    pub field: &'static str,
    pub reason: String,
}

impl Section<Listener> {
    /// 그 포트에서 기다리는 것. 프로토콜을 정하지 않으면 모두
    pub fn on(&self, port: u16, protocol: Option<Proto>) -> Vec<&Listener> {
        let parts = protocol.unwrap_or(Proto::Both).parts();
        let here = |l: &&Listener| l.port == port && parts.contains(&l.protocol);
        self.items.iter().filter(here).collect()
    }
}

impl<T> Section<T> {
    pub fn new(items: Vec<T>, missing: Option<&'static str>) -> Self {
        Self {
            state: match missing {
                None => CheckState::Ok,
                Some(_) => CheckState::NotChecked,
            },
            reason: missing,
            items,
            not_checked: Vec::new(),
        }
    }

    pub fn with_unread(items: Vec<T>, unread: Vec<Unread>) -> Self {
        Self {
            not_checked: unread.clone(),
            ..Self::new(items, (!unread.is_empty()).then_some("unreadable_rules"))
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Ports {
    pub rules: Section<PortRule>,
    pub listeners: Section<Listener>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub state: CheckState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// 막은 앵커나 규칙
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// 끄면 풀리는 윈도우 차단 규칙
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleId>,
}

impl Check {
    pub fn new(name: &'static str, state: CheckState, reason: Option<&'static str>) -> Self {
        Self {
            name,
            state,
            reason,
            program: None,
            sources: Vec::new(),
            rules: Vec::new(),
        }
    }

    pub fn program(mut self, program: Option<String>) -> Self {
        self.program = program;
        self
    }

    pub fn sources(mut self, sources: Vec<String>) -> Self {
        self.sources = sources;
        self
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Diagnosis {
    pub port: u16,
    /// 이 포트에서 TCP와 UDP를 모두 받을 때, 결론이 어느 쪽 것인지
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Proto>,
    pub verdict: &'static str,
    pub checks: Vec<Check>,
}

impl Diagnosis {
    /// 앞에서부터 처음 막은 단계가 원인이다. 못 본 단계는 정상으로 세지 않는다.
    pub fn new(port: u16, checks: Vec<Check>) -> Self {
        let verdict = match checks.iter().find(|c| c.state == CheckState::Blocked) {
            Some(c) => match (c.name, c.reason) {
                ("listener", Some("local_only")) => "local_only",
                ("listener", _) => "no_listener",
                ("pf", _) => "blocked_by_port_rule",
                ("app_firewall", _) => "blocked_by_app_firewall",
                ("allow_rule", _) => "no_allow_rule",
                _ => "blocked_by_rule",
            },
            None if checks.iter().all(|c| c.state == CheckState::Ok) => "firewall_not_cause",
            None => "no_block_in_checked_scope",
        };
        Self {
            port,
            protocol: None,
            verdict,
            checks,
        }
    }

    /// 프로토콜과 프로그램마다 따로 보고 가장 나쁜 것을 고른다. 막음, 확인 못 함, 정상 순이다.
    /// 합쳐서 보면 UDP의 허용 규칙 때문에 TCP도 열린 것으로 보인다.
    pub fn worst(here: &[&Listener], diagnose: impl Fn(&[&Listener]) -> Self) -> Self {
        let mut groups: Vec<Vec<&Listener>> = Vec::new();
        for listener in here {
            let same = |group: &&mut Vec<&Listener>| {
                (group[0].protocol, &group[0].program) == (listener.protocol, &listener.program)
            };
            match groups.iter_mut().find(same) {
                Some(group) => group.push(listener),
                None => groups.push(vec![listener]),
            }
        }
        // 바깥에서 받는 것이 있으면 안에서만 받는 프로그램은 원인이 아니다.
        let outside = |group: &Vec<&Listener>| group.iter().any(|l| !l.local_only);
        if groups.iter().any(outside) {
            groups.retain(outside);
        }
        let rank = |d: &Self| {
            let has = |state| d.checks.iter().any(|c| c.state == state);
            match () {
                _ if has(CheckState::Blocked) => 0,
                _ if has(CheckState::NotChecked) => 1,
                _ => 2,
            }
        };
        let mixed = groups
            .iter()
            .any(|g| g[0].protocol != groups[0][0].protocol);
        let found = groups.iter().map(|group| Self {
            protocol: mixed.then_some(group[0].protocol),
            ..diagnose(group)
        });
        found.min_by_key(rank).unwrap_or_else(|| diagnose(&[]))
    }
}

/// 연결 대기 단계. `complete`가 아니면 안 보이는 프로그램이 있을 수 있다.
pub fn listener_check(listeners: &[&Listener], complete: bool) -> Check {
    let program = listeners.iter().find_map(|l| l.program.clone());
    let (state, reason) = if listeners.is_empty() {
        if complete {
            (CheckState::Blocked, Some("no_listener"))
        } else {
            (CheckState::NotChecked, Some("needs_admin"))
        }
    } else if listeners.iter().all(|l| l.local_only) {
        (CheckState::Blocked, Some("local_only"))
    } else {
        (CheckState::Ok, None)
    };
    Check::new("listener", state, reason).program(program)
}

/// 연결을 기다리는 프로그램 하나와, 바깥에서 그 포트로 들어올 수 있는지 본 결과
#[derive(Clone, Debug, Serialize)]
pub struct Waiting {
    pub port: u16,
    pub protocol: Proto,
    pub addresses: Vec<String>,
    pub local_only: bool,
    /// 맥은 실행 파일을 감싼 `.app`
    pub program: Option<String>,
    pub diagnosis: Diagnosis,
}

/// 같은 프로그램이 IPv4와 IPv6로 따로 받는 것을 한 줄로 모은다.
pub fn waiting(
    listeners: &[Listener],
    app_of: impl Fn(&str) -> &str,
    diagnose: impl Fn(u16, &[&Listener]) -> Diagnosis,
) -> Vec<Waiting> {
    let app = |l: &Listener| l.program.as_deref().map(|p| app_of(p).to_string());
    let mut groups: Vec<(Option<String>, Vec<&Listener>)> = Vec::new();
    for listener in listeners {
        let program = app(listener);
        let same = groups.iter_mut().find(|(p, group)| {
            *p == program
                && group[0].port == listener.port
                && group[0].protocol == listener.protocol
        });
        match same {
            Some((_, group)) => group.push(listener),
            None => groups.push((program, vec![listener])),
        }
    }
    groups
        .into_iter()
        .map(|(program, group)| Waiting {
            port: group[0].port,
            protocol: group[0].protocol,
            addresses: group.iter().map(|l| l.address.clone()).collect(),
            local_only: group.iter().all(|l| l.local_only),
            program,
            diagnosis: diagnose(group[0].port, &group),
        })
        .collect()
}

/// 화면에 보일 값을 한 번에 읽은 것
#[derive(Debug, Serialize)]
pub struct Overview<S> {
    pub status: S,
    /// 맥에서 포트 규칙(pf)을 읽은 때. 읽지 않았으면 없음
    pub pf_read_at: Option<String>,
    pub waiting: Section<Waiting>,
    pub rules: Section<PortRule>,
    pub apps: Section<App>,
}

pub fn app_name(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
}

/// 견줄 때 쓰는 경로 조각. 방화벽은 같은 경로를 소문자로(윈도우), 한글을 자모로 나눠(맥) 내기도 한다.
fn path_parts(path: &str) -> Vec<String> {
    let text: String = path.nfc().flat_map(char::to_lowercase).collect();
    text.trim_start_matches(r"\\?\unc")
        .trim_start_matches(r"\\?\")
        .split(['/', '\\'])
        .filter(|part| !part.is_empty())
        .map(Into::into)
        .collect()
}

pub fn same_path(a: &str, b: &str) -> bool {
    path_parts(a) == path_parts(b)
}

/// `path`가 `parent`이거나 그 안에 있는지
pub fn inside(path: &str, parent: &str) -> bool {
    path_parts(path).starts_with(&path_parts(parent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_never_counts_unchecked_as_ok() {
        let ok = || Check::new("listener", CheckState::Ok, None);
        let unchecked = Check::new("pf", CheckState::NotChecked, Some("needs_admin"));
        let blocked = Check::new("app_firewall", CheckState::Blocked, None);
        let verdict = |checks| Diagnosis::new(3000, checks).verdict;
        assert_eq!(verdict(vec![ok()]), "firewall_not_cause");
        assert_eq!(
            verdict(vec![ok(), unchecked.clone()]),
            "no_block_in_checked_scope"
        );
        assert_eq!(
            verdict(vec![ok(), unchecked, blocked]),
            "blocked_by_app_firewall"
        );
    }

    #[test]
    fn protocols_are_judged_apart() {
        let listener = |protocol, local_only| Listener {
            port: 53,
            protocol,
            address: "*".into(),
            local_only,
            program: None,
        };
        // UDP만 허용됨
        let diagnose = |here: &[&Listener]| {
            let state = match here.iter().any(|l| l.protocol == Proto::Udp) {
                true => CheckState::Ok,
                false => CheckState::Blocked,
            };
            Diagnosis::new(53, vec![Check::new("allow_rule", state, None)])
        };
        let (udp, tcp) = (listener(Proto::Udp, false), listener(Proto::Tcp, false));
        let worst = Diagnosis::worst(&[&udp, &tcp], diagnose);
        assert_eq!(
            (worst.verdict, worst.protocol),
            ("no_allow_rule", Some(Proto::Tcp))
        );
        let inner = listener(Proto::Tcp, true);
        let worst = Diagnosis::worst(&[&udp, &inner], diagnose);
        assert_eq!(
            (worst.verdict, worst.protocol),
            ("firewall_not_cause", None)
        );
        assert_eq!(Diagnosis::worst(&[], diagnose).verdict, "no_allow_rule");
    }

    #[test]
    fn a_single_switch_is_compared_alone() {
        let now = State::Switches {
            enabled: true,
            block_all: true,
            stealth: false,
        };
        let json = serde_json::to_string(&now).unwrap();
        assert_eq!(serde_json::from_str::<State>(&json).unwrap(), now);
        let old: State = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert!(now.matches(&old, &Change::StealthSet { enabled: false }));
        assert!(!now.matches(&old, &Change::BlockAllSet { enabled: false }));
        assert!(now.matches(&now, &Change::BlockAllSet { enabled: true }));
    }

    #[test]
    fn one_row_for_both_address_families() {
        let listener = |address: &str, program: &str| Listener {
            port: 3000,
            protocol: Proto::Tcp,
            address: address.into(),
            local_only: address == "::1",
            program: Some(program.into()),
        };
        let listeners = [
            listener("0.0.0.0", "/opt/example/a"),
            listener("::1", "/opt/example/a"),
            listener("0.0.0.0", "/opt/example/b"),
        ];
        let rows = waiting(&listeners, |p| p, |port, _| Diagnosis::new(port, vec![]));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].addresses, ["0.0.0.0", "::1"]);
        assert!(!rows[0].local_only);
    }

    #[test]
    fn the_same_path_may_be_written_differently() {
        let app = "C:\\Program Files\\Example\\Remote.exe";
        assert!(same_path(app, "c:\\program files\\example\\remote.exe"));
        assert!(same_path(app, &format!(r"\\?\{app}")));
        assert!(same_path(r"\\?\UNC\nas\a.exe", r"\\nas\a.exe"));
        assert!(inside(app, "c:\\program files\\example"));
        assert!(!inside(app, "c:\\program files\\exam"));
        // 「원격」을 자모로 나눈 글
        let split: String = "/Applications/원격.app".nfd().collect();
        assert!(inside(
            &format!("{split}/Contents/MacOS/r"),
            "/Applications/원격.app"
        ));
    }

    #[test]
    fn change_is_stored_as_action_and_target() {
        let change = Change::PortClose {
            port: 8080,
            protocol: Proto::Both,
        };
        let json = serde_json::to_value(&change).unwrap();
        assert_eq!(json["action"], "port_close");
        assert_eq!(json["target"]["protocol"], "both");
        assert_eq!(serde_json::from_value::<Change>(json).unwrap(), change);
    }
}
