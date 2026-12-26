//! 방화벽 규칙이 어떤 접속에 맞는지 가리는 계산. 방화벽을 부르지 않는다.

use crate::core::model::{App, AppState, Proto, RuleId, Section, Unread, app_name};

pub const TCP: i32 = 6;
pub const UDP: i32 = 17;
pub const ANY: i32 = 256;

/// 모든 프로필(`NET_FW_PROFILE2_ALL`)
pub const ALL_PROFILES: i32 = i32::MAX;

/// 이 앱이 넣는 규칙 이름의 앞부분. 뒤에 기록 번호, 넣은 때, 프로토콜이 붙는다.
pub const PREFIX: &str = "hossam-firewall-";
/// 재부팅까지만 둘 규칙. 이름이 곧 기록이라 부팅 때 이 이름만 보고 지운다.
const TEMPORARY: &str = "hossam-firewall-temp-";

pub fn temporary(name: &str) -> bool {
    name.starts_with(TEMPORARY)
}

/// 들어오는 규칙 전체와, 통째로 못 읽은 규칙
pub struct Rules {
    pub list: Vec<Rule>,
    pub skipped: Vec<Unread>,
}

impl Rules {
    /// 켜진 규칙 가운데 `fields`를 모두 읽은 것과, 못 읽은 속성
    pub fn enabled_with(&self, fields: &[&str]) -> (Vec<&Rule>, Vec<Unread>) {
        let (lacking, known): (Vec<_>, Vec<_>) = self
            .list
            .iter()
            .filter(|r| r.enabled)
            .partition(|r| r.lacks(fields));
        let mut unread = self.skipped.clone();
        unread.extend(lacking.into_iter().flat_map(|r| r.unread.clone()));
        (known, unread)
    }
}

/// 들어오는 연결 규칙
#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    /// 허용인지 차단인지 못 읽었으면 없음
    pub allow: Option<bool>,
    pub protocol: i32,
    /// 번호, 범위, `Teredo` 같은 이름을 쉼표로 이은 것. 비었거나 `*`면 모든 포트
    pub ports: String,
    /// 비었으면 모든 프로그램. 다만 `store`면 어느 스토어 앱의 것인지 모름
    pub program: String,
    /// 스토어 앱 하나의 규칙
    pub store: bool,
    pub profiles: i32,
    /// 원격 주소, 서비스, 사용자처럼 이 앱이 견주지 않는 조건이 더 있음
    pub conditional: bool,
    /// 못 읽은 속성. 그 속성의 값은 가장 넓게 잡아 둔 것이다.
    pub unread: Vec<Unread>,
}

#[derive(Clone, Copy)]
pub enum Target<'a> {
    Port(u16),
    Program(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Match {
    Yes,
    No,
    /// 조건을 확인하지 못함
    Maybe,
}

impl Rule {
    pub fn own(&self) -> bool {
        self.name.starts_with(PREFIX)
    }

    pub fn id(&self) -> RuleId {
        RuleId {
            name: self.name.clone(),
            program: self.program.clone(),
            protocol: self.protocol,
            ports: self.ports.clone(),
        }
    }

    pub fn as_own(&self) -> Option<Own> {
        Some(Own {
            name: self.own().then(|| self.name.clone())?,
            allow: self.allow?,
            protocol: self.protocol,
            profiles: self.profiles,
        })
    }

    pub fn lacks(&self, fields: &[&str]) -> bool {
        self.unread.iter().any(|u| fields.contains(&u.field))
    }

    /// 허용(차단) 규칙이거나, 어느 쪽인지 못 읽어 그럴 수 있음
    pub fn may_be(&self, allow: bool) -> bool {
        self.allow.is_none_or(|a| a == allow)
    }

    pub fn may_be_for(&self, program: &str) -> bool {
        self.program.eq_ignore_ascii_case(program) || self.lacks(&["program"])
    }

    pub fn any_program(&self) -> bool {
        self.program.is_empty() && !self.store
    }

    pub fn is_block_in(&self, ids: &[RuleId]) -> bool {
        self.allow == Some(false) && self.unread.is_empty() && ids.contains(&self.id())
    }

    /// 이 앱이 연 것을 닫아도 그 포트나 프로그램으로 들어오게 할 수 있는 허용 규칙인지.
    /// 어느 프로필에서든, 일부 접속만 받게 하는 것이라도 센다.
    pub fn may_let_in(&self, target: Target, protocol: i32) -> bool {
        let open = match target {
            Target::Port(port) => self.matches(port, protocol, None, ALL_PROFILES) != Match::No,
            Target::Program(program) => {
                self.may_be_for(program) || (self.any_program() && self.proto().is_some())
            }
        };
        self.enabled && !self.own() && self.may_be(true) && open
    }

    pub fn all_ports(&self) -> bool {
        self.ports.is_empty() || self.ports == "*"
    }

    pub fn proto(&self) -> Option<Proto> {
        match self.protocol {
            TCP => Some(Proto::Tcp),
            UDP => Some(Proto::Udp),
            ANY => Some(Proto::Both),
            _ => None,
        }
    }

    pub fn matches(&self, port: u16, protocol: i32, program: Option<&str>, profiles: i32) -> Match {
        if !self.enabled
            || self.profiles & profiles == 0
            || (self.protocol != ANY && self.protocol != protocol)
        {
            return Match::No;
        }
        let by_port = match_ports(&self.ports, port);
        let by_program = match program {
            _ if self.any_program() => Match::Yes,
            Some(p) if self.store && !is_store_app(p) => Match::No,
            _ if self.store => Match::Maybe,
            Some(p) if p.eq_ignore_ascii_case(&self.program) => Match::Yes,
            Some(_) => Match::No,
            None => Match::Maybe,
        };
        match (by_port, by_program) {
            (Match::No, _) | (_, Match::No) => Match::No,
            (Match::Yes, Match::Yes) if !self.conditional && self.unread.is_empty() => Match::Yes,
            _ => Match::Maybe,
        }
    }
}

/// 스토어 앱은 이 두 폴더에만 설치된다.
fn is_store_app(program: &str) -> bool {
    let program = program.to_lowercase();
    ["\\windowsapps\\", "\\systemapps\\"]
        .iter()
        .any(|folder| program.contains(folder))
}

/// 방화벽은 이름으로 된 포트를 `Teredo,`처럼 쉼표를 붙여 낸다. 빈 칸을 빼고 다시 잇는다.
pub fn tidy_ports(ports: &str) -> String {
    let parts: Vec<_> = ports
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    parts.join(",")
}

/// `80,443,5000-5010` 형식. `RPC` 같은 이름은 포트 번호를 알 수 없다.
fn match_ports(ports: &str, port: u16) -> Match {
    if ports.is_empty() || ports == "*" {
        return Match::Yes;
    }
    let mut result = Match::No;
    for part in ports.split(',') {
        let (from, to) = part.split_once('-').unwrap_or((part, part));
        match (from.parse::<u16>(), to.parse::<u16>()) {
            (Ok(from), Ok(to)) if (from..=to).contains(&port) => return Match::Yes,
            (Ok(_), Ok(_)) => {}
            _ => result = Match::Maybe,
        }
    }
    result
}

/// 기록에 적는 이 앱의 규칙. `허용 여부:프로토콜:프로필:이름` 형식이다.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Own {
    pub name: String,
    pub allow: bool,
    pub protocol: i32,
    pub profiles: i32,
}

impl Own {
    pub fn temporary(&self) -> bool {
        temporary(&self.name)
    }

    pub fn encode(&self) -> String {
        let action = if self.allow { "allow" } else { "block" };
        format!("{action}:{}:{}:{}", self.protocol, self.profiles, self.name)
    }

    pub fn decode(text: &str) -> Option<Self> {
        let mut parts = text.splitn(4, ':');
        Some(Self {
            allow: match parts.next()? {
                "allow" => true,
                "block" => false,
                _ => return None,
            },
            protocol: parts.next()?.parse().ok()?,
            profiles: parts.next()?.parse().ok()?,
            name: parts.next().filter(|n| n.starts_with(PREFIX))?.into(),
        })
    }
}

/// 규칙 하나를 더할 때의 값
pub struct Wish {
    /// 이름에 넣는 값. 기록 번호만으로는 다른 사용자의 규칙과 이름이 겹칠 수 있다.
    pub tag: String,
    pub keep: bool,
    pub allow: bool,
    pub protocols: Vec<i32>,
    pub profiles: i32,
}

/// 이 앱의 규칙이 어떻게 되어야 하는지 정한다.
/// 「재부팅까지」 닫을 때 「계속」 허용 규칙은 두고 차단 규칙을 더해, 재부팅하면 원래대로 열리게 한다.
/// 이 앱의 허용 규칙만 지워도 닫히는 프로토콜(`enough`)에는 차단 규칙을 더하지 않는다.
pub fn wanted(own: &[Own], wish: &Wish, enough: impl Fn(i32) -> bool) -> Vec<Own> {
    let stays = |r: &Own| {
        let same = r.allow == wish.allow;
        !wish.protocols.contains(&r.protocol)
            || if r.temporary() {
                same && !wish.keep
            } else {
                same || !wish.keep
            }
    };
    let mut rules: Vec<Own> = own.iter().filter(|r| stays(r)).cloned().collect();
    for &protocol in &wish.protocols {
        let allowed = |rules: &[Own]| rules.iter().any(|r| r.allow && r.protocol == protocol);
        // 다른 네트워크에서 넣은 규칙은 지금 프로필에 효과가 없다.
        let present = rules.iter().any(|r| {
            r.protocol == protocol
                && r.allow == wish.allow
                && r.profiles & wish.profiles == wish.profiles
        });
        let closed = !wish.allow && allowed(own) && !allowed(&rules) && enough(protocol);
        if present || closed {
            continue;
        }
        let prefix = if wish.keep { PREFIX } else { TEMPORARY };
        let suffix = match protocol {
            TCP => "-tcp",
            UDP => "-udp",
            _ => "",
        };
        rules.push(Own {
            name: format!("{prefix}{}{suffix}", wish.tag),
            allow: wish.allow,
            protocol,
            profiles: wish.profiles,
        });
    }
    rules
}

/// 규칙에 적힌 앱과 그 상태. 지금 네트워크(`current`)에 조건 없이 맞는 규칙을 앞세운다.
/// 그런 규칙이 없으면 조건이 붙은 것, 다른 프로필의 것 순으로 쓰고 그렇다고 적는다.
pub fn apps(rules: &Rules, current: i32, skip: impl Fn(&str) -> bool) -> Section<App> {
    let shown = ["direction", "enabled", "action", "program"];
    let (rules, unread) = rules.enabled_with(&shown);
    let mut found: Vec<(u8, App)> = Vec::new();
    for rule in rules {
        // `System`은 커널이라 파일이 없고, 허용하거나 차단할 수 없다.
        if !rule.program.contains('\\') || skip(&rule.program) {
            continue;
        }
        let (rank, limited) = if rule.profiles & current == 0 {
            (2, Some("other_profile"))
        } else if rule.conditional {
            (1, Some("conditional"))
        } else {
            (0, None)
        };
        let state = if rule.allow == Some(true) {
            AppState::Allowed
        } else {
            AppState::Blocked
        };
        let same = |(_, a): &&mut (u8, App)| {
            let path = a.path.as_deref();
            path.is_some_and(|p| p.eq_ignore_ascii_case(&rule.program))
        };
        match found.iter_mut().find(same) {
            Some((best, app)) => {
                // 같은 자리에서는 차단 규칙이 허용 규칙보다 우선한다.
                if rank < *best || (rank == *best && state == AppState::Blocked) {
                    *best = rank;
                    app.state = state;
                    app.limited = limited;
                }
            }
            None => {
                let app = App {
                    name: app_name(&rule.program).into(),
                    path: Some(rule.program.clone()),
                    state,
                    limited,
                };
                found.push((rank, app));
            }
        }
    }
    let mut apps: Vec<App> = found.into_iter().map(|(_, app)| app).collect();
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    Section::with_unread(apps, unread)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(ports: &str, program: &str) -> Rule {
        Rule {
            name: "예시 규칙".into(),
            enabled: true,
            allow: Some(false),
            protocol: TCP,
            ports: ports.into(),
            program: program.into(),
            store: false,
            profiles: 2,
            conditional: false,
            unread: vec![],
        }
    }

    #[test]
    fn matches_ports_programs_and_profiles() {
        let server = "C:\\Example\\ExampleServer.exe";
        let any = rule("", "c:\\example\\exampleserver.exe");
        assert_eq!(any.matches(3000, TCP, Some(server), 2), Match::Yes);
        assert_eq!(any.matches(3000, TCP, None, 2), Match::Maybe);
        assert_eq!(any.matches(3000, UDP, Some(server), 2), Match::No);
        assert_eq!(any.matches(3000, TCP, Some(server), 4), Match::No);
        assert_eq!(
            rule("80,5000-5010", "").matches(5005, TCP, None, 2),
            Match::Yes
        );
        assert_eq!(rule("80", "").matches(5005, TCP, None, 2), Match::No);
        assert_eq!(rule("RPC", "").matches(5005, TCP, None, 2), Match::Maybe);
        let mut conditional = rule("80", "");
        conditional.conditional = true;
        assert_eq!(conditional.matches(80, TCP, None, 2), Match::Maybe);
    }

    #[test]
    fn store_app_rules_are_not_for_every_program() {
        let store = Rule {
            allow: Some(true),
            protocol: ANY,
            store: true,
            ..rule("", "")
        };
        let server = "C:\\Example\\Server.exe";
        let app = "C:\\Program Files\\WindowsApps\\Example\\App.exe";
        assert_eq!(store.matches(8080, TCP, Some(server), 2), Match::No);
        assert_eq!(store.matches(8080, TCP, Some(app), 2), Match::Maybe);
        assert_eq!(store.matches(8080, TCP, None, 2), Match::Maybe);
        assert!(!store.may_let_in(Target::Program(server), ANY));
    }

    #[test]
    fn named_ports_are_not_numbers() {
        assert_eq!(tidy_ports("Ply2Disc,"), "Ply2Disc");
        assert_eq!(tidy_ports("80, 5000-5010,"), "80,5000-5010");
        assert_eq!(tidy_ports("*"), "*");
        for name in ["Ply2Disc", "IPHTTPS", "Teredo", "RPC", "RPC-EPMap", "mDNS"] {
            assert_eq!(rule(name, "").matches(443, TCP, None, 2), Match::Maybe);
        }
        let mixed = rule("80,RPC-EPMap", "");
        assert_eq!(mixed.matches(80, TCP, None, 2), Match::Yes);
        assert_eq!(mixed.matches(135, TCP, None, 2), Match::Maybe);
    }

    #[test]
    fn unread_values_are_never_taken_as_a_match() {
        let unread = |field| Unread {
            rule: "예시 규칙".into(),
            field,
            reason: "예시 오류".into(),
        };
        let mut broken = rule("", "");
        broken.unread.push(unread("local_ports"));
        assert_eq!(broken.matches(80, TCP, None, 2), Match::Maybe);
        assert_eq!(broken.matches(80, UDP, None, 2), Match::No);

        let rules = Rules {
            list: vec![rule("80", ""), broken],
            skipped: vec![unread("rule")],
        };
        let (known, missing) = rules.enabled_with(&["local_ports"]);
        assert_eq!(known.len(), 1);
        assert_eq!(missing, [unread("rule"), unread("local_ports")]);
    }

    #[test]
    fn closing_removes_own_allow_before_adding_a_block() {
        let wish = |allow| Wish {
            tag: "7".into(),
            keep: true,
            allow,
            protocols: vec![TCP],
            profiles: 2,
        };
        let opened = wanted(&[], &wish(true), |_| true);
        assert_eq!(opened[0].name, "hossam-firewall-7-tcp");
        assert_eq!(Own::decode(&opened[0].encode()).as_ref(), Some(&opened[0]));
        assert!(wanted(&opened, &wish(false), |_| true).is_empty());
        assert!(!wanted(&opened, &wish(false), |_| false)[0].allow);
        assert!(!wanted(&[], &wish(false), |_| true)[0].allow);
    }

    #[test]
    fn temporary_rules_are_named_for_the_boot_task() {
        let wish = |allow, keep| Wish {
            tag: "9".into(),
            keep,
            allow,
            protocols: vec![TCP],
            profiles: 2,
        };
        let opened = wanted(&[], &wish(true, false), |_| true);
        assert_eq!(opened[0].name, "hossam-firewall-temp-9-tcp");
        assert!(opened[0].temporary());
        // 「계속」으로 다시 열면 임시 규칙을 바꿔 넣는다.
        let kept = wanted(&opened, &wish(true, true), |_| true);
        assert!(kept.len() == 1 && !kept[0].temporary());
        // 임시로 닫으면 계속 허용은 남고, 부팅 때 지울 차단만 더해진다.
        let closed = wanted(&kept, &wish(false, false), |_| true);
        assert_eq!(closed[0], kept[0]);
        assert!(closed.len() == 2 && !closed[1].allow && closed[1].temporary());
        assert_eq!(wanted(&closed, &wish(true, false), |_| true), kept);
    }

    #[test]
    fn any_other_allow_rule_may_keep_it_open() {
        let server = "C:\\Example\\Server.exe";
        let allow = |ports: &str, program: &str| Rule {
            allow: Some(true),
            ..rule(ports, program)
        };
        let port = |r: &Rule| r.may_let_in(Target::Port(8080), TCP);
        // 프로그램 단위 허용, 다른 프로필의 허용, 조건이 붙은 허용
        assert!(port(&allow("", server)));
        assert!(port(&Rule {
            profiles: 4,
            ..allow("8080", "")
        }));
        assert!(port(&Rule {
            conditional: true,
            ..allow("8080", "")
        }));
        assert!(!port(&allow("80", "")));
        assert!(!port(&rule("8080", "")));
        assert!(!port(&Rule {
            enabled: false,
            ..allow("8080", "")
        }));
        assert!(!port(&Rule {
            name: format!("{PREFIX}1"),
            ..allow("8080", "")
        }));

        let program = |r: &Rule| r.may_let_in(Target::Program(server), ANY);
        assert!(program(&allow("8080", "")));
        assert!(program(&allow("", "c:\\example\\server.exe")));
        assert!(!program(&allow("", "C:\\Example\\Other.exe")));
        assert!(!program(&Rule {
            protocol: 1,
            ..allow("", "")
        }));
    }

    #[test]
    fn apps_show_the_rule_for_this_network_first() {
        let app = |name: &str, allow, profiles, conditional| Rule {
            allow: Some(allow),
            profiles,
            conditional,
            ..rule("", &format!("C:\\Example\\{name}.exe"))
        };
        let rules = Rules {
            list: vec![
                app("a", false, 4, false),
                app("a", true, 2, false),
                app("b", false, 4, false),
                app("c", true, 2, true),
                app("c", false, 2, true),
                app("d", true, 2, false),
                app("d", false, 6, false),
                app("system", true, 2, false),
                rule("80", "System"),
            ],
            skipped: vec![],
        };
        let apps = apps(&rules, 2, |p| p.contains("system")).items;
        let found: Vec<_> = apps.iter().map(|a| (a.state, a.limited)).collect();
        assert_eq!(
            found,
            [
                (AppState::Allowed, None),
                (AppState::Blocked, Some("other_profile")),
                (AppState::Blocked, Some("conditional")),
                (AppState::Blocked, None),
            ]
        );
    }
}
