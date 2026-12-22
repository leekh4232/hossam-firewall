//! 방화벽 규칙이 어떤 접속에 맞는지 가리는 계산. 방화벽을 부르지 않는다.

use crate::core::model::{Proto, RuleId};

pub const TCP: i32 = 6;
pub const UDP: i32 = 17;
pub const ANY: i32 = 256;

/// 이 앱이 넣는 규칙 이름의 앞부분. 뒤에 기록 번호와 프로토콜이 붙는다.
pub const PREFIX: &str = "hossam-firewall-";

/// 들어오는 연결 규칙
#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub enabled: bool,
    pub allow: bool,
    pub protocol: i32,
    /// 비었거나 `*`면 모든 포트
    pub ports: String,
    /// 비었으면 모든 프로그램
    pub program: String,
    pub profiles: i32,
    /// 원격 주소나 서비스처럼 이 앱이 견주지 않는 조건이 더 있음
    pub conditional: bool,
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
            _ if self.program.is_empty() => Match::Yes,
            Some(p) if p.eq_ignore_ascii_case(&self.program) => Match::Yes,
            Some(_) => Match::No,
            None => Match::Maybe,
        };
        match (by_port, by_program) {
            (Match::No, _) | (_, Match::No) => Match::No,
            (Match::Yes, Match::Yes) if !self.conditional => Match::Yes,
            _ => Match::Maybe,
        }
    }
}

/// `80,443,5000-5010` 형식. `RPC` 같은 낱말은 포트를 알 수 없다.
fn match_ports(ports: &str, port: u16) -> Match {
    if ports.is_empty() || ports == "*" {
        return Match::Yes;
    }
    let mut result = Match::No;
    for part in ports.split(',').map(str::trim) {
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
    pub record: u64,
    pub allow: bool,
    pub protocols: Vec<i32>,
    pub profiles: i32,
}

/// 이 앱의 규칙이 어떻게 되어야 하는지 정한다.
/// 닫을 때 이 앱의 허용 규칙만 지워도 닫히는 프로토콜(`enough`)에는 차단 규칙을 더하지 않는다.
pub fn wanted(own: &[Own], wish: &Wish, enough: impl Fn(i32) -> bool) -> Vec<Own> {
    let mut rules: Vec<Own> = own
        .iter()
        .filter(|r| r.allow == wish.allow || !wish.protocols.contains(&r.protocol))
        .cloned()
        .collect();
    for &protocol in &wish.protocols {
        let mut same = own.iter().filter(|r| r.protocol == protocol);
        // 다른 네트워크에서 넣은 규칙은 지금 프로필에 효과가 없다.
        let present = same
            .clone()
            .any(|r| r.allow == wish.allow && r.profiles & wish.profiles == wish.profiles);
        if present || (!wish.allow && same.any(|r| r.allow) && enough(protocol)) {
            continue;
        }
        let suffix = match protocol {
            TCP => "-tcp",
            UDP => "-udp",
            _ => "",
        };
        rules.push(Own {
            name: format!("{PREFIX}{}{suffix}", wish.record),
            allow: wish.allow,
            protocol,
            profiles: wish.profiles,
        });
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(ports: &str, program: &str) -> Rule {
        Rule {
            name: "예시 규칙".into(),
            enabled: true,
            allow: false,
            protocol: TCP,
            ports: ports.into(),
            program: program.into(),
            profiles: 2,
            conditional: false,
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
    fn closing_removes_own_allow_before_adding_a_block() {
        let wish = |allow| Wish {
            record: 7,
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
}
