//! pf 규칙 읽기와 이 앱의 앵커 바꾸기

use std::sync::Mutex;

use chrono::{Local, SecondsFormat};

use super::listeners;
use super::root::{self, WATCH};
use crate::core::error::{Error, Result};
use crate::core::model::{Listener, PortRule, Proto, State};
use crate::core::protect::{self, Item, found_error};
use crate::core::{Goal, changed_elsewhere};

const ANCHOR: &str = "com.apple/hossam-firewall";

/// 시험에서는 이 부분만 가짜 도구와 임시 폴더로 바꾼다.
const PATHS: &str = r#"PFCTL=/sbin/pfctl
LSOF=/usr/sbin/lsof
DIR="/Library/Application Support/hossam-firewall"
PLIST=/Library/LaunchDaemons/hossam-firewall.keep.plist
TOKEN=/var/run/hossam-firewall.pf-token
"#;

const DUMP: &str = r#"
dump() {
  echo "@@info"; "$PFCTL" -s info 2>/dev/null
  echo "@@anchor"; "$PFCTL" -s rules 2>/dev/null || echo "@@error"
  "$PFCTL" -v -s Anchors 2>/dev/null | while read -r a; do
    echo "@@anchor $a"; "$PFCTL" -a "$a" -s rules 2>/dev/null || echo "@@error"
  done
  echo "@@boot"; cat "$DIR/keep.conf" 2>/dev/null
}
"#;

const READ: &str = r#"
dump
echo "@@listeners"; "$LSOF" -nP -iTCP -sTCP:LISTEN -iUDP -F pPn 2>/dev/null
exit 0
"#;

/// 인자: 할 일, 포트, 프로토콜 목록, 되돌릴 상태, 기대하는 지금 상태, 권한을 얻은 뒤 다시 볼 보호 앱(없으면 빈 글).
/// 상태는 `종류/프로토콜 ` 토큰을 이어 적는다. temp·keep은 앵커, boot는 부팅 때 읽는 파일이다.
/// 도중에 실패하면 처음 상태로 되돌리고, 남은 상태를 알린 뒤 끝낸다.
/// keep인 포트를 「재부팅까지」만 열면 앵커에서만 지우고 boot는 남긴다.
const SET: &str = r#"
op=$1 port=$2 protos=$3 want=$4 expect=$5; shift 5
A=com.apple/hossam-firewall
rules() {
  case $1 in
    boot) cat "$DIR/keep.conf" 2>/dev/null ;;
    *) "$PFCTL" -a "$A-$1" -s rules 2>/dev/null ;;
  esac
}
state() {
  for kind in temp keep boot; do for p in tcp udp; do
    if rules $kind | grep -q " proto $p from any to any port = $port *\$"; then printf '%s/%s ' $kind $p; fi
  done; done
}
has() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }
put() {
  body=$(rules $1 | grep "^block" | grep -v " port = $port *\$"
    for p in $2; do echo "block drop in quick on ! lo0 proto $p from any to any port = $port"; done)
  if [ $1 != boot ]; then
    if [ -n "$body" ]; then printf '%s\n' "$body" | "$PFCTL" -q -a "$A-$1" -f -
    else "$PFCTL" -q -a "$A-$1" -F rules; fi
    return
  fi
  if [ -z "$body" ]; then rm -f "$DIR/keep.conf" "$PLIST"; return; fi
  mkdir -p "$DIR" && chown root:wheel "$DIR" && chmod 755 "$DIR" || return
  if ! printf '%s\n' "$body" > "$DIR/keep.conf.new" || ! mv -f "$DIR/keep.conf.new" "$DIR/keep.conf"; then
    rm -f "$DIR/keep.conf.new"; return 1
  fi
  if ! plist > "$PLIST.new" || ! mv -f "$PLIST.new" "$PLIST"; then rm -f "$PLIST.new"; return 1; fi
}
# pf를 켠 토큰을 남겨, 규칙이 모두 없어지면 반납할 수 있게 한다.
plist() {
  cat <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>hossam-firewall.keep</string>
<key>ProgramArguments</key><array>
<string>/bin/sh</string><string>-c</string>
<string>/sbin/pfctl -E -a $A-keep -f "$DIR/keep.conf" 2&gt;&amp;1 | /usr/bin/sed -n 's/^Token : //p' &gt; $TOKEN</string>
</array>
<key>RunAtLoad</key><true/>
</dict></plist>
END
}

i=0
for app in "$@"; do
  if [ -n "$app" ]; then while IFS= read -r p; do
    if inside "$p" "$app"; then found $i; fi
  done <<END
$(holders "$port")
END
  fi
  i=$((i + 1))
done
"$PFCTL" -s info >/dev/null 2>&1 || { echo "pfctl failed"; exit 1; }
cur=$(state)
echo "@@state $cur"
finish() { echo "@@state $(state)"; dump; exit $1; }
if [ "$op" = set ]; then
  if [ "$cur" != "$expect" ]; then finish 5; fi
else
  want=
  for kind in temp keep boot; do for p in tcp udp; do
    on=
    if has "$cur" $kind/$p; then on=1; fi
    if has "$protos" $p; then
      case $op:$kind in
        open:temp|open:keep|open-keep:*|close-keep:temp) on= ;;
        close-keep:*) on=1 ;;
        close:temp) if ! has "$cur" keep/$p; then on=1; fi ;;
      esac
    fi
    if [ -n "$on" ]; then want="$want$kind/$p "; fi
  done; done
fi
move() {
  from=$(state)
  for kind in temp keep boot; do
    have= need=
    for p in tcp udp; do
      if has "$from" $kind/$p; then have="$have $p"; fi
      if has "$1" $kind/$p; then need="$need $p"; fi
    done
    if [ "$have" != "$need" ]; then put $kind "$need" || { echo "$kind rules failed"; return 1; }; fi
  done
}
# pf는 참조 토큰으로 켜고, 이 앱의 규칙이 모두 없어지면 반납한다.
# 토큰을 /var/run에 두어 재부팅하면 규칙과 함께 사라지게 한다.
hold() {
  if [ -n "$(rules temp; rules keep)" ]; then
    if [ ! -s "$TOKEN" ] || ! "$PFCTL" -s info 2>/dev/null | grep -q '^Status: Enabled'; then
      token=$("$PFCTL" -E 2>&1 | sed -n 's/^Token : //p')
      if [ -z "$token" ]; then echo "pf enable failed"; return 1; fi
      echo "$token" > "$TOKEN"
    fi
  elif [ -f "$TOKEN" ]; then
    "$PFCTL" -q -X "$(cat "$TOKEN")" >/dev/null 2>&1
    rm -f "$TOKEN"
  fi
}
# 폴더를 못 쓰는 것처럼 되돌리기도 막힐 수 있어, 한 갈래가 실패해도 나머지는 되돌린다.
back() { move "$cur" >/dev/null; hold >/dev/null; finish 1; }
move "$want" && hold || back
if [ "$(state)" != "$want" ]; then echo "rules differ after change"; back; fi
finish 0
"#;

/// 「계속」을 고르면 만드는 파일
pub const KEEP_FILES: [&str; 2] = [
    "/Library/Application Support/hossam-firewall/keep.conf",
    "/Library/LaunchDaemons/hossam-firewall.keep.plist",
];

#[derive(Clone, Debug, Default)]
pub struct Pf {
    /// 읽지 못했으면 `None`
    pub enabled: Option<bool>,
    pub rules: Vec<PortRule>,
    /// 「계속」으로 닫고 「재부팅까지」만 연 포트. 지금은 막지 않고 재부팅하면 다시 막는다.
    pub reopened: Vec<PortRule>,
    /// 뜻을 확신하지 못한 규칙이나 읽지 못한 앵커가 있음
    pub incomplete: bool,
}

impl Pf {
    pub fn blocking(&self, port: u16, protocols: &[Proto]) -> Vec<String> {
        let port = port.to_string();
        let mut sources: Vec<String> = self
            .rules
            .iter()
            .filter(|r| r.port == port && protocols.contains(&r.protocol))
            .map(|r| r.source.clone())
            .collect();
        sources.dedup();
        sources
    }

    /// 부팅 때 다시 막을 포트. 이 앱이 지금도 막고 있으면 그 규칙이 재부팅 뒤에도 이어지는 것이다.
    fn add_boot(&mut self, protocol: Proto, port: String) {
        let mut closed = false;
        for rule in &mut self.rules {
            if rule.own && rule.port == port && rule.protocol == protocol {
                rule.keep = true;
                closed = true;
            }
        }
        if !closed {
            self.reopened.push(PortRule {
                port,
                protocol,
                blocks: false,
                own: true,
                source: KEEP_FILES[0].into(),
                keep: true,
            });
        }
    }
}

pub struct PortSet {
    pub before: State,
    pub after: Option<State>,
    pub result: Result<Vec<&'static str>>,
}

/// 관리자 권한으로 읽은 값
#[derive(Clone)]
pub struct Reading {
    pub at: String,
    pub pf: Pf,
    /// 권한 없이는 안 보이는, 다른 사용자의 연결 대기. 포트를 바꾸면서 규칙만 읽었으면 없음
    pub hidden: Option<Vec<Listener>>,
}

/// 읽을 때마다 인증이 필요해 마지막으로 읽은 값을 앱이 끝날 때까지 둔다.
static LAST: Mutex<Option<Reading>> = Mutex::new(None);

pub fn last() -> Option<Reading> {
    LAST.lock().ok()?.clone()
}

fn remember(pf: Option<Pf>, hidden: Option<Vec<Listener>>) {
    if let Ok(mut last) = LAST.lock() {
        *last = pf.map(|pf| Reading {
            at: Local::now().to_rfc3339_opts(SecondsFormat::Secs, false),
            pf,
            hidden,
        });
    }
}

pub fn read() -> Result<()> {
    let script = [PATHS, DUMP, READ].concat();
    let text = root::run("포트 규칙을 읽습니다.", &script, &[], "")?
        .ok("pf_read_failed", "포트 규칙을 읽지 못했습니다.")?;
    let (dump, lsof) = text.split_once("@@listeners\n").unwrap_or((&text, ""));
    let visible = listeners::read();
    let mut hidden = listeners::parse(lsof, listeners::program);
    hidden.retain(|l| !visible.contains(l));
    remember(Some(parse_dump(dump)), Some(hidden));
    Ok(())
}

pub fn set_port(
    port: u16,
    protocol: Proto,
    open: bool,
    keep: bool,
    goal: &Goal,
    watch: &[Item],
) -> Result<PortSet> {
    let op = match (goal, open, keep) {
        (Goal::Restore { .. }, ..) => "set",
        (_, true, false) => "open",
        (_, true, true) => "open-keep",
        (_, false, false) => "close",
        (_, false, true) => "close-keep",
    };
    let (want, expect) = match goal {
        Goal::Do => (String::new(), String::new()),
        Goal::Restore { expect, want } => (tokens(want), tokens(expect)),
    };
    let protocols: Vec<_> = protocol.parts().iter().map(|p| p.name()).collect();
    let verb = match (goal, open) {
        (Goal::Restore { .. }, _) => "되돌립니다",
        (_, true) => "엽니다",
        (_, false) => "닫습니다",
    };
    let apps = watch.iter().map(|item| match item {
        Item::App { path, .. } => protect::real(path),
        Item::Port { .. } => String::new(),
    });
    let args = [
        op.into(),
        port.to_string(),
        protocols.join(" "),
        want,
        expect,
    ];
    let args: Vec<String> = args.into_iter().chain(apps).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let script = [PATHS, WATCH, DUMP, SET].concat();
    let out = root::run(
        &format!("{port}번 포트({})를 {verb}.", protocol.label()),
        &script,
        &args,
        "",
    )?;
    if let Some(item) = out.found(watch) {
        return Err(found_error(item));
    }
    let mut states = out
        .text
        .lines()
        .filter_map(|l| l.strip_prefix("@@state "))
        .map(parse_state);
    let Some(before) = states.next() else {
        out.ok("pf_failed", "포트 규칙을 바꾸지 못했습니다.")?;
        return Err(Error::failed("pf_failed", "pfctl 출력을 읽지 못했습니다."));
    };
    let after = states.next();
    // 바꾸다 멈췄으면 전에 읽은 값을 믿지 않는다.
    let pf = after.is_some().then(|| parse_dump(&out.text));
    remember(pf, last().and_then(|r| r.hidden));
    let result = match (out.code, goal) {
        (5, Goal::Restore { expect, .. }) => Err(changed_elsewhere(expect, &before)),
        _ => {
            let pf = parse_dump(&out.text);
            out.ok("pf_failed", "포트 규칙을 바꾸지 못했습니다.")
                .map(|_| {
                    let still = !pf.blocking(port, protocol.parts()).is_empty();
                    if open && still {
                        vec!["still_blocked_by_other_rule"]
                    } else {
                        vec![]
                    }
                })
        }
    };
    Ok(PortSet {
        before,
        after,
        result,
    })
}

fn parse_state(text: &str) -> State {
    let rules: Vec<String> = text.split_whitespace().map(Into::into).collect();
    State::Port {
        blocked: rules.iter().any(|r| !r.starts_with("boot/")),
        rules,
    }
}

fn tokens(state: &State) -> String {
    match state {
        State::Port { rules, .. } => rules.iter().map(|r| format!("{r} ")).collect(),
        _ => String::new(),
    }
}

fn parse_dump(text: &str) -> Pf {
    let mut pf = Pf::default();
    let mut anchor = String::new();
    let mut boot = false;
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("Status: ") {
            pf.enabled = match rest.split_whitespace().next() {
                Some("Enabled") => Some(true),
                Some("Disabled") => Some(false),
                _ => None,
            };
        } else if let Some(name) = line.strip_prefix("@@anchor") {
            anchor = name.trim().into();
        } else if line == "@@boot" {
            boot = true;
        } else if boot {
            if let Block::Port(protocol, port) = parse_block(line) {
                pf.add_boot(protocol, port.to_string());
            }
        } else if line == "@@error" {
            pf.incomplete = true;
        } else if line.starts_with("block") {
            match parse_block(line) {
                Block::Port(protocol, port) => pf.rules.push(PortRule {
                    port: port.to_string(),
                    protocol,
                    blocks: true,
                    own: anchor.starts_with(ANCHOR),
                    source: if anchor.is_empty() {
                        "pf.conf".into()
                    } else {
                        anchor.clone()
                    },
                    keep: anchor.ends_with("-keep"),
                }),
                Block::Unrelated => {}
                Block::Unknown => pf.incomplete = true,
            }
        }
    }
    pf
}

#[derive(Debug, PartialEq)]
enum Block {
    Port(Proto, u16),
    /// 나가는 연결이나 ICMP처럼 포트와 관계없는 규칙
    Unrelated,
    Unknown,
}

fn parse_block(line: &str) -> Block {
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.contains(&"out") {
        return Block::Unrelated;
    }
    let Some(at) = words.iter().position(|w| *w == "proto") else {
        return Block::Unknown;
    };
    let protocol = match words.get(at + 1) {
        Some(&"tcp") => Proto::Tcp,
        Some(&"udp") => Proto::Udp,
        Some(_) => return Block::Unrelated,
        None => return Block::Unknown,
    };
    // 모든 곳에서 오는 접속을 바로 막는 규칙만 막음으로 센다.
    let head = &words[1..at];
    let head: Vec<&str> = head
        .iter()
        .copied()
        .filter(|w| !matches!(*w, "drop" | "return"))
        .collect();
    let everywhere = matches!(
        head[..],
        ["in", "quick"] | ["in", "quick", "on", "!", "lo0"]
    );
    match &words[at + 2..] {
        ["from", "any", "to", "any", "port", "=", port] if everywhere => port
            .parse()
            .map_or(Block::Unknown, |port| Block::Port(protocol, port)),
        _ => Block::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    #[test]
    fn reads_rules_of_this_app_and_others() {
        let pf = parse_dump(
            "@@info\nStatus: Enabled for 0 days 01:02:03\n@@anchor\nanchor \"com.apple/*\" all\n\
             @@anchor com.apple/hossam-firewall-temp\n\
             block drop in quick on ! lo0 proto tcp from any to any port = 8080\n\
             @@anchor com.apple/port-5432\n\
             block drop in quick on ! lo0 proto udp from any to any port = 5432\n\
             @@anchor com.apple/250.ApplicationFirewall\n\
             block drop in inet proto icmp all icmp-type echoreq\n",
        );
        assert_eq!(pf.enabled, Some(true));
        assert!(!pf.incomplete);
        assert_eq!(pf.rules.len(), 2);
        assert!(pf.rules[0].own && !pf.rules[1].own);
        assert_eq!(pf.blocking(5432, &[Proto::Udp]), ["com.apple/port-5432"]);
        assert!(pf.blocking(5432, &[Proto::Tcp]).is_empty());
    }

    #[test]
    fn unsure_rules_are_not_guessed() {
        for line in [
            "block drop in all",
            "block drop in quick on en0 proto tcp from any to any port = 80",
            "block drop in quick proto tcp from 192.0.2.1 to any port = 80",
            "block drop in quick proto tcp from any to any port 80:90",
        ] {
            assert_eq!(parse_block(line), Block::Unknown, "{line}");
        }
        assert_eq!(parse_block("block drop out all"), Block::Unrelated);
    }

    #[test]
    fn ports_closed_again_at_boot_are_listed_apart() {
        let rule = |port| {
            format!("block drop in quick on ! lo0 proto tcp from any to any port = {port}\n")
        };
        let pf = parse_dump(&format!(
            "@@anchor com.apple/hossam-firewall-temp\n{}@@anchor com.apple/hossam-firewall-keep\n{}@@boot\n{}{}{}",
            rule(1),
            rule(2),
            rule(1),
            rule(2),
            rule(3)
        ));
        assert!(pf.rules.len() == 2 && pf.rules.iter().all(|r| r.keep));
        let ports: Vec<_> = pf.reopened.iter().map(|r| r.port.as_str()).collect();
        assert_eq!(ports, ["3"]);
        assert!(pf.blocking(3, &[Proto::Tcp]).is_empty());
    }

    /// 가짜 pfctl로 앵커 바꾸기 스크립트를 돌린다. 실제 pf는 부르지 않는다.
    struct Fake(PathBuf);

    impl Fake {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("hf-pf-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let fake = dir.join("pfctl");
            fs::write(
                &fake,
                r#"#!/bin/sh
d=$(dirname "$0"); a=main
while [ $# -gt 0 ]; do case $1 in
  -a) a=$(echo "$2" | tr / _); shift ;;
  -s) show=$2; shift ;;
  -f) cat > "$d/$a.rules"; exit ;;
  -F) rm -f "$d/$a.rules"; exit ;;
  -E) [ -f "$d/broken" ] && exit 1; touch "$d/on"; echo "Token : 42" >&2; exit ;;
  -X) [ "$2" = 42 ] && rm "$d/on"; exit ;;
esac; shift; done
case $show in
  info) [ -f "$d/on" ] && echo "Status: Enabled for 0 days" || echo "Status: Disabled" ;;
  rules) cat "$d/$a.rules" 2>/dev/null ;;
esac
exit 0
"#,
            )
            .unwrap();
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
            Self(dir)
        }

        fn run<const N: usize>(&self, args: [&str; N]) -> (i32, Vec<String>) {
            let d = self.0.display();
            let paths = format!(
                "PFCTL={d}/pfctl\nDIR={d}/shared\nPLIST={d}/keep.plist\nTOKEN={d}/token\nchown() {{ :; }}\n\
                 LSOF=lsof; lsof() {{ case \"$*\" in *:7000*) echo 7 ;; *'-p 7 '*) echo n/A/예시.app/run ;; esac; }}\n"
            );
            let out = Command::new("/bin/sh")
                .args(["-c", &[&paths, WATCH, DUMP, SET].concat(), "test"])
                .args(args)
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let states = text
                .lines()
                .filter_map(|l| l.strip_prefix("@@state "))
                .map(Into::into)
                .collect();
            (out.status.code().unwrap(), states)
        }

        fn has(&self, name: &str) -> bool {
            self.0.join(name).exists()
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn close_and_undo_return_the_token() {
        let fake = Fake::new("temp");
        let (code, states) = fake.run(["close", "8080", "tcp udp", "", ""]);
        assert_eq!(code, 0);
        assert_eq!(states, ["", "temp/tcp temp/udp "]);
        assert!(fake.has("on") && fake.has("token") && !fake.has("keep.plist"));

        // 다른 포트는 그대로 두고 8080만 되돌린다.
        fake.run(["close", "5000", "tcp", "", ""]);
        // 기록과 다르면 바꾸지 않고, 화면이 옛 값을 보이지 않게 지금 규칙을 알린다.
        let (code, states) = fake.run(["set", "8080", "", "", "temp/tcp "]);
        assert_eq!((code, states.len()), (5, 2));
        assert_eq!(states[0], states[1]);
        let (code, states) = fake.run(["set", "8080", "", "", "temp/tcp temp/udp "]);
        assert_eq!((code, states[1].as_str()), (0, ""));
        assert!(fake.has("on"), "5000번 규칙이 남아 있음");

        assert_eq!(fake.run(["open", "5000", "tcp udp", "", ""]).0, 0);
        assert!(!fake.has("on") && !fake.has("token"));
    }

    #[test]
    fn kept_rules_come_back_after_a_temporary_open() {
        let fake = Fake::new("keep");
        let (_, states) = fake.run(["close-keep", "8080", "tcp", "", ""]);
        assert_eq!(states[1], "keep/tcp boot/tcp ");
        assert!(fake.has("keep.plist"));
        let (_, states) = fake.run(["open", "8080", "tcp", "", ""]);
        assert_eq!(states[1], "boot/tcp ");
        let (_, states) = fake.run(["open-keep", "8080", "tcp", "", ""]);
        assert_eq!(states[1], "");
        assert!(!fake.has("keep.plist") && !fake.has("shared/keep.conf"));
    }

    #[test]
    fn a_failed_close_leaves_nothing_behind() {
        let fake = Fake::new("fail");
        fs::write(fake.0.join("broken"), "").unwrap();
        let (code, states) = fake.run(["close", "8080", "tcp", "", ""]);
        assert_eq!((code, &states[..]), (1, &["".into(), "".into()][..]));

        fs::remove_file(fake.0.join("broken")).unwrap();
        // 폴더 자리에 파일이 있어 부팅 때 읽을 파일을 쓰지 못한다.
        fs::write(fake.0.join("shared"), "").unwrap();
        let (code, states) = fake.run(["close-keep", "8080", "tcp", "", ""]);
        assert_eq!((code, &states[..]), (1, &["".into(), "".into()][..]));
        assert!(!fake.has("on") && !fake.has("token") && !fake.has("keep.plist"));
    }

    #[test]
    fn a_hidden_protected_app_stops_the_close() {
        let fake = Fake::new("watch");
        let (code, states) = fake.run(["close", "7000", "tcp", "", "", "", "/A/예시.app"]);
        assert_eq!((code, states.len()), (6, 0));
        assert!(!fake.has("on"));
        assert_eq!(fake.run(["close", "7000", "tcp", "", "", "/A/예"]).0, 0);
    }

    #[test]
    fn the_boot_task_leaves_its_token() {
        let fake = Fake::new("boot");
        fake.run(["close-keep", "8080", "tcp", "", ""]);
        let command = Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments.2", "raw"])
            .arg(fake.0.join("keep.plist"))
            .output()
            .unwrap();
        let command = String::from_utf8(command.stdout).unwrap();
        // 재부팅한 것처럼 규칙과 토큰을 지우고 부팅 작업을 돌린다.
        for name in ["on", "token", "com.apple_hossam-firewall-keep.rules"] {
            fs::remove_file(fake.0.join(name)).unwrap();
        }
        let pfctl = fake.0.join("pfctl").display().to_string();
        let command = command.replace("/sbin/pfctl", &pfctl);
        Command::new("/bin/sh")
            .args(["-c", &command])
            .status()
            .unwrap();
        assert!(fake.has("on") && fake.has("token"));
        fake.run(["open-keep", "8080", "tcp", "", ""]);
        assert!(!fake.has("on") && !fake.has("token"));
    }
}
