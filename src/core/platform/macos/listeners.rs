//! 연결을 기다리는 포트(`lsof`의 프로그램용 출력)

use super::tool;
use crate::core::model::{Listener, Proto};

pub fn read() -> Vec<Listener> {
    let args = ["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pPn"];
    parse(&tool("/usr/sbin/lsof", &args), program)
}

/// 다른 사용자의 것까지 권한 없이 본다. 프로그램 이름은 잘려 나와 pid로 경로를 다시 묻는다.
/// 판에 따라 칸이 달라, 아는 모양이 아니면 없음
pub fn read_all() -> Option<Vec<Listener>> {
    let read = |protocol| tool("/usr/sbin/netstat", &["-anv", "-p", protocol]);
    let mut found = parse_all(&read("tcp"), Proto::Tcp, program)?;
    found.extend(parse_all(&read("udp"), Proto::Udp, program)?);
    Some(found)
}

fn parse_all(
    text: &str,
    protocol: Proto,
    program: impl Fn(i32) -> Option<String>,
) -> Option<Vec<Listener>> {
    let mut lines = text.lines().skip_while(|l| !l.starts_with("Proto"));
    let (_, heads) = lines.next()?.split_once("(state)")?;
    let named = |name: &str| heads.split_whitespace().position(|h| h == name);
    let (at, joined) = match named("process:pid") {
        Some(at) => (at, true),
        None => (named("pid")?, false),
    };
    let mut found = Vec::new();
    for line in lines {
        let cells: Vec<&str> = line.split_whitespace().collect();
        // 이어진 연결은 상대 주소가 있고, UDP에는 상태 칸이 없다.
        let rest = match (protocol, cells.get(4..)) {
            (Proto::Tcp, Some(["*.*", "LISTEN", rest @ ..])) => rest,
            (Proto::Udp, Some(["*.*", rest @ ..])) => rest,
            _ => continue,
        };
        // 이름에 빈칸이 있을 수 있어 `이름:pid`로 끝나는 첫 칸을 찾는다.
        let pid = if joined {
            let mut cells = rest.iter().skip(at);
            cells.find_map(|c| c.rsplit_once(':')?.1.parse().ok())
        } else {
            rest.get(at).and_then(|c| c.parse().ok())
        };
        let (address, port) = cells[3].rsplit_once('.')?;
        let (Some(pid), Ok(port)) = (pid, port.parse()) else {
            continue;
        };
        let address = if address.contains(':') {
            format!("[{address}]")
        } else {
            address.into()
        };
        let listener = Listener {
            port,
            protocol,
            local_only: is_local(&address),
            address,
            program: program(pid),
        };
        if !found.contains(&listener) {
            found.push(listener);
        }
    }
    Some(found)
}

fn is_local(address: &str) -> bool {
    address.starts_with("127.") || address == "[::1]"
}

/// 줄 첫 글자가 항목의 종류다: p 프로세스, P 프로토콜, n 주소.
pub fn parse(text: &str, program: impl Fn(i32) -> Option<String>) -> Vec<Listener> {
    let mut found: Vec<Listener> = Vec::new();
    let mut path = None;
    let mut protocol = Proto::Tcp;
    for line in text.lines() {
        if let Some(pid) = line.strip_prefix('p') {
            path = pid.parse().ok().and_then(&program);
        } else if let Some(name) = line.strip_prefix('P') {
            protocol = if name == "UDP" {
                Proto::Udp
            } else {
                Proto::Tcp
            };
        } else if let Some(name) = line.strip_prefix('n') {
            // `->`는 이미 이어진 연결이고 `*:*`는 포트가 정해지지 않은 것이다.
            let Some((address, port)) = name.rsplit_once(':') else {
                continue;
            };
            let (false, Ok(port)) = (name.contains("->"), port.parse()) else {
                continue;
            };
            let listener = Listener {
                port,
                protocol,
                address: address.into(),
                local_only: is_local(address),
                program: path.clone(),
            };
            if !found.contains(&listener) {
                found.push(listener);
            }
        }
    }
    found.sort_by_key(|l| l.port);
    found
}

pub fn program(pid: i32) -> Option<String> {
    let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: 버퍼의 주소와 실제 크기를 함께 넘긴다.
    let length =
        unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    buffer.truncate(usize::try_from(length).ok().filter(|n| *n > 0)?);
    String::from_utf8(buffer).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_waiting_ports_only() {
        let text = "p10\nf5\nPTCP\nn*:8080\nf6\nPTCP\nn*:8080\n\
                    p11\nf3\nPTCP\nn127.0.0.1:9229\nf4\nPTCP\nn[::1]:9229\n\
                    p12\nf7\nPUDP\nn*:*\nf8\nPUDP\nn192.0.2.1:5000->192.0.2.2:53\n";
        let found = parse(text, |pid| Some(format!("/opt/example/{pid}")));
        assert_eq!(found.len(), 3);
        assert_eq!((found[0].port, found[0].local_only), (8080, false));
        assert_eq!(found[0].program.as_deref(), Some("/opt/example/10"));
        assert!(found[1].local_only && found[2].local_only);
    }

    #[test]
    fn reads_waiting_ports_of_every_user() {
        let program = |pid| (pid != 9).then(|| format!("/opt/example/{pid}"));
        let head = "Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address  Foreign Address  (state)  ";
        let new = format!(
            "{head}rxbytes txbytes rhiwat shiwat process:pid state options\n\
             tcp4 0 0 *.22 *.* LISTEN 0 0 131072 131072 launchd:1 00180 00000006\n\
             tcp6 0 0 ::1.631 *.* LISTEN 0 0 131072 131072 Example Server:12 00080 00000006\n\
             tcp4 0 0 192.0.2.1.5000 192.0.2.2.443 ESTABLISHED 1 2 3 4 a:3 00180 00000006\n\
             tcp46 0 0 *.80 *.* LISTEN 0 0 131072 131072 :9 00100 0000000e\n"
        );
        let found = parse_all(&new, Proto::Tcp, program).unwrap();
        let ports: Vec<_> = found.iter().map(|l| (l.port, l.local_only)).collect();
        assert_eq!(ports, [(22, false), (631, true), (80, false)]);
        assert_eq!(found[0].program.as_deref(), Some("/opt/example/1"));
        assert_eq!(found[1].program.as_deref(), Some("/opt/example/12"));
        assert_eq!(
            (found[1].address.as_str(), &found[2].program),
            ("[::1]", &None)
        );

        let old = format!(
            "{head}rhiwat shiwat pid epid state options\nudp4 0 0 *.5353 *.* 786896 9216 238 0 00100 00000004\nudp4 0 0 *.* *.* 786896 9216 238 0 00100 00000004\n"
        );
        let found = parse_all(&old, Proto::Udp, program).unwrap();
        assert_eq!((found.len(), found[0].port), (1, 5353));
        assert_eq!(found[0].program.as_deref(), Some("/opt/example/238"));
        assert!(parse_all("새 출력", Proto::Tcp, program).is_none());
    }
}
