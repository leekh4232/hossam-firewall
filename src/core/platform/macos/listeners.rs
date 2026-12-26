//! 연결을 기다리는 포트(`lsof`의 프로그램용 출력)
//!
//! `netstat`는 다른 사용자의 것도 보이지만, 임시 서명(ad hoc)된 프로그램이 부르면 오류 없이
//! 빈 목록을 내어(macOS 27에서 확인) 쓰지 않는다.

use super::tool;
use crate::core::model::{Listener, Proto};

pub fn read() -> Vec<Listener> {
    let args = ["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pPn"];
    parse(&tool("/usr/sbin/lsof", &args), program)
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
}
