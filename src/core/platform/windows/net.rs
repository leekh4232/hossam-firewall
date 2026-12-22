//! 연결을 기다리는 포트와 프로그램(IP Helper API)

use std::ffi::c_void;
use std::net::IpAddr;

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::core::model::{Listener, Proto};

/// 표를 하나라도 못 읽으면 `None`
pub fn listeners() -> Option<Vec<Listener>> {
    let tcp = |family: u16| {
        table(move |buffer, size| unsafe {
            let class = TCP_TABLE_OWNER_PID_LISTENER;
            GetExtendedTcpTable(buffer, size, false, family.into(), class, 0)
        })
    };
    let udp = |family: u16| {
        table(move |buffer, size| unsafe {
            GetExtendedUdpTable(buffer, size, false, family.into(), UDP_TABLE_OWNER_PID, 0)
        })
    };
    let mut found = Vec::new();
    let mut add = |protocol, raw_port: u32, address: IpAddr, pid| {
        found.push(Listener {
            // 포트는 앞 두 바이트에 네트워크 바이트 순서로 들어 있다.
            port: u16::from_be(raw_port as u16),
            protocol,
            address: address.to_string(),
            local_only: address.is_loopback(),
            program: program(pid),
        });
    };
    let v4 = |raw: u32| IpAddr::from(raw.to_ne_bytes());
    for r in rows::<MIB_TCPROW_OWNER_PID>(&tcp(AF_INET.0)?) {
        add(Proto::Tcp, r.dwLocalPort, v4(r.dwLocalAddr), r.dwOwningPid);
    }
    for r in rows::<MIB_TCP6ROW_OWNER_PID>(&tcp(AF_INET6.0)?) {
        add(
            Proto::Tcp,
            r.dwLocalPort,
            r.ucLocalAddr.into(),
            r.dwOwningPid,
        );
    }
    for r in rows::<MIB_UDPROW_OWNER_PID>(&udp(AF_INET.0)?) {
        add(Proto::Udp, r.dwLocalPort, v4(r.dwLocalAddr), r.dwOwningPid);
    }
    for r in rows::<MIB_UDP6ROW_OWNER_PID>(&udp(AF_INET6.0)?) {
        add(
            Proto::Udp,
            r.dwLocalPort,
            r.ucLocalAddr.into(),
            r.dwOwningPid,
        );
    }
    found.sort_by_key(|l| l.port);
    Some(found)
}

/// 크기를 먼저 묻고 읽는다. 그 사이 표가 커지면 다시 읽는다. 4바이트로 맞춰 둔다.
fn table(read: impl Fn(Option<*mut c_void>, *mut u32) -> u32) -> Option<Vec<u32>> {
    let mut size = 0;
    read(None, &mut size);
    for _ in 0..5 {
        let mut buffer = vec![0u32; size as usize / 4 + 1];
        size = buffer.len() as u32 * 4;
        if read(Some(buffer.as_mut_ptr().cast()), &mut size) == 0 {
            return Some(buffer);
        }
    }
    None
}

/// 표는 행 수(4바이트) 다음에 행이 이어진다. 쓰는 행 형식은 모두 4바이트 정렬이다.
fn rows<T: Copy>(buffer: &[u32]) -> Vec<T> {
    let words = size_of::<T>() / 4;
    buffer[1..]
        .chunks_exact(words)
        .take(buffer[0] as usize)
        // SAFETY: 조각의 크기가 T와 같고 T는 정수로만 된 C 구조체다.
        .map(|row| unsafe { row.as_ptr().cast::<T>().read_unaligned() })
        .collect()
}

/// 시스템 프로세스처럼 열 수 없으면 `None`
fn program(pid: u32) -> Option<String> {
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    // SAFETY: 연 핸들은 바로 닫고, 버퍼의 실제 크기를 함께 넘긴다.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let name = PWSTR(buffer.as_mut_ptr());
        let read = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, name, &mut size);
        let _ = CloseHandle(process);
        read.ok()?;
    }
    String::from_utf16(&buffer[..size as usize]).ok()
}
