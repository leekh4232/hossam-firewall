//! 관리자 권한. 같은 실행 파일을 UAC로 다시 띄워 정해진 변경 하나만 하고 끝낸다.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::CreateDirectoryW;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree};
use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, w};

use super::super::Set;
use super::codes;
use crate::core::error::{Error, Result};
use crate::core::protect;

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
/// 60초가 끝날 무렵 승인하면 창이 닫히고 다시 뜰 때까지 조금 더 걸린다.
const MARGIN: Duration = Duration::from_secs(5);
/// 승인된 뒤의 작업은 도중에 끊지 않는다. 이만큼 지나도 끝나지 않으면 결과를 모르는 것으로 둔다.
const WORK_TIMEOUT: Duration = Duration::from_secs(120);

/// 관리자(BA)와 시스템(SY)만 쓰고 일반 사용자(BU)는 읽기만 한다. 상속은 받지 않는다.
const ADMIN_ONLY: PCWSTR = w!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)");

#[derive(Serialize, Deserialize)]
pub enum Task {
    Set(Set),
    SaveProtected(String),
}

#[derive(Serialize, Deserialize)]
struct Order {
    /// 이 시각(유닉스 초)이 지나 승인되면 하지 않는다. 부른 쪽은 곧 실패로 적는다.
    deadline: u64,
    task: Task,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn run(task: Task) -> Result<()> {
    let order = serde_json::to_vec(&Order {
        deadline: now() + AUTH_TIMEOUT.as_secs(),
        task,
    })?;
    // 따옴표나 특수 문자가 명령줄에서 다르게 읽히지 않도록 16진수로 넘긴다.
    let hex: String = order.iter().map(|b| format!("{b:02x}")).collect();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        // 승인되면 `None`을 먼저 보내고, 끝나면 종료 코드를 보낸다.
        let code = launch(&hex, || {
            let _ = sender.send(Ok(None));
        });
        sender.send(code.map(Some))
    });
    let late = |_| Error::auth("60초 안에 관리자 승인을 받지 못했습니다.");
    let mut code = receiver
        .recv_timeout(AUTH_TIMEOUT + MARGIN)
        .map_err(late)??;
    if code.is_none() {
        let unknown = |_| Error::unknown_result();
        code = receiver.recv_timeout(WORK_TIMEOUT).map_err(unknown)??;
    }
    match code {
        Some(0) => Ok(()),
        code => Err(codes::to_error(
            code.unwrap_or(1),
            &protect::load()?.protected,
        )),
    }
}

/// 다시 뜬 쪽이 부른 쪽에 까닭을 알리는 종료 코드
pub fn exit_code(error: &Error) -> ExitCode {
    let protected = protect::load().map_or_else(|_| vec![], |list| list.protected);
    codes::to_code(error, &protected).into()
}

fn launch(hex: &str, approved: impl FnOnce()) -> Result<u32> {
    let program = wide(std::env::current_exe()?.as_os_str());
    let arguments = wide(format!("{} {hex}", super::ELEVATED).as_ref());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(program.as_ptr()),
        lpParameters: PCWSTR(arguments.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: 넘긴 글은 호출이 끝날 때까지 살아 있고, 받은 핸들은 한 번만 닫는다.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        if let Err(e) = ShellExecuteExW(&mut info) {
            return Err(if e.code() == ERROR_CANCELLED.to_hresult() {
                Error::auth_canceled()
            } else {
                Error::auth(format!("관리자 승인 창을 띄우지 못했습니다: {e}"))
            });
        }
        approved();
        let mut code = 1;
        WaitForSingleObject(info.hProcess, INFINITE);
        let read = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        read?;
        Ok(code)
    }
}

/// 관리자로 다시 뜬 쪽. 값과 보호 목록을 다시 검사한다.
pub fn elevated(hex: &str) -> Result<()> {
    let bytes: Option<Vec<u8>> = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    let bytes = bytes.ok_or_else(|| Error::usage("잘못된 요청입니다."))?;
    let order: Order = serde_json::from_slice(&bytes)?;
    if now() > order.deadline {
        return Err(Error::auth("승인이 늦어 바꾸지 않았습니다."));
    }
    match order.task {
        Task::Set(set) => {
            let typed = set.typed.as_deref();
            protect::guard_again(&set.change, set.undo, set.via, typed, &set.shown)?;
            super::set_as_admin(&set)
        }
        Task::SaveProtected(text) => {
            // 일반 사용자가 미리 만들어 둔 폴더는 믿지 않는다. 사람이 다시 등록할 때만 새로 만든다.
            let dir = shared_dir()?;
            if dir.exists() && !admin_only(&dir)? {
                std::fs::remove_dir_all(&dir)?;
            }
            write_shared("protected.json", text.as_bytes()).map(|_| ())
        }
    }
}

/// 환경 변수는 사용자가 바꿀 수 있어 시스템에 폴더 위치를 묻는다.
pub fn shared_dir() -> Result<PathBuf> {
    // SAFETY: 받은 글은 복사한 뒤 돌려준다.
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None)?;
        let text = path.to_string();
        CoTaskMemFree(Some(path.0.cast::<c_void>()));
        let text = text.map_err(|e| Error::failed("bad_path", e.to_string()))?;
        Ok(PathBuf::from(text).join("hossam-firewall"))
    }
}

/// 관리자만 쓰는 폴더에 파일을 넣고 그 경로를 돌려준다.
pub fn write_shared(name: &str, contents: &[u8]) -> Result<PathBuf> {
    let dir = shared_dir()?;
    if dir.exists() && !admin_only(&dir)? {
        return Err(Error::failed(
            "shared_dir_untrusted",
            "이 앱의 관리자 폴더를 일반 사용자가 고칠 수 있어 쓰지 않았습니다.",
        ));
    }
    let security = Security::parse(ADMIN_ONLY)?;
    if !dir.exists() {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security.0.0,
            bInheritHandle: false.into(),
        };
        let path = wide(dir.as_os_str());
        unsafe { CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&attributes)) }?;
    }
    // 새 파일의 소유자는 승인한 사용자일 수 있어, 관리자 그룹으로 바꾼 뒤에 내용을 쓴다.
    let new = dir.join(format!("{name}.new"));
    std::fs::write(&new, "")?;
    let path = wide(new.as_os_str());
    let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    unsafe { SetFileSecurityW(PCWSTR(path.as_ptr()), parts, security.0) }.ok()?;
    std::fs::write(&new, contents)?;
    let path = dir.join(name);
    std::fs::rename(new, &path)?;
    Ok(path)
}

struct Security(PSECURITY_DESCRIPTOR);

impl Security {
    fn parse(sddl: PCWSTR) -> Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }?;
        Ok(Self(descriptor))
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

pub fn only_admin_writes(path: &Path) -> io::Result<bool> {
    std::fs::symlink_metadata(path)?;
    let parent = path.parent().map_or(Ok(false), admin_only)?;
    Ok(parent && admin_only(path)?)
}

/// 소유자가 관리자 쪽이고, 그 밖의 누구에게도 쓰기를 허용하지 않는지
fn admin_only(path: &Path) -> io::Result<bool> {
    // 읽기·실행 말고 다른 권한이 하나라도 있으면 쓸 수 있다고 본다.
    const READ_ONLY: u32 = 0x0012_00a9;
    const ACCESS_ALLOWED: u8 = 0;
    const ACCESS_DENIED: u8 = 1;

    if std::fs::symlink_metadata(path)?.is_symlink() {
        return Ok(false);
    }
    let name = wide(path.as_os_str());
    let mut owner = PSID::default();
    let mut acl = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: owner와 acl은 descriptor 안을 가리키며, descriptor는 함수 끝에서 놓는다.
    unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut acl),
            None,
            &mut descriptor,
        )
        .ok()
        .map_err(io::Error::other)?;
        let _descriptor = Security(descriptor);
        // 접근 목록이 없으면 누구나 쓸 수 있다.
        if !admin_sid(owner) || acl.is_null() {
            return Ok(false);
        }
        for index in 0..(*acl).AceCount.into() {
            let mut ace = std::ptr::null_mut();
            GetAce(acl, index, &mut ace).map_err(io::Error::other)?;
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            match (*ace).Header.AceType {
                ACCESS_DENIED => {}
                ACCESS_ALLOWED => {
                    let sid = PSID((&raw mut (*ace).SidStart).cast());
                    if (*ace).Mask & !READ_ONLY != 0 && !admin_sid(sid) {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }
    }
    Ok(true)
}

unsafe fn admin_sid(sid: PSID) -> bool {
    [WinBuiltinAdministratorsSid, WinLocalSystemSid]
        .into_iter()
        .any(|known| unsafe { IsWellKnownSid(sid, known) }.as_bool())
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}
