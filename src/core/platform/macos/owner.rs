//! 사용자 폴더의 파일은 root로 실행해도 그 폴더 주인의 권한으로 다룬다.
//! root 권한으로 만든 뒤 소유자를 바꾸면 사용자가 놓은 심볼릭 링크를 따라갈 수 있어, 소유자를 바꾸지 않는다.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use libc::{c_int, gid_t};

use crate::core::error::{Error, Result};

const TAKE_BACK: &str = r#"sudo chown -R "$USER" ~/Library/"Application Support"/hossam-firewall"#;

/// `sudo`로 실행했으면 `work`를 홈 폴더 주인의 권한으로 한다. `dir`은 이 앱의 사용자 폴더
pub fn with_user_files<T>(dir: &Path, work: impl FnOnce() -> io::Result<T>) -> Result<T> {
    let _user = AsHomeOwner::start()?;
    work().map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied && has_foreign_file(dir) {
            Error::failed(
                "history_owner",
                "변경 기록 폴더나 파일이 다른 계정의 소유라 기록을 읽거나 쓰지 못했습니다.",
            )
            .next(format!(
                "0.1.2 이하에서 명령 앞에 sudo를 붙여 실행하면 이렇게 됩니다. 터미널에서 아래 명령을 한 번 실행한 뒤 다시 시도하세요.\n{TAKE_BACK}"
            ))
        } else {
            e.into()
        }
    })
}

/// 폴더 안을 읽지 못하면 폴더의 소유자만으로 가린다.
fn has_foreign_file(dir: &Path) -> bool {
    let me = unsafe { libc::geteuid() };
    let foreign = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.uid() != me);
    foreign(dir)
        || fs::read_dir(dir).is_ok_and(|files| files.flatten().any(|file| foreign(&file.path())))
}

/// 권한은 프로세스 전체에 하나라 한 번에 한 곳에서만 바꾼다.
static SWITCHING: Mutex<()> = Mutex::new(());

/// 놓으면 root 권한과 그룹으로 돌아온다.
struct AsHomeOwner {
    gid: gid_t,
    groups: Vec<gid_t>,
    _switching: MutexGuard<'static, ()>,
}

impl AsHomeOwner {
    /// root가 아니거나 홈 폴더도 root의 것이면(`sudo -H`) 바꿀 것이 없음
    fn start() -> io::Result<Option<Self>> {
        let switching = SWITCHING.lock().unwrap_or_else(PoisonError::into_inner);
        if unsafe { libc::geteuid() } != 0 {
            return Ok(None);
        }
        let home = std::env::home_dir().ok_or(io::ErrorKind::NotFound)?;
        let owner = fs::metadata(home)?;
        if owner.uid() == 0 {
            return Ok(None);
        }
        // 도중에 실패해도 놓이면서 되돌아오게 먼저 만든다.
        let before = Self {
            gid: unsafe { libc::getegid() },
            groups: groups()?,
            _switching: switching,
        };
        set_groups(&[owner.gid()])?;
        check(unsafe { libc::setegid(owner.gid()) })?;
        check(unsafe { libc::seteuid(owner.uid()) })?;
        Ok(Some(before))
    }
}

impl Drop for AsHomeOwner {
    /// 되돌리지 못하면 낮은 권한으로 남아 뒤의 관리자 작업이 실패할 뿐이다.
    fn drop(&mut self) {
        unsafe {
            libc::seteuid(0);
            libc::setegid(self.gid);
        }
        let _ = set_groups(&self.groups);
    }
}

fn check(code: c_int) -> io::Result<c_int> {
    if code < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(code)
    }
}

fn groups() -> io::Result<Vec<gid_t>> {
    let count = check(unsafe { libc::getgroups(0, std::ptr::null_mut()) })?;
    let mut groups = vec![0; count as usize];
    let count = check(unsafe { libc::getgroups(count, groups.as_mut_ptr()) })?;
    groups.truncate(count as usize);
    Ok(groups)
}

fn set_groups(groups: &[gid_t]) -> io::Result<()> {
    check(unsafe { libc::setgroups(groups.len() as c_int, groups.as_ptr()) }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/usr`은 root도 쓰지 못하는 root 소유 폴더라 어디서 돌려도 아무것도 만들지 않는다.
    #[test]
    fn foreign_folder_explains_how_to_take_it_back() {
        let dir = Path::new("/usr");
        let create = || fs::File::create(dir.join("hossam-firewall-test"));
        let error = with_user_files(dir, create).unwrap_err();
        assert_eq!(error.code, "history_owner");
        assert!(error.next.unwrap().ends_with(TAKE_BACK));

        let missing = || fs::read(dir.join("hossam-firewall-test"));
        let error = with_user_files(dir, missing).unwrap_err();
        assert_eq!(error.code, "io_error");
    }
}
