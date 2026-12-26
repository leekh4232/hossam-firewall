//! 관리자 권한으로 정해 둔 스크립트만 실행한다.
//! 받은 값은 스크립트 글에 이어 붙이지 않고 언제나 인자나 표준 입력으로 넘긴다.

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::core::error::{Error, Result};
use crate::core::protect::Item;

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);
/// 승인된 뒤의 작업은 도중에 끊지 않는다. 이만큼 지나도 끝나지 않으면 결과를 모르는 것으로 둔다.
const WORK_TIMEOUT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);

/// 스크립트의 종료 코드를 출력 끝에 남긴다. 이 줄이 없으면 인증을 못 받은 것이다.
/// 앱이 아직 기다리고 있을 때만 시작한다. 늦게 승인되면 `gate`가 없어 아무것도 하지 않는다.
const WRAPPER: &str = r#"PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
umask 022
gate=$1; input=$2; script=$3; shift 3
{ read -r go < "$gate"; } 2>/dev/null
[ "$go" = go ] || exit 0
printf '%s' "$input" | /bin/sh -c "$script" hossam-firewall "$@" 2>&1
printf '\n@@exit %s\n' "$?""#;

/// 인증 창에서 취소하면 `do shell script`가 내는 오류 -128 대신 [`CANCELED`]를 낸다.
/// 암호가 틀린 것 같은 다른 오류는 잡지 않는다.
const APPLESCRIPT: &str = r#"on run argv
set c to "/bin/sh -c"
repeat with a in rest of argv
set c to c & " " & quoted form of (a as text)
end repeat
try
return do shell script c with prompt (item 1 of argv) with administrator privileges without altering line endings
on error number -128
return "@@canceled"
end try
end run"#;

const CANCELED: &str = "@@canceled";

pub struct Output {
    pub code: i32,
    pub text: String,
}

impl Output {
    pub fn ok(self, code: &'static str, message: &str) -> Result<String> {
        if self.code == 0 {
            return Ok(self.text);
        }
        let last = self
            .text
            .lines()
            .rfind(|l| !l.is_empty() && !l.starts_with("@@"))
            .unwrap_or_default();
        Err(Error::failed(code, format!("{message} {last}")))
    }
}

/// 스크립트가 시작됐는지 알고, 기다리는 동안만 시작하게 하는 이름 있는 파이프.
/// 관리자 쪽은 읽기만 하므로 누가 바꿔치기해도 다른 파일을 쓰지 않는다.
struct Gate(PathBuf);

impl Gate {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("hossam-firewall-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_file(&path);
        let text = CString::new(path.as_os_str().as_bytes())?;
        match unsafe { libc::mkfifo(text.as_ptr(), 0o600) } {
            0 => Ok(Self(path)),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// 스크립트가 파이프를 열고 기다리면 시작하라고 알린다. 아직이면 `false`
    fn start(&self) -> io::Result<bool> {
        let open = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.0);
        match open {
            Ok(mut gate) => gate.write_all(b"go\n").map(|_| true),
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl Drop for Gate {
    /// 지우기 직전에 파이프를 연 스크립트가 있으면, 열었다 닫아 시작하지 않고 끝나게 한다.
    fn drop(&mut self) {
        let both = OpenOptions::new().read(true).write(true).open(&self.0);
        let _ = fs::remove_file(&self.0);
        drop(both);
    }
}

/// 부를 때마다 macOS 인증 창이 한 번 뜬다. SSH로 접속했으면 창을 띄우지 못하지만, `sudo`로 실행하면 창 없이 된다.
pub fn run(prompt: &str, script: &str, args: &[&str], input: &str) -> Result<Output> {
    run_as(APPLESCRIPT, AUTH_TIMEOUT, prompt, script, args, input)
}

fn run_as(
    applescript: &str,
    auth_timeout: Duration,
    prompt: &str,
    script: &str,
    args: &[&str],
    input: &str,
) -> Result<Output> {
    let gate = Gate::new()?;
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-e", applescript])
        .arg(format!("hossam-firewall: {prompt}"))
        .args([WRAPPER, "hossam-firewall"])
        .arg(&gate.0)
        .args([input, script])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("stdout은 위에서 연결함");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = stdout.read_to_end(&mut bytes);
        sender.send(read.map(|_| bytes))
    });
    let asked = Instant::now();
    let bytes = loop {
        match receiver.recv_timeout(POLL) {
            Err(RecvTimeoutError::Timeout) => {}
            // 시작하지 않고 끝났으면 취소했거나 인증을 못 받은 것이다.
            done => break done,
        }
        if gate.start()? {
            break receiver.recv_timeout(WORK_TIMEOUT);
        }
        if asked.elapsed() > auth_timeout {
            // 창을 띄운 프로그램을 끝내면 인증 창도 닫힌다.
            drop(gate);
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::auth("60초 안에 관리자 인증을 받지 못했습니다."));
        }
    };
    let bytes = bytes.map_err(|_| Error::unknown_result())??;
    child.wait()?;
    let text = String::from_utf8_lossy(&bytes);
    if text.trim_end() == CANCELED {
        return Err(Error::auth_canceled());
    }
    parse(&text).ok_or_else(|| Error::auth("관리자 인증을 받지 못했습니다."))
}

fn parse(text: &str) -> Option<Output> {
    let (text, code) = text.trim_end().rsplit_once("\n@@exit ")?;
    Some(Output {
        code: code.parse().ok()?,
        text: text.into(),
    })
}

/// 권한 없이는 안 보이던 보호 대상이 막히는지, 바꾸기 직전에 보는 함수. `LSOF`를 먼저 정해 둔다.
/// 찾으면 받은 목록에서의 차례를 적고 [`FOUND`]로 끝낸다.
pub const WATCH: &str = r#"
holders() {
  for pid in $("$LSOF" -nP -t -iTCP:$1 -sTCP:LISTEN -iUDP:$1 2>/dev/null); do
    LC_ALL=en_US.UTF-8 "$LSOF" -nP -a -p "$pid" -d txt -Fn 2>/dev/null | sed -n '/^n/{s/^n//p;q;}'
  done
}
inside() { case $1 in "$2"|"$2"/*) return 0 ;; esac; return 1; }
found() { echo "@@protected $1"; exit 6; }
"#;

const FOUND: i32 = 6;

impl Output {
    /// 관리자 권한으로 다시 검사해 찾은 보호 대상
    pub fn found<'a>(&self, watch: &'a [Item]) -> Option<&'a Item> {
        let line = self
            .text
            .lines()
            .find_map(|l| l.strip_prefix("@@protected "));
        watch.get(line.filter(|_| self.code == FOUND)?.parse::<usize>().ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_exit_line_means_no_authentication() {
        assert!(parse("").is_none());
        let done = parse("@@state temp/tcp \n\n@@exit 5\n").unwrap();
        assert_eq!((done.code, done.text.as_str()), (5, "@@state temp/tcp \n"));
    }

    /// 인증 창을 띄우는 줄을 오류로 바꿔, 취소만 따로 가려내는지 본다.
    #[test]
    fn only_cancel_is_told_apart() {
        let output = |error: &str| {
            let line = APPLESCRIPT
                .lines()
                .find(|l| l.contains("do shell script"))
                .unwrap();
            let script = APPLESCRIPT.replace(line, &format!("error number {error}"));
            let out = Command::new("/usr/bin/osascript")
                .args(["-e", &script, "예시"])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
        };
        assert_eq!(output("-128"), CANCELED);
        assert_eq!(output("-60007"), "");
    }

    /// 인증 창 없이 이 사용자의 권한으로 돌린다.
    fn run(timeout: Duration, before: &str, script: &str) -> Result<Output> {
        let plain = APPLESCRIPT.replace(" with administrator privileges", "");
        let plain = plain.replace("try\n", &format!("try\n{before}\n"));
        run_as(
            &plain,
            timeout,
            "시험",
            script,
            &["a b", "예시 '서버' $(x) \"1\""],
            "입력",
        )
    }

    #[test]
    fn work_that_started_is_never_cut_off() {
        let script = "sleep 1; cat; printf '%s|' \"$@\"; exit 3";
        let out = run(Duration::from_millis(900), "", script).unwrap();
        assert_eq!(
            (out.text.as_str(), out.code),
            ("입력a b|예시 '서버' $(x) \"1\"|", 3)
        );
    }

    #[test]
    fn a_late_approval_changes_nothing() {
        let mark = std::env::temp_dir().join(format!("hf-late-{}", std::process::id()));
        let script = format!("touch '{}'", mark.display());
        let error = run(Duration::from_millis(100), "delay 1", &script).err();
        assert_eq!(error.unwrap().code, "auth_failed");
        // 앱이 그만둔 뒤에 승인된 것처럼 바깥 스크립트만 돌린다.
        let gate = Gate::new().unwrap();
        let path = gate.0.clone();
        drop(gate);
        let late = Command::new("/bin/sh")
            .args(["-c", WRAPPER, "test"])
            .arg(path)
            .args(["", &script])
            .output();
        assert!(late.unwrap().stdout.is_empty() && !mark.exists());
    }
}
