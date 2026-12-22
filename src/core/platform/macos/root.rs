//! 관리자 권한으로 정해 둔 스크립트만 실행한다.
//! 받은 값은 스크립트 글에 이어 붙이지 않고 언제나 인자나 표준 입력으로 넘긴다.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::core::error::{Error, Result};

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);

/// 스크립트의 종료 코드를 출력 끝에 남긴다. 이 줄이 없으면 인증을 못 받은 것이다.
const WRAPPER: &str = r#"PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
umask 022
input=$1; script=$2; shift 2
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

/// 부를 때마다 macOS 인증 창이 한 번 뜬다. 창은 이 맥의 화면에 떠, SSH로만 접속했으면 승인할 수 없다.
pub fn run(prompt: &str, script: &str, args: &[&str], input: &str) -> Result<Output> {
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-e", APPLESCRIPT])
        .arg(format!("hossam-firewall: {prompt}"))
        .args([WRAPPER, "hossam-firewall", input, script])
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
    let bytes = receiver.recv_timeout(AUTH_TIMEOUT).map_err(|_| {
        // 창을 띄운 프로그램을 끝내면 인증 창도 닫힌다.
        let _ = child.kill();
        let _ = child.wait();
        Error::auth("60초 안에 관리자 인증을 받지 못했습니다.")
    })??;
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

    /// 인증 없이 감싸개만 돌려 따옴표가 든 값이 그대로 전달되는지 본다.
    #[test]
    fn wrapper_passes_values_untouched() {
        let odd = "/Applications/예시 '서버' $(x) \"1\".app";
        let out = Command::new("/bin/sh")
            .args([
                "-c",
                WRAPPER,
                "hossam-firewall",
                "입력",
                "cat; echo; echo \"$1\"; exit 3",
                odd,
            ])
            .output()
            .unwrap();
        let done = parse(&String::from_utf8(out.stdout).unwrap()).unwrap();
        assert_eq!(done.code, 3);
        assert_eq!(done.text, format!("입력\n{odd}\n"));
    }
}
