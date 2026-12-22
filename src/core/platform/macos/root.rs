//! 관리자 권한으로 정해 둔 스크립트만 실행한다.
//! 받은 값은 스크립트 글에 이어 붙이지 않고 언제나 인자나 표준 입력으로 넘긴다.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::core::error::{Error, Result};
use crate::core::model::Via;

const AUTH_TIMEOUT: Duration = Duration::from_secs(60);

/// 스크립트의 종료 코드를 출력 끝에 남긴다. 이 줄이 없으면 인증을 못 받은 것이다.
const WRAPPER: &str = r#"PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
umask 022
input=$1; script=$2; shift 2
printf '%s' "$input" | /bin/sh -c "$script" hossam-firewall "$@" 2>&1
printf '\n@@exit %s\n' "$?""#;

const APPLESCRIPT: &str = r#"on run argv
set c to "/bin/sh -c"
repeat with a in rest of argv
set c to c & " " & quoted form of (a as text)
end repeat
do shell script c with prompt (item 1 of argv) with administrator privileges without altering line endings
end run"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// 터미널에서 암호를 받음. SSH에서도 됨
    Sudo,
    /// 기억해 둔 인증을 쓰지 않고 암호를 새로 받음
    SudoFresh,
    /// macOS 인증 창
    Dialog,
}

impl From<Via> for Auth {
    fn from(via: Via) -> Self {
        match via {
            Via::Menu => Auth::Sudo,
            Via::Command => Auth::Dialog,
        }
    }
}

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

pub fn run(auth: Auth, prompt: &str, script: &str, args: &[&str], input: &str) -> Result<Output> {
    let mut command = if auth == Auth::Dialog {
        let mut c = Command::new("/usr/bin/osascript");
        c.args(["-e", APPLESCRIPT])
            .arg(format!("hossam-firewall: {prompt}"));
        c.stdin(Stdio::null()).stderr(Stdio::null());
        c
    } else {
        let mut c = Command::new("/usr/bin/sudo");
        if auth == Auth::SudoFresh {
            c.arg("-k");
        }
        c.args(["--", "/bin/sh", "-c"]);
        c
    };
    command
        .args([WRAPPER, "hossam-firewall", input, script])
        .args(args)
        .stdout(Stdio::piped());
    let mut child = command.spawn()?;
    let mut stdout = child.stdout.take().expect("stdout은 위에서 연결함");
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = stdout.read_to_end(&mut bytes);
        sender.send(read.map(|_| bytes))
    });
    let bytes = if auth == Auth::Dialog {
        receiver.recv_timeout(AUTH_TIMEOUT).map_err(|_| {
            // 창을 띄운 프로그램을 끝내면 인증 창도 닫힌다.
            let _ = child.kill();
            let _ = child.wait();
            Error::auth("60초 안에 관리자 인증을 받지 못했습니다.")
        })?
    } else {
        receiver.recv().expect("읽는 스레드는 늘 결과를 보냄")
    }?;
    child.wait()?;
    parse(&String::from_utf8_lossy(&bytes))
        .ok_or_else(|| Error::auth("관리자 인증을 받지 못했습니다."))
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
