//! 로그인, 토큰 갱신, 이슈 등록, 취소, 쓰던 글. 이 컴퓨터에 띄운 가짜 서버만 쓰고 GitHub과 자격 증명 저장소에는 닿지 않는다.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use serde_json::{Value, json};

use super::*;
use crate::credential::{Store, Unusable};

/// 가짜 서버가 할 답
enum Reply {
    Json(u16, Value),
    With(u16, Value, &'static str),
    /// 요청을 받고 답하지 않은 채 끊음
    Drop,
}
use Reply::{Drop, Json, With};

#[derive(Clone)]
struct Call {
    head: String,
    body: String,
}

fn receive(stream: &mut TcpStream) -> Call {
    let mut raw = vec![];
    let mut byte = [0];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        raw.push(byte[0]);
    }
    let head = String::from_utf8(raw).unwrap().to_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    Call {
        head,
        body: String::from_utf8(body).unwrap(),
    }
}

#[derive(Clone, Default)]
struct Memory {
    value: Arc<Mutex<Option<Vec<u8>>>>,
    broken: bool,
}

impl Memory {
    fn usable(&self) -> credential::Result<MutexGuard<'_, Option<Vec<u8>>>> {
        if self.broken {
            return Err(Unusable);
        }
        Ok(lock(&self.value))
    }

    /// 만료까지 `left`초 남은 로그인을 보관한 저장소
    fn signed_in(left: i64) -> Self {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let tokens = json!({
            "access": "ghu_old", "access_until": now.saturating_add_signed(left),
            "refresh": "ghr_old", "refresh_until": now + 86400,
        });
        let store = Self::default();
        store.save(tokens.to_string().as_bytes()).unwrap();
        store
    }

    fn text(&self) -> String {
        String::from_utf8(self.load().unwrap().unwrap_or_default()).unwrap()
    }
}

impl Store for Memory {
    fn exists(&self) -> credential::Result<bool> {
        Ok(self.usable()?.is_some())
    }
    fn load(&self) -> credential::Result<Option<Vec<u8>>> {
        Ok(self.usable()?.clone())
    }
    fn save(&self, value: &[u8]) -> credential::Result<()> {
        *self.usable()? = Some(value.to_vec());
        Ok(())
    }
    fn delete(&self) -> credential::Result<()> {
        *self.usable()? = None;
        Ok(())
    }
}

struct Lab {
    feedback: Feedback,
    store: Memory,
    calls: Arc<Mutex<Vec<Call>>>,
    dir: PathBuf,
}

impl std::ops::Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `replies`를 차례대로 답하는 가짜 서버에 붙인 보내기. 답이 떨어지면 서버가 닫혀 연결되지 않는다.
fn lab(store: Memory, replies: Vec<Reply>) -> Lab {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let name = format!("mallang-firewall-feedback-{}-{number}", std::process::id());
    let dir = std::env::temp_dir().join(name);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(Mutex::new(vec![]));
    let seen = calls.clone();
    if replies.is_empty() {
        drop(listener);
    } else {
        thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                lock(&seen).push(receive(&mut stream));
                let (status, body, header) = match reply {
                    Json(status, body) => (status, body, ""),
                    With(status, body, header) => (status, body, header),
                    Drop => continue,
                };
                let body = body.to_string();
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n{header}\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
    }
    let github = GitHub {
        login: url.clone(),
        api: url,
    };
    let account = Account::new(Box::new(store.clone()));
    let feedback = Feedback::with(Some(dir.clone()), "앱 1.0 · OS 1".into(), github, account);
    assert_eq!(feedback.open(), Some(Draft::default()));
    Lab {
        feedback,
        store,
        calls,
        dir,
    }
}

impl Lab {
    fn send(&self) -> Result<Issue, Failure> {
        self.feedback.start("제목".into(), "내용".into());
        self.feedback.send(&|_| {})
    }

    fn calls(&self) -> Vec<Call> {
        lock(&self.calls).clone()
    }

    fn waits(&self) -> Vec<u64> {
        lock(&lock(&self.feedback.job).waits).clone()
    }

    /// 앱을 다시 켰을 때 읽을 글
    fn saved(&self) -> Draft {
        self.feedback.read_draft().unwrap_or_default()
    }
}

fn draft(uncertain: bool) -> Draft {
    Draft {
        title: "제목".into(),
        body: "내용".into(),
        uncertain,
    }
}

fn code() -> Reply {
    Json(
        200,
        json!({"device_code": "DEV-SECRET", "user_code": "ABCD-1234", "expires_in": 900, "interval": 5,
               "verification_uri": "https://github.com/login/device"}),
    )
}

fn token() -> Reply {
    Json(
        200,
        json!({"access_token": "ghu_new", "expires_in": 28800,
               "refresh_token": "ghr_new", "refresh_token_expires_in": 15897600}),
    )
}

fn created() -> Reply {
    let url = "https://github.com/leekh4232/mallang-firewall/issues/12";
    Json(201, json!({"number": 12, "html_url": url}))
}

fn error(name: &str) -> Reply {
    Json(200, json!({"error": name}))
}

fn number(result: Result<Issue, Failure>) -> u64 {
    result.unwrap().number
}

#[test]
fn first_send_signs_in_then_registers() {
    let slow = Json(200, json!({"error": "slow_down", "interval": 12}));
    let replies = vec![
        code(),
        error("authorization_pending"),
        slow,
        token(),
        created(),
    ];
    let lab = lab(Memory::default(), replies);
    let seen = Mutex::new(vec![]);
    lab.feedback.start("제목".into(), "내용".into());
    let sent = lab
        .feedback
        .send(&|code| lock(&seen).push(code.map(String::from)));
    assert_eq!(number(sent), 12);
    assert_eq!(*lock(&seen), [Some("ABCD-1234".into()), None]);
    assert_eq!(lab.waits(), [5, 5, 12]);
    assert!(lab.store.text().contains("ghr_new"));
    assert_eq!(lab.feedback.signed_in(), SignedIn::Yes);
    assert_eq!(lab.saved(), Draft::default());
    assert!(
        lab.feedback
            .page(Page::Issue)
            .unwrap()
            .ends_with("/issues/12")
    );

    let calls = lab.calls();
    assert!(calls[0].head.starts_with("post /login/device/code "));
    assert!(calls[0].head.contains("accept: application/json"));
    assert!(calls[1].body.contains("device_code=DEV-SECRET"));
    let last = calls.last().unwrap();
    assert!(
        last.head
            .starts_with("post /repos/leekh4232/mallang-firewall/issues ")
    );
    assert!(last.head.contains("authorization: bearer ghu_new"));
    let sent: Value = serde_json::from_str(&last.body).unwrap();
    let body = "내용\n\n---\n\n앱 1.0 · OS 1";
    assert_eq!(sent, json!({"title": "제목", "body": body}));
}

#[test]
fn sign_in_failures_tell_why_and_keep_the_draft() {
    for (name, text) in [
        ("expired_token", "시간이 지났습니다"),
        ("access_denied", "취소했습니다"),
        ("incorrect_device_code", "(incorrect_device_code)"),
    ] {
        let lab = lab(Memory::default(), vec![code(), error(name)]);
        let failure = lab.send().unwrap_err();
        assert!(failure.message().contains(text), "{failure:?}");
        assert!(!failure.message().contains("DEV-SECRET"));
        assert_eq!(lab.saved(), draft(false));
    }
    let expired = json!({"device_code": "D", "user_code": "U", "expires_in": 0, "interval": 5,
                         "verification_uri": "https://github.com/login/device"});
    let failure = lab(Memory::default(), vec![Json(200, expired)]).send();
    assert_eq!(failure, Err(github::login_error("expired_token")));
    let off = Json(400, json!({"error": "device_flow_disabled"}));
    let failure = lab(Memory::default(), vec![off]).send().unwrap_err();
    assert!(
        failure.message().contains("로그인이 꺼져 있습니다"),
        "{failure:?}"
    );
}

#[test]
fn sign_in_survives_short_disconnection() {
    let replies = vec![code(), Drop, Json(503, json!({})), token(), created()];
    let lab = lab(Memory::default(), replies);
    assert_eq!(number(lab.send()), 12);
    assert_eq!(lab.waits(), [5, 10, 15]);
}

#[test]
fn login_page_outside_github_is_not_opened() {
    let fake =
        json!({"device_code": "D", "user_code": "U", "verification_uri": "https://example.com/"});
    let lab = lab(Memory::default(), vec![Json(200, fake)]);
    assert!(matches!(lab.send(), Err(Failure::Failed(_))));
    assert_eq!(lab.feedback.page(Page::Login), None);
}

#[test]
fn manual_page_is_fixed() {
    let lab = lab(Memory::default(), vec![]);
    let manual = lab.feedback.page(Page::Manual);
    assert_eq!(
        manual.as_deref(),
        Some("https://hossam.kr/apps/mallang-firewall/manual.html")
    );
}

#[test]
fn cancel_during_sign_in_keeps_no_token() {
    let lab = lab(Memory::default(), vec![code(), token()]);
    lab.feedback.start("제목".into(), "내용".into());
    let sent = lab.feedback.send(&|_| assert!(lab.feedback.cancel()));
    assert_eq!(sent, Err(Failure::Canceled));
    assert_eq!(lab.calls().len(), 1);
    assert_eq!(lab.feedback.signed_in(), SignedIn::No);
    assert_eq!(lab.saved(), draft(false));
}

#[test]
fn posting_can_be_neither_canceled_nor_closed() {
    let lab = lab(Memory::signed_in(3600), vec![created()]);
    lab.feedback.start("제목".into(), "내용".into());
    let sent = lab.feedback.send(&|code| {
        assert_eq!(code, None);
        assert!(!lab.feedback.cancel() && !lab.feedback.close());
    });
    assert_eq!(number(sent), 12);
    assert!(lab.feedback.close());
}

#[test]
fn refresh_replaces_both_tokens() {
    let lab = lab(Memory::signed_in(10), vec![token(), created(), created()]);
    assert_eq!(number(lab.send()), 12);
    assert_eq!(number(lab.send()), 12);
    let calls = lab.calls();
    assert!(calls[0].body.contains("grant_type=refresh_token"));
    assert!(calls[0].body.contains("refresh_token=ghr_old"));
    assert!(!lab.store.text().contains("_old"));
}

#[test]
fn rejected_refresh_signs_in_again_but_disconnection_keeps_login() {
    let replies = vec![Drop, error("bad_refresh_token"), code(), token(), created()];
    let lab = lab(Memory::signed_in(10), replies);
    assert!(matches!(lab.send(), Err(Failure::Unreachable(_))));
    assert!(lab.store.text().contains("ghr_old"));
    assert_eq!(number(lab.send()), 12);
    assert!(lab.store.text().contains("ghr_new"));
}

#[test]
fn unusable_store_keeps_login_only_while_running() {
    let store = Memory {
        broken: true,
        ..Default::default()
    };
    let lab = lab(store, vec![code(), token(), created(), created()]);
    assert_eq!(number(lab.send()), 12);
    assert_eq!(lab.feedback.signed_in(), SignedIn::UntilExit);
    assert_eq!(number(lab.send()), 12);
    assert!(!lab.feedback.sign_out());
    assert_eq!(lab.feedback.signed_in(), SignedIn::No);
}

#[test]
fn rejected_token_signs_in_again_only_once() {
    let rejected = || Json(401, json!({"message": "Bad credentials"}));
    let replies = vec![rejected(), code(), token(), rejected()];
    let lab = lab(Memory::signed_in(3600), replies);
    assert_eq!(lab.send(), Err(Failure::Unauthorized));
    assert_eq!(lab.calls().len(), 4);
    assert_eq!(lab.saved(), draft(false));
}

#[test]
fn definite_failures_keep_the_draft_and_an_earlier_doubt() {
    for (reply, text) in [
        (
            Json(403, json!({"message": "Resource not accessible"})),
            "Resource not accessible",
        ),
        (With(403, json!({}), "retry-after: 60\r\n"), "조금 뒤에"),
        (
            With(403, json!({}), "x-ratelimit-remaining: 0\r\n"),
            "조금 뒤에",
        ),
        (Json(429, json!({})), "조금 뒤에"),
        (Json(404, json!({"message": "Not Found"})), "Not Found"),
        (Json(410, json!({})), "이슈를 받지 않습니다"),
        (
            Json(422, json!({"message": "Validation Failed"})),
            "Validation Failed",
        ),
        (With(307, json!({}), "location: /elsewhere\r\n"), "HTTP 307"),
    ] {
        let lab = lab(Memory::signed_in(3600), vec![reply]);
        lab.feedback.mark(true);
        let failure = lab.send().unwrap_err();
        assert!(matches!(failure, Failure::Failed(_)), "{failure:?}");
        assert!(failure.message().contains(text), "{failure:?}");
        assert_eq!(lab.saved(), draft(true));
    }
    let lab = lab(Memory::signed_in(3600), vec![]);
    let failure = lab.send().unwrap_err();
    assert!(failure.message().contains("연결하지 못해"), "{failure:?}");
    assert_eq!(lab.saved(), draft(false));
}

#[test]
fn missing_answer_is_marked_and_never_resent() {
    for reply in [Drop, Json(502, json!({})), Json(201, json!({}))] {
        let lab = lab(Memory::signed_in(3600), vec![reply, created()]);
        assert_eq!(lab.send(), Err(Failure::Unknown));
        assert_eq!(lab.calls().len(), 1);
        assert_eq!(lab.saved(), draft(true));
    }
}

#[test]
fn only_one_window_at_a_time_and_the_draft_survives() {
    let first = lab(Memory::default(), vec![]);
    first.feedback.write("제목".into(), "내용".into());
    let github = GitHub::default();
    let account = Account::new(Box::new(Memory::default()));
    let second = Feedback::with(Some(first.dir.clone()), String::new(), github, account);
    assert_eq!(second.open(), None);
    assert!(first.feedback.close());
    assert_eq!(second.open(), Some(draft(false)));
}
