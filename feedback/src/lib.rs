//! 「불편한 점 보내기」: GitHub에 로그인해 이 앱의 저장소에 이슈를 등록한다.
//!
//! Hossam 앱의 공통 규격(hossam-repo-sync의 docs/feedback-spec.md)을 따른다.
//! 방화벽을 다루는 `mallang_firewall`과 서로 부르지 않으며, 일반 권한으로 도는 화면에서만 쓴다.

mod account;
mod credential;
mod github;
mod job;
mod system;
#[cfg(test)]
mod tests;

use std::fs::{self, File, TryLockError};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use account::Account;
use github::GitHub;
use job::Job;

/// GitHub 쪽 허용을 해제하는 곳
const REVOKE_PAGE: &str = "https://github.com/settings/apps/authorizations";

/// 도움말이 여는 사용법
const MANUAL_PAGE: &str = "https://hossam.kr/apps/mallang-firewall/manual.html";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, PartialEq)]
pub enum Failure {
    /// 등록되지 않은 것이 확실함
    Failed(String),
    /// 로그인 서버에 닿지 못했거나 서버가 잠시 답하지 못함. 등록되지 않은 것이 확실함
    Unreachable(String),
    /// 토큰이 더는 통하지 않음(HTTP 401)
    Unauthorized,
    /// 보냈지만 등록됐는지 모름. 자동으로 다시 보내면 안 된다.
    Unknown,
    Canceled,
}

impl Failure {
    /// 화면에 보일 까닭
    pub fn message(&self) -> &str {
        match self {
            Self::Failed(message) | Self::Unreachable(message) => message,
            Self::Unauthorized => "GitHub이 로그인을 받지 않았습니다. 로그아웃한 뒤 다시 보내세요.",
            Self::Unknown => "GitHub의 응답을 받지 못해 등록됐는지 알 수 없습니다.",
            Self::Canceled => "취소했습니다.",
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Issue {
    pub number: u64,
    url: String,
}

struct DeviceCode {
    user_code: String,
    url: String,
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedIn {
    Yes,
    No,
    /// 저장소를 쓸 수 없어 앱을 끄면 로그아웃됨
    UntilExit,
}

/// 쓰던 글
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Draft {
    pub title: String,
    pub body: String,
    /// 보냈지만 등록됐는지 모르는 글
    pub uncertain: bool,
}

/// 브라우저로 여는 곳. 화면은 이름만 고르고 주소는 넘기지 않는다.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    Login,
    Issue,
    Issues,
    Revoke,
    Manual,
}

#[derive(Default)]
struct Pages {
    login: Option<String>,
    issue: Option<String>,
}

pub struct Feedback {
    dir: Option<PathBuf>,
    /// 함께 보내는 정보
    about: String,
    github: GitHub,
    account: Account,
    draft: Mutex<Draft>,
    job: Mutex<Arc<Job>>,
    pages: Mutex<Pages>,
    /// 앱을 여러 개 띄워도 보내기 창은 하나만 쓴다. 토큰 갱신과 쓰던 글이 서로 겹치지 않는다.
    /// 취소한 뒤에도 끝나지 않은 갱신이 있을 수 있어, 보내는 쪽도 끝날 때까지 함께 쥔다.
    session: Mutex<Option<Arc<File>>>,
}

impl Feedback {
    /// `dir`은 쓰던 글을 둘 이 앱의 설정 폴더, `app`은 앱의 이름과 버전
    pub fn new(dir: Option<PathBuf>, app: &str) -> Self {
        Self::with(
            dir,
            format!("{app} · {}", system::os_version()),
            GitHub::default(),
            Account::new(Box::new(credential::System)),
        )
    }

    fn with(dir: Option<PathBuf>, about: String, github: GitHub, account: Account) -> Self {
        Self {
            dir,
            about,
            github,
            account,
            draft: Mutex::default(),
            job: Mutex::new(Arc::new(Job::new())),
            pages: Mutex::default(),
            session: Mutex::default(),
        }
    }

    pub fn about(&self) -> &str {
        &self.about
    }

    /// 보내기 창을 연다. 다른 프로세스에서 열려 있으면 없음
    pub fn open(&self) -> Option<Draft> {
        let mut session = lock(&self.session);
        if session.is_none() {
            // 잠금 파일을 만들지 못하면 쓰던 글도 저장되지 않는 폴더이므로 잠그지 않고 연다.
            if let Some(file) = self.create("feedback.lock") {
                if let Err(TryLockError::WouldBlock) = file.try_lock() {
                    return None;
                }
                *session = Some(Arc::new(file));
                *lock(&self.draft) = self.read_draft().unwrap_or_default();
            }
        }
        Some(lock(&self.draft).clone())
    }

    /// 보내기 창을 닫는다. 이미 보내기 시작했으면 아무것도 바꾸지 않고 `false`
    pub fn close(&self) -> bool {
        let closed = self.cancel();
        if closed {
            *lock(&self.session) = None;
        }
        closed
    }

    /// 진행 중인 보내기를 취소한다. 이미 보내기 시작했으면 `false`
    pub fn cancel(&self) -> bool {
        lock(&self.job).cancel()
    }

    pub fn signed_in(&self) -> SignedIn {
        self.account.signed_in()
    }

    pub fn sign_out(&self) -> bool {
        self.account.sign_out()
    }

    /// 기본 브라우저로 연다. 아직 없는 곳이면 아무 일도 하지 않는다.
    pub fn open_page(&self, page: Page) {
        if let Some(url) = self.page(page) {
            system::open(&url);
        }
    }

    fn page(&self, page: Page) -> Option<String> {
        let pages = lock(&self.pages);
        match page {
            Page::Login => pages.login.clone(),
            Page::Issue => pages.issue.clone(),
            Page::Issues => Some(github::issues_page()),
            Page::Revoke => Some(REVOKE_PAGE.into()),
            Page::Manual => Some(MANUAL_PAGE.into()),
        }
    }

    /// 쓰던 글을 남긴다. 「결과를 모름」 표시는 그대로 둔다.
    pub fn write(&self, title: String, body: String) {
        let mut draft = lock(&self.draft);
        draft.title = title;
        draft.body = body;
        self.save(&draft);
    }

    /// 글과 「결과를 모름」 표시를 지운다.
    pub fn clear(&self) {
        let mut draft = lock(&self.draft);
        *draft = Draft::default();
        self.save(&draft);
    }

    fn mark(&self, uncertain: bool) {
        let mut draft = lock(&self.draft);
        draft.uncertain = uncertain;
        self.save(&draft);
    }

    /// 보낼 글을 남기고 취소할 수 있는 새 보내기를 준비한다. 이때부터 [`Feedback::cancel`]이 듣는다.
    pub fn start(&self, title: String, body: String) {
        self.write(title, body);
        *lock(&self.job) = Arc::new(Job::new());
    }

    /// 로그인이 필요하면 이어서 하고, [`Feedback::start`]로 준비한 글을 이슈로 등록한다.
    ///
    /// `progress`는 로그인 코드를 보여 줄 때 코드를, 보내기 시작할 때 없음을 받는다.
    pub fn send(&self, progress: &dyn Fn(Option<&str>)) -> Result<Issue, Failure> {
        let job = lock(&self.job).clone();
        let _session = lock(&self.session).clone();
        let result = self.run(&job, progress);
        job.end_post();
        if let Ok(issue) = &result {
            lock(&self.pages).issue = Some(issue.url.clone());
        }
        result
    }

    fn run(&self, job: &Job, progress: &dyn Fn(Option<&str>)) -> Result<Issue, Failure> {
        let draft = lock(&self.draft).clone();
        let body = issue_body(&draft.body, &self.about);
        let on_code = |code: DeviceCode| {
            lock(&self.pages).login = Some(code.url);
            progress(Some(&code.user_code));
        };
        job.check()?;
        let mut token = self.account.token(&self.github)?;
        let mut signed_in_now = false;
        loop {
            let access = match token.take() {
                Some(access) => access,
                None => {
                    signed_in_now = true;
                    self.account.sign_in(&self.github, job, &on_code)?
                }
            };
            job.start_post()?;
            progress(None);
            // 응답 전에 앱이 꺼져도 다음에 켤 때 알 수 있게 먼저 적어 둔다.
            self.mark(true);
            let result = self.github.create_issue(&access, draft.title.trim(), &body);
            match &result {
                Ok(_) => self.clear(),
                Err(Failure::Unknown) => {}
                // 등록되지 않은 것이 확실하므로 보내기 전 표시로 되돌린다.
                Err(_) => self.mark(draft.uncertain),
            }
            if result != Err(Failure::Unauthorized) || signed_in_now {
                return result;
            }
            self.account.expire();
            job.end_post();
        }
    }

    /// 보내던 스레드가 예상하지 못하게 끝난 뒤의 정리. 오류 글에 토큰이 섞일 수 있어 내용은 내지 않는다.
    pub fn crashed(&self) -> Failure {
        if lock(&self.job).end_post() {
            Failure::Unknown
        } else {
            Failure::Failed("예상하지 못한 오류로 보내지 못했습니다.".into())
        }
    }

    fn create(&self, name: &str) -> Option<File> {
        let dir = self.dir.as_ref()?;
        fs::create_dir_all(dir).ok()?;
        File::create(dir.join(name)).ok()
    }

    fn read_draft(&self) -> Option<Draft> {
        let text = fs::read(self.dir.as_ref()?.join(DRAFT)).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// 저장하지 못해도 글은 창에 남아 있으므로 막지 않는다.
    fn save(&self, draft: &Draft) {
        let Some(dir) = &self.dir else { return };
        let path = dir.join(DRAFT);
        if draft.title.trim().is_empty() && draft.body.trim().is_empty() {
            let _ = fs::remove_file(path);
            return;
        }
        // 쓰는 도중에 꺼져도 앞서 저장한 글이 남게 새 파일로 바꿔 넣는다.
        let new = dir.join("feedback-draft.json.new");
        let _ = serde_json::to_vec(draft)
            .map_err(Into::into)
            .and_then(|text| fs::write(&new, text))
            .and_then(|()| fs::rename(new, path));
    }
}

const DRAFT: &str = "feedback-draft.json";

/// 화면에 보여 준 정보 말고는 아무것도 붙이지 않는다.
fn issue_body(body: &str, about: &str) -> String {
    let body = body.trim();
    let gap = if body.is_empty() { "" } else { "\n\n" };
    format!("{body}{gap}---\n\n{about}")
}
