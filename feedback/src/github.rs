//! GitHub과 주고받는 부분. 토큰과 `device_code`는 오류 글에 넣지 않는다.

use std::time::Duration;

use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::{ACCEPT, HeaderMap, RETRY_AFTER};
use serde_json::{Value, json};

use crate::{Failure, Issue};

/// 모든 Hossam 앱이 함께 쓰는 GitHub App의 Client ID. 공개해도 되는 값이다.
const CLIENT_ID: &str = "Iv23li9tblDqvQfLGF2q";
const REPO: &str = "leekh4232/mallang-firewall";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(30);

/// 요청을 보낼 곳. 시험에서만 가짜 서버로 바꾼다.
pub struct GitHub {
    pub login: String,
    pub api: String,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    data: Value,
}

impl Answer {
    fn text(&self, key: &str) -> &str {
        self.data[key].as_str().unwrap_or_default()
    }
}

enum Lost {
    /// 연결하기 전에 실패해 요청이 나가지 않음
    NotConnected,
    /// 연결한 뒤 응답을 받지 못함
    NoAnswer,
}

/// 다른 주소로 넘어가면 토큰이 든 헤더까지 보내므로 리디렉션을 따라가지 않는다.
/// 등록이 두 번 되지 않게 라이브러리가 스스로 다시 보내는 것도 끈다.
fn client() -> reqwest::Result<Client> {
    let builder = Client::builder()
        .user_agent("mallang-firewall")
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TIMEOUT);
    #[cfg(test)]
    let builder = builder.no_proxy();
    builder.build()
}

fn post(url: &str, fill: impl FnOnce(RequestBuilder) -> RequestBuilder) -> Result<Answer, Lost> {
    let client = client().map_err(|_| Lost::NotConnected)?;
    let response = fill(client.post(url)).send().map_err(|e| {
        if e.is_connect() || e.is_builder() {
            Lost::NotConnected
        } else {
            Lost::NoAnswer
        }
    })?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = match response.bytes() {
        Ok(body) => body,
        // 실패는 상태 코드만으로도 까닭을 알 수 있다.
        Err(_) if status >= 400 => Default::default(),
        Err(_) => return Err(Lost::NoAnswer),
    };
    Ok(Answer {
        status,
        headers,
        data: serde_json::from_slice(&body).unwrap_or_default(),
    })
}

impl Default for GitHub {
    fn default() -> Self {
        Self {
            login: "https://github.com".into(),
            api: "https://api.github.com".into(),
        }
    }
}

impl GitHub {
    pub fn device_code(&self) -> Result<Value, Failure> {
        self.login("/login/device/code", &[])
    }

    pub fn token(&self, fields: &[(&str, &str)]) -> Result<Value, Failure> {
        self.login("/login/oauth/access_token", fields)
    }

    /// 로그인 실패는 HTTP 200에 `error`로도 오므로 그대로 돌려준다.
    fn login(&self, path: &str, fields: &[(&str, &str)]) -> Result<Value, Failure> {
        let url = format!("{}{path}", self.login);
        let answer = post(&url, |request| {
            let fields = [&[("client_id", CLIENT_ID)], fields].concat();
            request.header(ACCEPT, "application/json").form(&fields)
        })
        .map_err(|_| {
            Failure::Unreachable(
                "GitHub에 연결하지 못했습니다. 인터넷 연결을 확인한 뒤 다시 보내세요.".into(),
            )
        })?;
        match answer.status {
            status @ (429 | 500..) => Err(Failure::Unreachable(format!(
                "GitHub 로그인이 잠시 되지 않습니다 (HTTP {status}). 조금 뒤에 다시 보내세요."
            ))),
            status if status != 200 && answer.text("error").is_empty() => Err(Failure::Failed(
                format!("GitHub 로그인을 시작하지 못했습니다 (HTTP {status})."),
            )),
            _ => Ok(answer.data),
        }
    }

    pub fn create_issue(&self, token: &str, title: &str, body: &str) -> Result<Issue, Failure> {
        let url = format!("{}/repos/{REPO}/issues", self.api);
        let answer = post(&url, |request| {
            request
                .header(ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2026-03-10")
                .bearer_auth(token)
                .json(&json!({"title": title, "body": body}))
        })
        .map_err(|lost| match lost {
            Lost::NotConnected => Failure::Failed(
                "GitHub에 연결하지 못해 보내지 못했습니다. 인터넷 연결을 확인한 뒤 다시 보내세요."
                    .into(),
            ),
            Lost::NoAnswer => Failure::Unknown,
        })?;
        match answer.status {
            200..300 => match (answer.data["number"].as_u64(), answer.text("html_url")) {
                (Some(number), url) if is_github(url) => Ok(Issue {
                    number,
                    url: url.into(),
                }),
                _ => Err(Failure::Unknown),
            },
            // 등록한 뒤에 응답만 실패했을 수 있다.
            500.. => Err(Failure::Unknown),
            401 => Err(Failure::Unauthorized),
            _ => Err(Failure::Failed(refusal(&answer))),
        }
    }
}

pub fn is_github(url: &str) -> bool {
    url.starts_with("https://github.com/")
}

pub fn issues_page() -> String {
    format!("https://github.com/{REPO}/issues")
}

fn refusal(answer: &Answer) -> String {
    let Answer {
        status, headers, ..
    } = answer;
    let limited = *status == 429
        || *status == 403
            && (headers.contains_key(RETRY_AFTER)
                || headers
                    .get("x-ratelimit-remaining")
                    .is_some_and(|left| left == "0"));
    let reason = match status {
        _ if limited => "짧은 시간에 요청이 많아 GitHub이 잠시 막았습니다. 조금 뒤에 다시 보내세요",
        403 => {
            "이 계정으로는 이슈를 등록할 수 없다고 GitHub이 답했습니다. 앱의 권한이나 저장소·계정의 제한 때문일 수 있습니다"
        }
        404 => {
            "저장소를 찾지 못했거나, 이 로그인으로는 그 저장소에 이슈를 등록할 수 없습니다. 앱의 권한이나 저장소 설정 때문일 수 있습니다"
        }
        410 => "이 저장소는 지금 이슈를 받지 않습니다",
        422 => "GitHub이 제목이나 내용을 받지 않았습니다",
        _ => "GitHub이 요청을 받지 않았습니다",
    };
    let message: String = answer.text("message").chars().take(300).collect();
    let mut text = format!("{reason} (HTTP {status}).");
    if !message.is_empty() {
        text += &format!("\nGitHub의 답: {message}");
    }
    text
}

/// 로그인이 거절된 까닭
pub fn login_error(error: &str) -> Failure {
    Failure::Failed(match error {
        "expired_token" => {
            "로그인 코드의 시간이 지났습니다. 다시 보내면 새 코드를 받습니다.".into()
        }
        "access_denied" => {
            "GitHub에서 로그인을 취소했습니다. 다시 보내면 새 코드를 받습니다.".into()
        }
        "device_flow_disabled" => {
            "이 앱의 GitHub 로그인이 꺼져 있습니다. 앱을 만든 사람이 설정을 고쳐야 합니다.".into()
        }
        "incorrect_client_credentials" => {
            "이 앱의 GitHub 로그인 설정이 맞지 않습니다. 앱을 만든 사람이 고쳐야 합니다.".into()
        }
        "" => "GitHub 로그인에 실패했습니다.".into(),
        error => format!("GitHub 로그인에 실패했습니다 ({error})."),
    })
}
