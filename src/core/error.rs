use serde::Serialize;
use serde_json::Value;

/// 명령 모드의 종료 코드와 짝을 이루는 실패의 갈래
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Failed = 1,
    Usage = 2,
    Protected = 3,
    Auth = 4,
    Changed = 5,
}

#[derive(Debug, Serialize)]
pub struct Error {
    #[serde(skip)]
    pub kind: Kind,
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(kind: Kind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
            next: None,
            details: None,
        }
    }

    pub fn failed(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Kind::Failed, code, message)
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(Kind::Usage, "invalid_args", message)
    }

    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(Kind::Auth, "auth_failed", message)
            .next("이 계정이 관리자인지 확인하고, 화면 앞에서 다시 시도하세요.")
    }

    /// 사람이 인증 창에서 취소함. 종료 코드는 [`Error::auth`]와 같다.
    pub fn auth_canceled() -> Self {
        Self::new(
            Kind::Auth,
            "auth_canceled",
            "관리자 인증 창에서 취소했습니다.",
        )
        .next("다시 하려면 인증 창에서 승인하세요.")
    }

    /// 승인된 뒤의 작업이 끝났는지 알 수 없음. 기록은 「확인 필요」로 남긴다.
    pub fn unknown_result() -> Self {
        Self::failed(
            "result_unknown",
            "바꾸는 작업을 시작했지만 끝났는지 확인하지 못했습니다.",
        )
        .next("새로 고침으로 지금 값을 확인한 뒤 필요하면 다시 하세요.")
    }

    pub fn next(mut self, next: impl Into<String>) -> Self {
        self.next = Some(next.into());
        self
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::failed("io_error", e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::failed("bad_data", e.to_string())
    }
}
