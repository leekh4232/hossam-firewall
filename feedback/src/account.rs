//! 이 앱의 GitHub 로그인. 토큰은 이 모듈과 `github` 밖으로 나가지 않는다.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::credential::Store;
use crate::github::{GitHub, is_github, login_error};
use crate::job::Job;
use crate::{DeviceCode, Failure, SignedIn, lock};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// 만료되기 5분 전부터 갱신한다.
const REFRESH_EARLY: u64 = 300;

#[derive(Clone, Serialize, Deserialize)]
struct Tokens {
    access: String,
    /// 만료 시각(유닉스 초). 없으면 만료되지 않는다.
    access_until: Option<u64>,
    refresh: Option<String>,
    refresh_until: Option<u64>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}

fn alive(until: Option<u64>, early: u64) -> bool {
    until.is_none_or(|until| now() + early < until)
}

impl Tokens {
    /// 토큰이 없는 답(오류)이면 없음
    fn parse(data: &Value) -> Option<Self> {
        let text = |key: &str| {
            let text = data[key].as_str().filter(|text| !text.is_empty());
            text.map(String::from)
        };
        let until = |key: &str| data[key].as_u64().map(|left| now() + left);
        Some(Self {
            access: text("access_token")?,
            access_until: until("expires_in"),
            refresh: text("refresh_token"),
            refresh_until: until("refresh_token_expires_in"),
        })
    }
}

pub struct Account {
    store: Box<dyn Store>,
    /// 자격 증명 저장소에 넣지 못한 토큰. 앱이 켜져 있는 동안만 기억한다.
    /// 갱신이 겹치면 한쪽의 새 토큰이 무효가 되므로 갱신하는 동안에도 이 잠금을 쥔다.
    memory: Mutex<Option<Tokens>>,
}

impl Account {
    pub fn new(store: Box<dyn Store>) -> Self {
        Self {
            store,
            memory: Mutex::default(),
        }
    }

    pub fn signed_in(&self) -> SignedIn {
        if lock(&self.memory).is_some() {
            return SignedIn::UntilExit;
        }
        match self.store.exists() {
            Ok(true) => SignedIn::Yes,
            _ => SignedIn::No,
        }
    }

    /// 쓸 수 있는 토큰. 만료됐으면 갱신한다. 로그인해야 하면 없음
    pub fn token(&self, github: &GitHub) -> Result<Option<String>, Failure> {
        let mut memory = lock(&self.memory);
        // 접근을 거부했거나 읽을 수 없는 값이면 다시 로그인한다.
        let stored = || serde_json::from_slice(&self.store.load().ok()??).ok();
        let Some(tokens) = memory.clone().or_else(stored) else {
            return Ok(None);
        };
        if alive(tokens.access_until, REFRESH_EARLY) {
            return Ok(Some(tokens.access));
        }
        let refresh = tokens.refresh.filter(|_| alive(tokens.refresh_until, 0));
        let fresh = match refresh {
            Some(refresh) => Tokens::parse(
                &github.token(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)])?,
            ),
            None => None,
        };
        let access = fresh.as_ref().map(|tokens| tokens.access.clone());
        self.keep(&mut memory, fresh);
        Ok(access)
    }

    /// 기기 로그인. 코드를 `on_code`로 넘기고 사용자가 브라우저에서 마칠 때까지 기다린다.
    pub fn sign_in(
        &self,
        github: &GitHub,
        job: &Job,
        on_code: &dyn Fn(DeviceCode),
    ) -> Result<String, Failure> {
        let data = github.device_code()?;
        job.check()?;
        let text = |key: &str| data[key].as_str().unwrap_or_default();
        let (device, user, url) = (
            text("device_code"),
            text("user_code"),
            text("verification_uri"),
        );
        if device.is_empty() || user.is_empty() || !is_github(url) {
            return Err(login_error(text("error")));
        }
        let left = Duration::from_secs(data["expires_in"].as_u64().unwrap_or(900));
        let started = Instant::now();
        let mut interval = data["interval"].as_u64().unwrap_or(5);
        on_code(DeviceCode {
            user_code: user.into(),
            url: url.into(),
        });
        loop {
            job.wait(interval)?;
            if started.elapsed() >= left {
                return Err(login_error("expired_token"));
            }
            let answer = github.token(&[("device_code", device), ("grant_type", DEVICE_GRANT)]);
            // 취소한 뒤에 도착한 토큰은 보관하지 않는다.
            job.check()?;
            let answer = match answer {
                // 잠깐 끊긴 것일 수 있어 코드가 만료될 때까지 천천히 다시 묻는다.
                Err(Failure::Unreachable(_)) => {
                    interval += 5;
                    continue;
                }
                answer => answer?,
            };
            if let Some(tokens) = Tokens::parse(&answer) {
                let access = tokens.access.clone();
                self.keep(&mut lock(&self.memory), Some(tokens));
                return Ok(access);
            }
            match answer["error"].as_str().unwrap_or_default() {
                "authorization_pending" => {}
                "slow_down" => {
                    interval = (interval + 5).max(answer["interval"].as_u64().unwrap_or(0));
                }
                error => return Err(login_error(error)),
            }
        }
    }

    /// 이 컴퓨터의 로그인 정보를 지운다. 저장소에서 지우지 못하면 `false`
    pub fn sign_out(&self) -> bool {
        let mut memory = lock(&self.memory);
        *memory = None;
        self.store.delete().is_ok()
    }

    /// 서버가 받지 않는 토큰을 버린다.
    pub fn expire(&self) {
        self.keep(&mut lock(&self.memory), None);
    }

    /// 새 토큰으로 바로 바꿔 둔다. 없음이면 버린다.
    fn keep(&self, memory: &mut Option<Tokens>, tokens: Option<Tokens>) {
        *memory = None;
        if let Some(tokens) = tokens {
            let saved = serde_json::to_vec(&tokens).is_ok_and(|v| self.store.save(&v).is_ok());
            if saved {
                return;
            }
            *memory = Some(tokens);
        }
        // 무효가 된 옛 토큰을 남기지 않는다.
        let _ = self.store.delete();
    }
}
