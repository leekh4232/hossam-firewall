//! 운영체제마다 다른 읽기와 쓰기. 두 모듈이 같은 이름의 함수를 낸다.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// 윈도우의 순수한 계산은 맥에서도 시험한다.
#[cfg(all(test, not(windows)))]
#[allow(dead_code)]
#[path = "windows"]
mod windows_rules {
    mod codes;
    mod rules;
}

use super::model::{Change, State, Via};
use super::protect::Item;

/// 상태를 `from`에서 `to`로 바꾸라는 요청. 윈도우는 관리자 쪽에서 보호 목록을 다시 검사한다.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Set {
    pub change: Change,
    pub undo: bool,
    pub from: State,
    pub to: State,
    pub via: Via,
    pub typed: Option<String>,
    /// 사람에게 보인 보호 대상. 관리자 권한으로 다시 검사해 이 밖의 것이 막히면 멈춘다.
    pub shown: Vec<Item>,
}
