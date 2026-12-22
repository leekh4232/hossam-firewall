//! 운영체제마다 다른 읽기와 쓰기. 두 모듈이 같은 이름의 함수를 낸다.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

use super::model::{Change, State, Via};

/// 상태를 `from`에서 `to`로 바꾸라는 요청. 윈도우는 관리자 쪽에서 보호 목록을 다시 검사한다.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Set {
    pub change: Change,
    pub undo: bool,
    pub from: State,
    pub to: State,
    pub via: Via,
    pub typed: Option<String>,
}
