//! 관리자로 다시 뜬 쪽이 돌려주는 종료 코드. 까닭을 알리는 길은 이것뿐이다.

use serde_json::json;

use crate::core::error::{Error, Kind};
use crate::core::protect::{Item, found_error};

/// 관리자 쪽에서 날 수 있는 오류. 차례가 곧 번호라 끝에만 더한다.
const FAILURES: [(&str, &str, &str); 7] = [
    (
        "shared_dir_untrusted",
        "이 앱의 관리자 폴더를 일반 사용자가 고칠 수 있어 바꾸지 않았습니다.",
        "앱의 보호 목록 화면에서 목록을 다시 저장하면 폴더를 새로 만듭니다. 그 뒤 다시 시도하세요.",
    ),
    (
        "unreadable_rules",
        "읽지 못한 방화벽 규칙이 있어 바꾸지 않았습니다.",
        "Windows Defender Firewall 서비스가 돌고 있는지 확인하세요.",
    ),
    (
        "unreadable_state",
        "차단 규칙이 없어졌거나 일부만 켜져 있어 바꾸지 않았습니다.",
        "새로 고침으로 지금 규칙을 확인하세요.",
    ),
    (
        "firewall_unavailable",
        "관리자 쪽에서 윈도우 방화벽을 읽지 못했습니다.",
        "Windows Defender Firewall 서비스가 돌고 있는지 확인하세요.",
    ),
    (
        "windows_api",
        "윈도우가 관리자 쪽 작업을 거절했습니다.",
        "그룹 정책이나 보안 프로그램이 막는지 확인하세요.",
    ),
    (
        "io_error",
        "관리자 쪽에서 파일을 읽거나 쓰지 못했습니다.",
        "디스크 공간과 보안 프로그램을 확인하세요.",
    ),
    (
        "protected_list_untrusted",
        "보호 목록 파일을 믿을 수 없어 막는 변경을 거절했습니다.",
        "사람이 Hossam Firewall 앱의 보호 목록 화면에서 다시 등록해야 합니다.",
    ),
];
const FIRST_FAILURE: u8 = 10;
/// 여기에 보호 목록에서의 차례를 더해, 관리자 쪽이 찾은 보호 대상을 알린다.
const FIRST_FOUND: u8 = 100;

pub fn to_code(error: &Error, protected: &[Item]) -> u8 {
    if error.code == "protected_found" {
        let item = |item: &Item| error.details == Some(json!([item]));
        let index = protected.iter().position(item);
        let index = index.and_then(|i| u8::try_from(i).ok());
        return index
            .and_then(|i| FIRST_FOUND.checked_add(i))
            .unwrap_or(Kind::Protected as u8);
    }
    match FAILURES.iter().position(|(code, ..)| *code == error.code) {
        Some(index) => FIRST_FAILURE + index as u8,
        None => error.kind as u8,
    }
}

pub fn to_error(code: u32, protected: &[Item]) -> Error {
    let code = u8::try_from(code).unwrap_or(1);
    if let Some(item) = code
        .checked_sub(FIRST_FOUND)
        .and_then(|i| protected.get(usize::from(i)))
    {
        return found_error(item);
    }
    if let Some((code, message, next)) = code
        .checked_sub(FIRST_FAILURE)
        .and_then(|i| FAILURES.get(usize::from(i)))
    {
        let kind = match *code {
            "protected_list_untrusted" => Kind::Protected,
            _ => Kind::Failed,
        };
        return Error::new(kind, code, *message).next(*next);
    }
    match code {
        3 => Error::new(
            Kind::Protected,
            "protected_target",
            "관리자 쪽 검사에서 보호 대상이라 거절했습니다.",
        ),
        4 => Error::auth("승인이 늦어 바꾸지 않았습니다."),
        5 => Error::new(
            Kind::Changed,
            "changed_elsewhere",
            "승인을 기다리는 사이 다른 곳에서 바뀌었습니다. 아무것도 바꾸지 않았습니다.",
        ),
        code => Error::failed(
            "admin_failed",
            format!("관리자 쪽 작업이 실패했습니다(코드 {code})."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_survives_the_exit_code() {
        let port = |port| Item::Port {
            port,
            note: "예시".into(),
            builtin: false,
        };
        let protected = [port(22), port(7000)];
        let back = |error: Error| to_error(to_code(&error, &protected).into(), &protected);
        let found = back(found_error(&protected[1]));
        assert_eq!(found.code, "protected_found");
        assert_eq!(found.details, Some(json!([protected[1]])));
        for (code, ..) in FAILURES {
            assert_eq!(back(Error::failed(code, "")).code, code);
        }
        assert_eq!(back(Error::auth("")).code, "auth_failed");
        // 목록에 없는 대상과 모르는 오류
        assert_eq!(back(found_error(&port(1))).code, "protected_target");
        assert_eq!(back(Error::failed("새 오류", "")).code, "admin_failed");
    }
}
