//! 운영체제의 자격 증명 저장소(맥 키체인, 윈도우 자격 증명 관리자)에 글 하나를 보관한다.
//! 명령줄 도구를 부르면 비밀값이 인자로 다른 프로세스에 보이므로 함수를 직접 부른다.

const SERVICE: &str = "io.github.leekh4232.hossam-firewall.feedback";
const ACCOUNT: &str = "github";
/// 키체인 접근을 묻는 창과 키체인 앱에 보이는 이름
const LABEL: &str = "Hossam Firewall";

/// 저장소를 쓸 수 없음. 잠겼거나 사용자가 접근을 거부한 때도 같다.
#[derive(Debug)]
pub struct Unusable;

pub type Result<T> = std::result::Result<T, Unusable>;

pub trait Store: Send + Sync {
    fn exists(&self) -> Result<bool>;
    fn load(&self) -> Result<Option<Vec<u8>>>;
    fn save(&self, value: &[u8]) -> Result<()>;
    /// 없으면 아무 일도 하지 않는다.
    fn delete(&self) -> Result<()>;
}

pub struct System;

#[cfg(target_os = "macos")]
mod keychain {
    use security_framework::base::Error;
    use security_framework::item::{ItemClass, ItemSearchOptions};
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password, get_generic_password,
        set_generic_password_options,
    };

    use super::*;

    const NOT_FOUND: i32 = -25300;

    fn found<T>(result: std::result::Result<T, Error>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(_) => Err(Unusable),
        }
    }

    impl Store for System {
        /// 값을 읽지 않아 접근 허용을 묻는 창이 뜨지 않는다.
        fn exists(&self) -> Result<bool> {
            let item = ItemSearchOptions::new()
                .class(ItemClass::generic_password())
                .service(SERVICE)
                .account(ACCOUNT)
                .search();
            Ok(found(item)?.is_some())
        }

        fn load(&self) -> Result<Option<Vec<u8>>> {
            found(get_generic_password(SERVICE, ACCOUNT))
        }

        /// 있던 항목을 고치지 않고 새로 넣어, 접근 허용 목록이 지금 실행 중인 앱의 것으로 만들어지게 한다.
        fn save(&self, value: &[u8]) -> Result<()> {
            self.delete()?;
            let mut options = PasswordOptions::new_generic_password(SERVICE, ACCOUNT);
            options.set_label(LABEL);
            set_generic_password_options(value, options).map_err(|_| Unusable)
        }

        fn delete(&self) -> Result<()> {
            found(delete_generic_password(SERVICE, ACCOUNT)).map(|_| ())
        }
    }
}

#[cfg(windows)]
mod manager {
    use windows::Win32::Foundation::ERROR_NOT_FOUND;
    use windows::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use windows::core::{Error, HSTRING, PWSTR};

    use super::*;

    fn found<T>(result: std::result::Result<T, Error>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.code() == ERROR_NOT_FOUND.to_hresult() => Ok(None),
            Err(_) => Err(Unusable),
        }
    }

    impl Store for System {
        fn exists(&self) -> Result<bool> {
            Ok(self.load()?.is_some())
        }

        fn load(&self) -> Result<Option<Vec<u8>>> {
            let mut read = std::ptr::null_mut();
            let name = HSTRING::from(SERVICE);
            if found(unsafe { CredReadW(&name, CRED_TYPE_GENERIC, None, &mut read) })?.is_none() {
                return Ok(None);
            }
            // CredReadW가 성공하면 CredFree를 부를 때까지 구조체와 값이 살아 있다.
            unsafe {
                let found = &*read;
                let size = found.CredentialBlobSize as usize;
                let value = if size == 0 {
                    vec![]
                } else {
                    std::slice::from_raw_parts(found.CredentialBlob, size).to_vec()
                };
                CredFree(read.cast());
                Ok(Some(value))
            }
        }

        fn save(&self, value: &[u8]) -> Result<()> {
            let [name, account, label] = [SERVICE, ACCOUNT, LABEL].map(HSTRING::from);
            let text = |text: &HSTRING| PWSTR(text.as_ptr().cast_mut());
            let credential = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: text(&name),
                Comment: text(&label),
                UserName: text(&account),
                CredentialBlobSize: value.len() as u32,
                CredentialBlob: value.as_ptr().cast_mut(),
                // 이 컴퓨터의 이 사용자만. 다른 컴퓨터로 옮겨 가지 않는다.
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                ..Default::default()
            };
            unsafe { CredWriteW(&credential, 0) }.map_err(|_| Unusable)
        }

        fn delete(&self) -> Result<()> {
            let name = HSTRING::from(SERVICE);
            found(unsafe { CredDeleteW(&name, CRED_TYPE_GENERIC, None) }).map(|_| ())
        }
    }
}
