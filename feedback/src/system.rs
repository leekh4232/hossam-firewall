//! 운영체제의 이름과 버전, 기본 브라우저 열기

#[cfg(target_os = "macos")]
mod macos {
    use std::process::Command;

    pub fn os_version() -> String {
        let version = Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_default();
        format!("macOS {version}")
    }

    pub fn open(url: &str) {
        let _ = Command::new("/usr/bin/open").arg(url).status();
    }
}
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod windows_os {
    use windows::Wdk::System::SystemServices::RtlGetVersion;
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR, w};

    /// GetVersionEx와 달리 실행 파일의 호환성 설정에 따라 값이 바뀌지 않는다.
    pub fn os_version() -> String {
        let mut info = OSVERSIONINFOW {
            dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        let _ = unsafe { RtlGetVersion(&mut info) };
        let build = info.dwBuildNumber;
        // Windows 11도 10.0으로 답하고 빌드 번호로만 가려진다.
        let name = if build >= 22000 { "11" } else { "10" };
        format!("Windows {name} (빌드 {build})")
    }

    pub fn open(url: &str) {
        let url = HSTRING::from(url);
        unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                &url,
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
    }
}
#[cfg(windows)]
pub use windows_os::*;
