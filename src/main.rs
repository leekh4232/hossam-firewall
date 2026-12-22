mod cli;
mod core;
mod menu;

use std::process::ExitCode;

/// 윈도우에서 관리자로 다시 뜰 때만 쓰는 숨은 인자
#[cfg(windows)]
pub const ELEVATED: &str = "__elevated";
/// 윈도우 부팅 때 예약 작업이 쓰는 숨은 인자
#[cfg(windows)]
pub const CLEAN: &str = "__clean-temporary";

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let done = match args[..] {
            [ELEVATED, order] => Some(core::platform::elevated(order)),
            [CLEAN] => Some(core::platform::clean_temporary()),
            _ => None,
        };
        if let Some(done) = done {
            return done.map_or_else(|e| ExitCode::from(e.kind as u8), |()| ExitCode::SUCCESS);
        }
    }
    if std::env::args_os().len() > 1 {
        cli::run()
    } else {
        menu::run()
    }
}
