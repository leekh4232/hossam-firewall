mod cli;
mod core;
mod menu;

use std::process::ExitCode;

/// 윈도우에서 관리자로 다시 뜰 때만 쓰는 숨은 인자
#[cfg(windows)]
pub const ELEVATED: &str = "__elevated";

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if let [first, order] = &args[..]
            && first == ELEVATED
        {
            return match core::platform::elevated(order) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => ExitCode::from(e.kind as u8),
            };
        }
    }
    if std::env::args_os().len() > 1 {
        cli::run()
    } else {
        menu::run()
    }
}
