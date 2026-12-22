mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Some(done) = hossam_firewall::core::platform::run_hidden() {
        return done;
    }
    cli::run()
}
