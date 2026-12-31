//! 명령 모드. 표준 출력에는 JSON 하나만 내고 암호나 답을 기다리지 않는다.

use std::io::Write;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};

use mallang_firewall::core::error::{Error, Result};
use mallang_firewall::core::model::{Change, Profile, Proto, Via};
use mallang_firewall::core::{self, Request, platform, protect};

/// macOS·Windows 방화벽 상태를 보고 관리함
#[derive(Parser)]
#[command(name = "mallang-firewall", version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct WithPf {
    /// 맥에서 관리자 인증을 받아 포트 규칙(pf)까지 읽음
    #[arg(long)]
    with_pf: bool,
}

#[derive(Args)]
struct PortArgs {
    #[arg(value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    #[arg(long, value_enum, default_value = "both")]
    proto: Proto,
    /// 재부팅 뒤에도 유지함
    #[arg(long)]
    keep: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

impl OnOff {
    fn on(self) -> bool {
        matches!(self, OnOff::On)
    }
}

#[derive(Args)]
struct ProfileArg {
    /// 윈도우 전용. 없으면 지금 쓰는 프로필
    #[arg(long, value_enum)]
    profile: Option<Profile>,
}

#[derive(Subcommand)]
enum Command {
    /// 상태 요약
    Status(WithPf),
    /// 접속이 안 되는 원인 찾기
    Diagnose {
        #[arg(value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        #[command(flatten)]
        with_pf: WithPf,
    },
    /// 포트 규칙 보기·열기·닫기
    #[command(subcommand)]
    Port(PortCommand),
    /// 앱 허용 목록 보기·바꾸기
    #[command(subcommand)]
    App(AppCommand),
    /// 방화벽 켜기·끄기
    #[command(subcommand)]
    Firewall(FirewallCommand),
    /// 이 앱이 바꾼 기록
    History {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// 기록 한 건 되돌리기
    Undo { record: u64 },
    /// 보호 목록 보기
    #[command(subcommand)]
    Protect(ProtectCommand),
}

#[derive(Subcommand)]
enum PortCommand {
    /// 규칙과 연결을 기다리는 포트
    List(WithPf),
    /// 포트 열기
    Open(PortArgs),
    /// 포트 닫기
    Close(PortArgs),
}

#[derive(Subcommand)]
enum AppCommand {
    /// 앱 허용 목록
    List,
    /// 앱 허용
    Allow { path: String },
    /// 앱 차단
    Block { path: String },
}

#[derive(Subcommand)]
enum FirewallCommand {
    /// 방화벽 켜기
    On(ProfileArg),
    /// 방화벽 끄기
    Off(ProfileArg),
    /// 들어오는 연결 모두 차단(맥 전용)
    BlockAll { state: OnOff },
    /// 은신 모드(맥 전용)
    Stealth { state: OnOff },
}

#[derive(Subcommand)]
enum ProtectCommand {
    /// 보호 목록. 명령으로는 바꿀 수 없음
    List,
}

pub fn run() -> ExitCode {
    let mut warnings = Vec::new();
    let result = match Cli::try_parse() {
        Ok(cli) => execute(cli.command, &mut warnings),
        Err(e) if !e.use_stderr() => {
            // --help와 --version
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(e)
            if e.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
                && std::env::args_os().len() == 1 =>
        {
            let _ = e.print();
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let _ = e.print();
            Err(Error::usage("명령이나 인자가 잘못되었습니다.")
                .next("mallang-firewall --help로 쓰는 법을 확인하세요."))
        }
    };
    warnings.extend(core::warnings());

    let (mut out, code) = match result {
        Ok(result) => (json!({"ok": true, "result": result}), ExitCode::SUCCESS),
        Err(e) => {
            let code = ExitCode::from(e.kind as u8);
            (json!({"ok": false, "error": e}), code)
        }
    };
    out["platform"] = platform::NAME.into();
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    // 받는 쪽이 `head`처럼 먼저 끝나면 쓰지 못한다.
    let _ = writeln!(std::io::stdout(), "{out:#}");
    code
}

fn execute(command: Command, warnings: &mut Vec<&'static str>) -> Result<Value> {
    let (change, keep) = match command {
        Command::Status(p) => return to_json(platform::status(p.with_pf)?),
        Command::Diagnose { port, with_pf } => {
            return to_json(platform::diagnose(port, None, with_pf.with_pf)?);
        }
        Command::Port(PortCommand::List(p)) => return to_json(platform::ports(p.with_pf)?),
        Command::App(AppCommand::List) => return to_json(platform::apps()?),
        Command::Protect(ProtectCommand::List) => return to_json(protect::load()?),
        Command::History { limit, offset } => {
            let loaded = core::records()?;
            let records = loaded.records;
            let page: Vec<_> = records.iter().rev().skip(offset).take(limit).collect();
            let mut out = json!({"total": records.len(), "records": page});
            if !loaded.unreadable.is_empty() {
                warnings.push("unreadable_history_lines");
                out["unreadable_lines"] = json!(loaded.unreadable);
            }
            return Ok(out);
        }
        Command::Port(PortCommand::Open(p)) => (
            Change::PortOpen {
                port: p.port,
                protocol: p.proto,
            },
            p.keep,
        ),
        Command::Port(PortCommand::Close(p)) => (
            Change::PortClose {
                port: p.port,
                protocol: p.proto,
            },
            p.keep,
        ),
        Command::App(AppCommand::Allow { path }) => (Change::AppAllow { path }, true),
        Command::App(AppCommand::Block { path }) => (Change::AppBlock { path }, true),
        Command::Firewall(command) => (
            match command {
                FirewallCommand::On(p) => Change::FirewallSet {
                    profile: p.profile,
                    enabled: true,
                },
                FirewallCommand::Off(p) => Change::FirewallSet {
                    profile: p.profile,
                    enabled: false,
                },
                FirewallCommand::BlockAll { state } => Change::BlockAllSet {
                    enabled: state.on(),
                },
                FirewallCommand::Stealth { state } => Change::StealthSet {
                    enabled: state.on(),
                },
            },
            true,
        ),
        Command::Undo { record } => (Change::Undo { record }, true),
    };
    let _ = writeln!(
        std::io::stderr(),
        "관리자 인증이 필요하면 화면에 창이 뜹니다. 60초 안에 승인하세요."
    );
    let request = Request {
        change,
        keep,
        via: Via::Command,
        typed: None,
        found: vec![],
    };
    let applied = core::apply(request, &|| {})?;
    warnings.extend(&applied.warnings);
    to_json(applied)
}

fn to_json(value: impl serde::Serialize) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn commands_match_the_design() {
        Cli::command().debug_assert();
        for line in [
            "status --with-pf",
            "diagnose 3000",
            "port list",
            "port open 8080 --proto tcp --keep",
            "port close 8080",
            "app list",
            "app allow /Applications/Example.app",
            "app block /Applications/Example.app",
            "firewall on --profile private",
            "firewall off",
            "firewall block-all on",
            "firewall stealth off",
            "history --limit 10 --offset 5",
            "undo 12",
            "protect list",
        ] {
            let args = std::iter::once("mallang-firewall").chain(line.split(' '));
            assert!(Cli::try_parse_from(args).is_ok(), "{line}");
        }
        for line in ["port close 0", "port close 65536", "protect add 22"] {
            let args = std::iter::once("mallang-firewall").chain(line.split(' '));
            assert!(Cli::try_parse_from(args).is_err(), "{line}");
        }
    }
}
