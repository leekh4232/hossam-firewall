//! 대화형 메뉴. 화면 번호(S1~S26)는 docs/mockup/index.html을 가리킨다.

use std::fmt;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use inquire::ui::{RenderConfig, Styled};
use inquire::validator::Validation;
use inquire::{Confirm, InquireError, MultiSelect, Select, Text};
use unicode_normalization::UnicodeNormalization;
use unicode_width::UnicodeWidthStr;

use crate::core::error::{Error, Kind, Result};
use crate::core::history::{Record, Status as RecordStatus};
use crate::core::model::*;
use crate::core::protect::{self, Item, Setup};
use crate::core::{self, Request, platform};

const HELP: &str = "↑↓ 이동 · Enter 고르기 · 글자를 치면 거르기 · Esc 뒤로";

impl From<InquireError> for Error {
    fn from(e: InquireError) -> Self {
        match e {
            InquireError::OperationInterrupted => Error::failed(INTERRUPTED, "중단했습니다."),
            e => Error::failed("menu_failed", e.to_string()),
        }
    }
}

/// Ctrl+C. 메뉴로 돌아가지 않고 앱을 끝낸다.
const INTERRUPTED: &str = "interrupted";

/// 고르는 줄 하나. 보이는 글과 고른 뒤 쓸 값을 함께 든다.
struct Choice<T> {
    text: String,
    value: T,
}

impl<T> fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn choice<T>(text: impl Into<String>, value: T) -> Choice<T> {
    Choice {
        text: text.into(),
        value,
    }
}

/// Esc는 `None`이며 한 단계 뒤로 간다.
fn select<T>(message: &str, choices: Vec<Choice<T>>) -> Result<Option<T>> {
    let picked = Select::new(message, choices)
        .with_help_message(HELP)
        .with_page_size(15)
        .prompt_skippable()?;
    Ok(picked.map(|c| c.value))
}

fn confirm(message: &str) -> Result<bool> {
    let answer = Confirm::new(message)
        .with_default(false)
        .with_error_message("y나 n으로 답하세요.")
        .prompt_skippable()?;
    Ok(answer == Some(true))
}

fn ask_port(message: &str) -> Result<Option<u16>> {
    let parse = |text: &str| text.trim().parse::<u16>().ok().filter(|p| *p > 0);
    let text = Text::new(message)
        .with_validator(move |text: &str| {
            Ok(match parse(text) {
                Some(_) => Validation::Valid,
                None => Validation::Invalid("1부터 65535 사이의 번호를 입력하세요.".into()),
            })
        })
        .prompt_skippable()?;
    Ok(text.as_deref().and_then(parse))
}

/// 한글은 두 칸으로 세어 줄을 맞춘다.
fn pad(text: &str, width: usize) -> String {
    let gap = width.saturating_sub(text.width()).max(1);
    format!("{text}{}", " ".repeat(gap))
}

fn row(label: &str, value: &str, note: &str) {
    println!(
        "{}",
        format!("{}{}{note}", pad(label, 22), pad(value, 16)).trim_end()
    );
}

/// 실패를 보여 주고 메뉴로 돌아간다. Ctrl+C만 위로 넘긴다.
fn show_error(result: Result<()>) -> Result<()> {
    let Err(e) = result else { return Ok(()) };
    if e.code == INTERRUPTED {
        return Err(e);
    }
    let word = if e.kind == Kind::Changed {
        "멈춤"
    } else {
        "실패"
    };
    println!("\n{word}: {}", e.message);
    if let Some(details) = &e.details {
        println!("{details:#}");
    }
    if let Some(next) = &e.next {
        println!("{next}");
    }
    println!();
    Ok(())
}

pub fn run() -> ExitCode {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        eprintln!(
            "메뉴는 터미널에서만 쓸 수 있습니다. 명령은 hossam-firewall --help로 확인하세요."
        );
        return ExitCode::from(Kind::Usage as u8);
    }
    // 설정을 직접 주면 inquire가 NO_COLOR를 보지 않아 여기서 가린다.
    let theme = if std::env::var_os("NO_COLOR").is_some() {
        RenderConfig::empty()
    } else {
        RenderConfig::default_colored()
    };
    inquire::set_global_render_config(theme.with_canceled_prompt_indicator(Styled::new("(취소)")));
    match first_run().and_then(|()| main_menu()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.code == INTERRUPTED => ExitCode::from(130),
        Err(e) => {
            eprintln!("실패: {}", e.message);
            ExitCode::from(e.kind as u8)
        }
    }
}

type Action = fn() -> Result<()>;

fn main_menu() -> Result<()> {
    loop {
        header();
        let picked = select::<Option<Action>>(
            "무엇을 할까요?",
            vec![
                choice("상태 보기", Some(status_menu)),
                choice("접속이 안 되는 원인 찾기", Some(diagnose_menu)),
                choice("포트 열기·닫기", Some(port_menu)),
                choice("앱 허용·차단", Some(app_menu)),
                choice("방화벽 켜기·끄기", Some(firewall_menu)),
                choice("변경 기록·되돌리기", Some(history_menu)),
                choice("설정: 보호 목록", Some(protect_menu)),
                choice("끝내기", None),
            ],
        )?;
        let Some(Some(action)) = picked else {
            return Ok(());
        };
        show_error(action())?;
    }
}

/// S1, S2
fn header() {
    let status = platform::status(false, Via::Menu);
    let line = status.map_or_else(|e| e.message, |s| summary(&s));
    println!("\n방화벽 관리  {line}");
    match protect::load().map(|l| l.setup) {
        Ok(Setup::Registered) => {}
        Ok(Setup::Pending) => {
            println!("보호 목록 등록 안 함 · SSH 22번과 원격 데스크톱 3389번만 보호")
        }
        _ => println!("위험: 보호 목록 파일을 믿을 수 없음 · 설정에서 다시 등록해야 함"),
    }
    println!();
}

fn on_off(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "켜짐",
        Some(false) => "꺼짐",
        None => "확인 못 함",
    }
}

#[cfg(target_os = "macos")]
fn summary(status: &platform::Status) -> String {
    let firewall = on_off(status.app_firewall.enabled);
    format!("앱 방화벽 {firewall} · 포트 규칙 확인 안 함(관리자 권한 필요)")
}

#[cfg(windows)]
fn summary(status: &platform::Status) -> String {
    let current: Vec<_> = status
        .profiles
        .iter()
        .filter(|p| p.current)
        .map(|p| format!("{} · 방화벽 {}", p.profile.label(), on_off(Some(p.enabled))))
        .collect();
    format!("지금 프로필 {}", current.join(", "))
}

/// S3, S4
#[cfg(target_os = "macos")]
fn show_status(status: &platform::Status) {
    let firewall = status.app_firewall;
    row("앱 방화벽", on_off(firewall.enabled), "");
    row("모두 차단", on_off(firewall.block_all), "");
    row("은신 모드", on_off(firewall.stealth), "");
    row("포트 규칙(pf)", on_off(status.pf.enabled), "");
    if status.pf.reason == Some("unparsed_rules") {
        println!("주의: 뜻을 확인하지 못한 포트 규칙이 있습니다.");
    }
}

/// S5
#[cfg(windows)]
fn show_status(status: &platform::Status) {
    for p in &status.profiles {
        let note = match (p.current, p.enabled) {
            (true, false) => "지금 사용 중, 보호되지 않음",
            (true, true) => "지금 사용 중",
            (false, _) => "",
        };
        let label = format!("{} 프로필", p.profile.label());
        row(&label, on_off(Some(p.enabled)), note);
    }
    if status.group_policy {
        println!("주의: 그룹 정책이 있어 실제 적용된 값과 다를 수 있습니다.");
    }
}

fn status_menu() -> Result<()> {
    let pages: Vec<(&str, Action)> = vec![
        ("요약", || {
            show_status(&platform::status(ask_admin_read()?, Via::Menu)?);
            Ok(())
        }),
        ("막은 포트와 규칙", || {
            show_rules(&platform::ports(ask_admin_read()?, Via::Menu)?.rules);
            Ok(())
        }),
        ("연결을 기다리는 포트", || {
            show_listeners(&platform::ports(ask_admin_read()?, Via::Menu)?.listeners);
            Ok(())
        }),
        ("앱 허용 목록", || {
            let apps = platform::apps()?;
            for app in &apps.items {
                row(
                    &app.name,
                    app.state.label(),
                    app.path.as_deref().unwrap_or(""),
                );
            }
            show_empty(&apps, "등록된 앱이 없습니다.");
            Ok(())
        }),
    ];
    loop {
        let choices = pages
            .iter()
            .map(|(name, page)| choice(*name, *page))
            .collect();
        let Some(page) = select("무엇을 볼까요?", choices)? else {
            return Ok(());
        };
        println!();
        show_error(page())?;
        println!();
    }
}

/// 맥은 pf와 다른 사용자의 프로그램을 관리자만 볼 수 있다. 윈도우는 묻지 않는다.
fn ask_admin_read() -> Result<bool> {
    if cfg!(target_os = "macos") {
        confirm("포트 규칙(pf)과 모든 프로그램까지 볼까요? 관리자 암호가 필요합니다.")
    } else {
        Ok(false)
    }
}

fn show_empty<T>(section: &Section<T>, empty: &str) {
    if section.state == CheckState::NotChecked {
        println!("확인 못 한 것이 있습니다. ({})", reason(section.reason));
    } else if section.items.is_empty() {
        println!("{empty}");
    }
}

fn show_rules(rules: &Section<PortRule>) {
    for r in &rules.items {
        let label = format!("{} {}", r.port, r.protocol.label());
        let owner = if r.own { "이 앱" } else { "다른 도구" };
        let keep = if r.keep { "계속" } else { "재부팅까지" };
        let action = if r.blocks { "막음" } else { "허용" };
        row(&label, action, &format!("{keep} · {owner} ({})", r.source));
    }
    show_empty(rules, "포트 규칙이 없습니다.");
}

fn program_name(listener: &Listener) -> &str {
    let program = listener.program.as_deref();
    program.map_or("알 수 없는 프로그램", |p| {
        app_name(platform::app_of(p))
    })
}

fn show_listeners(listeners: &Section<Listener>) {
    for l in &listeners.items {
        let scope = if l.local_only {
            "이 컴퓨터만"
        } else {
            "바깥에서도"
        };
        let label = format!("{} {}", l.port, l.protocol.label());
        row(&label, scope, program_name(l));
    }
    show_empty(listeners, "연결을 기다리는 포트가 없습니다.");
}

fn reason(code: Option<&str>) -> &'static str {
    match code {
        Some("needs_admin") => "관리자 권한 필요",
        Some("unparsed_rules") => "뜻을 확인하지 못한 규칙이 있음",
        Some("unknown_output") => "시스템 도구의 출력이 예상과 다름",
        Some("unknown_program") => "프로그램을 알 수 없음",
        Some("not_registered") => "앱 방화벽 목록에 없음",
        Some("conditional_rules") => "조건이 붙은 규칙이 있음",
        Some("group_policy") => "그룹 정책이 있음",
        Some("no_listener") => "기다리는 프로그램이 없음",
        Some("local_only") => "이 컴퓨터 안에서만 받음",
        Some("block_all") => "모두 차단이 켜져 있음",
        Some("firewall_off") => "방화벽이 꺼져 있음",
        Some("pf_off") => "pf가 꺼져 있음",
        Some("no_allow_rule") => "허용 규칙이 없음",
        Some("allowed_by_default") => "기본으로 허용함",
        Some(_) => "읽지 못함",
        None => "",
    }
}

/// S6~S8
fn diagnose_menu() -> Result<()> {
    let Some(port) = ask_port("접속이 안 되는 포트 번호:")? else {
        return Ok(());
    };
    let with_pf = ask_admin_read()?;
    loop {
        let found = platform::diagnose(port, with_pf, Via::Menu)?;
        println!();
        for (i, c) in found.checks.iter().enumerate() {
            let name = match c.name {
                "listener" => "연결 대기",
                "pf" => "포트 규칙(pf)",
                "app_firewall" => "앱 방화벽",
                "profile" => "프로필",
                "block_rule" => "차단 규칙",
                _ => "허용 규칙",
            };
            let state = match c.state {
                CheckState::Ok => "정상",
                CheckState::Blocked => "막음",
                CheckState::NotChecked => "확인 못 함",
            };
            let mut notes = vec![reason(c.reason).to_string()];
            notes.extend(c.program.as_deref().map(|p| app_name(p).to_string()));
            notes.extend(c.sources.iter().cloned());
            notes.retain(|n| !n.is_empty());
            row(&format!("{}  {name}", i + 1), state, &notes.join(" · "));
        }

        let mut choices = Vec::new();
        let cause = match found.verdict {
            "no_listener" => "원인: 이 포트에서 연결을 기다리는 프로그램이 없습니다.",
            "local_only" => "원인: 프로그램이 이 컴퓨터 안에서만 접속을 받습니다.",
            "blocked_by_port_rule" => {
                choices.push(choice("이 앱이 닫은 포트 열기", Some(open_port(port))));
                "원인: 포트 규칙이 막고 있습니다."
            }
            "no_allow_rule" => {
                choices.push(choice("포트 열기", Some(open_port(port))));
                "원인: 이 포트를 허용하는 규칙이 없습니다."
            }
            "blocked_by_app_firewall" => {
                let app = found.checks.iter().find(|c| c.name == "app_firewall");
                if let Some(path) = app.and_then(|c| c.program.clone()) {
                    let text = format!("{} 허용하기", app_name(&path));
                    choices.push(choice(text, Some(Change::AppAllow { path })));
                }
                "원인: 앱 방화벽이 막고 있습니다. 포트를 여는 것으로는 풀리지 않습니다."
            }
            "blocked_by_rule" => {
                let rules: Vec<_> = found.checks.iter().flat_map(|c| c.rules.clone()).collect();
                if !rules.is_empty() {
                    let text = format!("차단 규칙 {}개 끄기 (지우지 않음)", rules.len());
                    choices.push(choice(text, Some(Change::RuleDisable { rules })));
                }
                "원인: 방화벽 규칙이 막고 있습니다. 허용 규칙을 더해도 열리지 않습니다."
            }
            "firewall_not_cause" => "이 컴퓨터의 방화벽은 원인이 아닙니다.",
            _ => "확인한 범위에서는 막은 곳이 없습니다.",
        };
        println!("\n{cause}");
        if matches!(
            found.verdict,
            "firewall_not_cause" | "no_block_in_checked_scope"
        ) {
            println!("공유기의 포트 전달 설정과 통신사·회사 네트워크의 차단은 확인하지 못합니다.");
        }
        println!();
        choices.push(choice("다시 검사", None));
        match select("어떻게 할까요?", choices)? {
            Some(None) => {}
            Some(Some(change)) => return apply(change, false),
            None => return Ok(()),
        }
    }
}

fn open_port(port: u16) -> Change {
    Change::PortOpen {
        port,
        protocol: Proto::Both,
    }
}

/// S9~S11
fn port_menu() -> Result<()> {
    let choices = vec![choice("포트 열기", true), choice("포트 닫기", false)];
    let Some(open) = select("무엇을 할까요?", choices)? else {
        return Ok(());
    };
    let Some(port) = ask_port("포트 번호:")? else {
        return Ok(());
    };
    let protocols = [Proto::Both, Proto::Tcp, Proto::Udp].map(|p| choice(p.label(), p));
    let Some(protocol) = select("프로토콜:", protocols.into())? else {
        return Ok(());
    };
    let choices = vec![choice("재부팅까지", false), choice("계속", true)];
    let Some(keep) = select("언제까지 유지할까요?", choices)? else {
        return Ok(());
    };
    let change = if open {
        Change::PortOpen { port, protocol }
    } else {
        Change::PortClose { port, protocol }
    };
    apply(change, keep)
}

/// S12~S14
fn app_menu() -> Result<()> {
    let apps = platform::apps()?;
    let mut choices: Vec<Choice<Option<App>>> = apps
        .items
        .iter()
        .filter(|a| a.path.is_some())
        .map(|a| choice(pad(&a.name, 32) + a.state.label(), Some(a.clone())))
        .collect();
    if apps.items.iter().any(|a| a.path.is_none()) {
        println!("경로를 알 수 없는 앱은 뺐습니다. 경로로 추가하세요.");
    }
    choices.push(choice("경로로 앱 추가", None));
    let path = match select("바꿀 앱을 고르세요:", choices)? {
        Some(Some(app)) => app.path,
        Some(None) => ask_path()?,
        None => None,
    };
    let Some(path) = path else { return Ok(()) };
    let choices = vec![
        choice("허용", Change::AppAllow { path: path.clone() }),
        choice("차단", Change::AppBlock { path }),
    ];
    match select("무엇을 할까요?", choices)? {
        Some(change) => apply(change, true),
        None => Ok(()),
    }
}

fn ask_path() -> Result<Option<String>> {
    let path = Text::new("앱이나 프로그램의 전체 경로:").prompt_skippable()?;
    Ok(path.map(|p| p.trim().to_string()).filter(|p| !p.is_empty()))
}

/// S15~S17
fn firewall_menu() -> Result<()> {
    let status = platform::status(false, Via::Menu)?;
    let choices = toggles(&status)
        .into_iter()
        .map(|(label, now, change)| choice(pad(&label, 22) + on_off(now), change))
        .collect();
    let Some(change) = select("무엇을 바꿀까요?", choices)? else {
        return Ok(());
    };
    match &change {
        Change::StealthSet { enabled: true } => println!(
            "주의: ping으로 확인하는 도구에는 이 컴퓨터가 꺼진 것처럼 보일 수 있습니다.\n\
             허용된 앱의 접속은 그대로 받습니다."
        ),
        Change::FirewallSet { enabled: false, .. } => println!(
            "주의: 끄면 들어오는 연결을 막지 않습니다. 한 프로그램만 막혔다면 원인 찾기를 먼저 써 보세요."
        ),
        _ => {}
    }
    apply(change, true)
}

/// 이름, 지금 값, 고르면 할 변경. 지금 값을 모르면 끄는 쪽이 아니라 켜는 쪽으로 둔다.
#[cfg(target_os = "macos")]
fn toggles(status: &platform::Status) -> Vec<(String, Option<bool>, Change)> {
    let firewall = status.app_firewall;
    let next = |now: Option<bool>| now != Some(true);
    vec![
        (
            "앱 방화벽".into(),
            firewall.enabled,
            Change::FirewallSet {
                profile: None,
                enabled: next(firewall.enabled),
            },
        ),
        (
            "모두 차단".into(),
            firewall.block_all,
            Change::BlockAllSet {
                enabled: next(firewall.block_all),
            },
        ),
        (
            "은신 모드".into(),
            firewall.stealth,
            Change::StealthSet {
                enabled: next(firewall.stealth),
            },
        ),
    ]
}

#[cfg(windows)]
fn toggles(status: &platform::Status) -> Vec<(String, Option<bool>, Change)> {
    let toggle = |p: &platform::ProfileStatus| {
        let current = if p.current { " (사용 중)" } else { "" };
        (
            format!("{}{current}", p.profile.label()),
            Some(p.enabled),
            Change::FirewallSet {
                profile: Some(p.profile),
                enabled: !p.enabled,
            },
        )
    };
    status.profiles.iter().map(toggle).collect()
}

/// 모든 변경이 지나는 순서: 바뀔 내용 → 보호 검사 → 확인 → 인증 → 적용 → 결과
fn apply(change: Change, keep: bool) -> Result<()> {
    println!("\n바뀔 내용");
    row("하는 일", &change.label(), "");
    if let Change::PortOpen { protocol, .. } | Change::PortClose { protocol, .. } = &change {
        row("프로토콜", protocol.label(), "");
        let keep = if keep { "계속" } else { "재부팅까지" };
        row("유지", keep, "");
    }
    #[cfg(target_os = "macos")]
    if keep && matches!(change, Change::PortClose { .. }) {
        for file in platform::KEEP_FILES {
            row("만들 파일", file, "");
        }
    }
    println!();

    let hits = core::protected_hits(&change)?;
    let typed = match hits.first() {
        None if confirm("진행할까요?")? => None,
        None => return Ok(()),
        Some(first) => {
            println!("위험: 보호 대상 {}개가 막힐 수 있습니다.", hits.len());
            for item in &hits {
                row(&item.label(), item.note(), "");
            }
            println!("원격으로 이 컴퓨터에 다시 들어오지 못할 수 있습니다.\n");
            match retype(first.label())? {
                Some(typed) => Some(typed),
                None => return Ok(()),
            }
        }
    };
    if cfg!(windows) {
        println!("Windows 사용자 계정 컨트롤 창에서 승인하세요.");
    }
    let done = core::apply(Request {
        change,
        keep,
        via: Via::Menu,
        typed,
    })?;
    match done.record {
        Some(id) => println!(
            "\n완료  바꾼 뒤 다시 읽어 확인했습니다.\n기록 {id}번 · 변경 기록·되돌리기에서 풀 수 있습니다."
        ),
        None => println!("\n이미 그 상태라 바꾸지 않았습니다."),
    }
    if done.warnings.contains(&"still_blocked_by_other_rule") {
        println!("주의: 다른 도구가 넣은 규칙이 이 포트를 아직 막고 있습니다.");
    }
    Ok(())
}

/// S10, S14. 같은 글을 다시 입력해야 넘어간다.
fn retype(expected: String) -> Result<Option<String>> {
    let message = format!("그래도 진행하려면 {expected} 입력 (Esc 취소):");
    let error = format!("다릅니다. {expected}을(를) 입력하거나 Esc로 취소하세요.");
    let same = |text: &str| text.trim().nfc().collect::<String>();
    let wanted = expected.clone();
    let typed = Text::new(&message)
        .with_validator(move |text: &str| {
            Ok(if same(text) == wanted {
                Validation::Valid
            } else {
                Validation::Invalid(error.as_str().into())
            })
        })
        .prompt_skippable()?;
    Ok(typed.map(|t| same(&t)))
}

/// S18~S20
fn history_menu() -> Result<()> {
    let records = core::records()?;
    if records.is_empty() {
        println!("\n아직 이 앱으로 바꾼 것이 없습니다.");
        println!("포트나 앱을 바꾸면 여기에 남고 한 건씩 되돌릴 수 있습니다.");
        return Ok(());
    }
    let line = |r: &Record| {
        let via = match r.via {
            Via::Menu => "메뉴",
            Via::Command => "명령",
        };
        let status = match r.status {
            RecordStatus::Pending => "끝나지 않음",
            RecordStatus::Applied => "적용됨",
            RecordStatus::Failed => "실패",
            RecordStatus::Undone => "되돌림",
            RecordStatus::Expired => "재부팅으로 풀림",
        };
        let time = r.time.get(5..16).unwrap_or(&r.time).replace('T', " ");
        let id = pad(&r.id.to_string(), 6);
        let label = pad(&r.change.label(), 32);
        format!("{id}{}{}{label}{status}", pad(&time, 14), pad(via, 8))
    };
    let choices = records
        .iter()
        .rev()
        .map(|r| choice(line(r), (r.id, r.status)))
        .collect();
    match select("되돌릴 기록을 고르세요:", choices)? {
        Some((record, RecordStatus::Applied)) => apply(Change::Undo { record }, true),
        Some(_) => {
            println!("적용된 기록만 되돌릴 수 있습니다.");
            Ok(())
        }
        None => Ok(()),
    }
}

/// S24
fn protect_menu() -> Result<()> {
    loop {
        let list = protect::load()?;
        if list.setup == Setup::Untrusted {
            println!("보호 목록 파일을 믿을 수 없습니다. 다시 등록하면 새로 만듭니다.");
        }
        let mut choices: Vec<Choice<Option<Item>>> = list
            .protected
            .iter()
            .map(|item| {
                let kind = if item.builtin() {
                    "내장"
                } else {
                    "직접 등록"
                };
                let text = pad(&item.label(), 24) + &pad(item.note(), 20) + kind;
                choice(text, Some(item.clone()))
            })
            .collect();
        choices.push(choice("추가", None));
        let mut items = list.protected.clone();
        match select("보호 목록 (고르면 빼기):", choices)? {
            None => return Ok(()),
            Some(Some(item)) if item.builtin() => {
                println!("내장값은 뺄 수 없습니다.");
                continue;
            }
            Some(Some(item)) => {
                if !confirm(&format!("{}을(를) 보호 목록에서 뺄까요?", item.label()))? {
                    continue;
                }
                items.retain(|i| !i.same_target(&item));
            }
            Some(None) => match ask_item()? {
                Some(item) => items.push(item),
                None => continue,
            },
        }
        show_error(save(items))?;
    }
}

fn save(items: Vec<Item>) -> Result<()> {
    println!("보호 목록은 관리자만 바꿀 수 있습니다. 매번 인증을 받습니다.");
    protect::save(items)?;
    println!("완료  보호 목록을 저장했습니다. 명령으로는 볼 수만 있습니다.");
    Ok(())
}

fn ask_item() -> Result<Option<Item>> {
    let choices = vec![choice("포트", true), choice("앱", false)];
    let Some(is_port) = select("무엇을 추가할까요?", choices)? else {
        return Ok(None);
    };
    if is_port {
        return Ok(ask_port("포트 번호:")?.map(|port| Item::Port {
            port,
            note: "직접 등록한 포트".into(),
            builtin: false,
        }));
    }
    let Some(path) = ask_path()? else {
        return Ok(None);
    };
    // 앱 변경과 같은 방법으로 경로를 확인해 두 값이 어긋나지 않게 한다.
    let Change::AppBlock { path } = platform::resolve(Change::AppBlock { path })? else {
        return Ok(None);
    };
    Ok(Some(protected_app(path)))
}

fn protected_app(path: String) -> Item {
    Item::App {
        path,
        note: "직접 등록한 앱".into(),
        builtin: false,
    }
}

/// S26. 건너뛰면 다시 묻지 않고 주 메뉴에 표시만 남긴다.
fn first_run() -> Result<()> {
    let skipped: PathBuf = platform::user_dir()?.join("setup-skipped");
    if protect::load()?.setup != Setup::Pending || skipped.exists() {
        return Ok(());
    }
    println!("\n처음 오셨습니다");
    println!("원격 접속에 쓰는 포트와 앱을 등록하면 실수로 막는 일을 줄일 수 있습니다.");
    println!("등록하기 전에는 SSH 22번과 원격 데스크톱 3389번만 보호합니다.\n");

    let listeners = platform::listeners();
    let mut choices: Vec<Choice<&Listener>> = Vec::new();
    for l in listeners.items.iter().filter(|l| !l.local_only) {
        let text = pad(program_name(l), 28) + &format!("{} {}", l.port, l.protocol.label());
        if !choices.iter().any(|c| c.text == text) {
            choices.push(choice(text, l));
        }
    }
    let picked = if choices.is_empty() {
        None
    } else {
        MultiSelect::new("보호할 것을 고르세요 (연결을 기다리는 프로그램):", choices)
            .with_help_message("Space 고르기 · Enter 등록 · Esc 건너뛰기")
            .with_page_size(15)
            .prompt_skippable()?
    };
    let mut items = Vec::new();
    for listener in picked.iter().flatten().map(|c| c.value) {
        items.push(Item::Port {
            port: listener.port,
            note: program_name(listener).into(),
            builtin: false,
        });
        if let Some(program) = &listener.program {
            items.push(protected_app(platform::app_of(program).into()));
        }
    }
    if items.is_empty() {
        println!("등록을 건너뜁니다. 설정: 보호 목록에서 언제든 등록할 수 있습니다.");
        std::fs::create_dir_all(platform::user_dir()?)?;
        std::fs::write(skipped, "")?;
        return Ok(());
    }
    show_error(save(items))
}
