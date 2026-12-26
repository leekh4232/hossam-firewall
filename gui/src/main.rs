//! Hossam Firewall 화면. 값을 읽고 바꾸는 일은 모두 `hossam_firewall::core`가 한다.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use hossam_firewall::core::error::{Error, Result};
use hossam_firewall::core::history::Record;
use hossam_firewall::core::model::{Change, Diagnosis, Overview, Proto, Via};
use hossam_firewall::core::protect::{self, Item, List};
use hossam_firewall::core::{self, Preview, Request, platform};
use hossam_firewall_feedback::{Draft, Failure, Feedback, Page, SignedIn};
use serde::Serialize;
use serde_json::{Value, json};
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State, WindowEvent};
use tauri_plugin_dialog::DialogExt;

/// 바꾸는 중. 도중에 창을 닫으면 결과를 확인하고 기록할 수 없어 닫기를 막는다.
static CHANGING: AtomicBool = AtomicBool::new(false);

/// 불편한 점 보내기에 함께 보내는 앱의 이름과 버전
const APP: &str = concat!("Hossam Firewall ", env!("CARGO_PKG_VERSION"));

struct Changing;

impl Changing {
    fn start() -> Self {
        CHANGING.store(true, Ordering::Relaxed);
        Self
    }
}

impl Drop for Changing {
    fn drop(&mut self) {
        CHANGING.store(false, Ordering::Relaxed);
    }
}

/// 바꾸거나 보내는 중이면 창 닫기와 앱 종료를 막는다.
fn may_quit(app: &AppHandle) -> bool {
    !CHANGING.load(Ordering::Relaxed) && app.state::<Feedback>().cancel()
}

/// Dock의 종료와 로그아웃은 창 닫기를 거치지 않는다. tao가 이 요청을 받지 않아 앱 대리자에 답을 넣는다.
#[cfg(target_os = "macos")]
mod quit {
    use std::sync::OnceLock;

    use objc2::ffi::class_addMethod;
    use objc2::runtime::{AnyClass, AnyObject, Imp, Sel};
    use objc2::{class, msg_send, sel};
    use tauri::AppHandle;

    type Answer = extern "C-unwind" fn(&AnyObject, Sel, &AnyObject) -> usize;

    static APP: OnceLock<AppHandle> = OnceLock::new();

    /// 0은 `NSTerminateCancel`, 1은 `NSTerminateNow`
    extern "C-unwind" fn should_terminate(_: &AnyObject, _: Sel, _: &AnyObject) -> usize {
        APP.get().is_none_or(super::may_quit).into()
    }

    pub fn guard(app: AppHandle) {
        let _ = APP.set(app);
        // SAFETY: 주 스레드에서 부르고, 넣는 함수의 모양은 형식 글 `Q@:@`와 같다.
        // 대리자에 같은 함수가 이미 있으면 바꾸지 않는다.
        unsafe {
            let app: &AnyObject = msg_send![class!(NSApplication), sharedApplication];
            let delegate: Option<&AnyObject> = msg_send![app, delegate];
            let Some(delegate) = delegate else { return };
            let class: *const AnyClass = delegate.class();
            class_addMethod(
                class.cast_mut(),
                sel!(applicationShouldTerminate:),
                std::mem::transmute::<Answer, Imp>(should_terminate),
                c"Q@:@".as_ptr(),
            );
        }
    }
}

/// 화면이 쓰는 값 전부. 한쪽을 못 읽어도 나머지는 보인다.
#[derive(Serialize)]
struct View {
    platform: &'static str,
    firewall: Result<Overview<platform::Status>>,
    protect: Result<List>,
    records: Result<Vec<Labeled>>,
    /// 변경 기록에서 못 읽은 줄의 번호
    unreadable: Vec<usize>,
}

#[derive(Serialize)]
struct Labeled {
    label: String,
    undoable: bool,
    #[serde(flatten)]
    record: Record,
}

#[tauri::command(async)]
fn read(step: Channel<()>) -> View {
    let (records, unreadable) = match core::records() {
        Ok(loaded) => {
            let label = |record: Record| Labeled {
                label: record.change.label(),
                undoable: record.undoable(),
                record,
            };
            let records = loaded.records.into_iter().rev().map(label).collect();
            (Ok(records), loaded.unreadable)
        }
        Err(e) => (Err(e), vec![]),
    };
    View {
        platform: platform::NAME,
        firewall: platform::overview(&|| {
            let _ = step.send(());
        }),
        protect: protect::load(),
        records,
        unreadable,
    }
}

/// 맥 포트 규칙. 인증 창이 뜬다. 읽은 값은 다음 `read`와 `diagnose`부터 쓰인다.
#[tauri::command(async)]
fn read_pf() -> Result<()> {
    platform::status(true).map(|_| ())
}

#[tauri::command(async)]
fn diagnose(port: u16, protocol: Option<Proto>) -> Result<Diagnosis> {
    platform::diagnose(port, protocol, false)
}

#[tauri::command(async)]
fn preview(change: Change, keep: bool, found: Vec<Item>) -> Result<Preview> {
    core::preview(&change, keep, &found)
}

#[tauri::command(async)]
fn apply(
    change: Change,
    keep: bool,
    typed: Option<String>,
    found: Vec<Item>,
    confirming: Channel<()>,
) -> Result<Value> {
    let _changing = Changing::start();
    let request = Request {
        change,
        keep,
        via: Via::Gui,
        typed,
        found,
    };
    let applied = core::apply(request, &|| {
        let _ = confirming.send(());
    })?;
    Ok(json!({
        "changed": applied.changed,
        "record": applied.record,
        "warnings": applied.warnings,
    }))
}

#[tauri::command(async)]
fn save_protected(items: Vec<Item>, seen: Vec<Item>) -> Result<()> {
    let _changing = Changing::start();
    core::save_protected(items, &seen)
}

/// 앱 파일을 고른다. 취소하면 없음
#[tauri::command(async)]
fn pick_app(app: AppHandle) -> Result<Option<String>> {
    let dialog = app.dialog().file();
    let dialog = if cfg!(windows) {
        dialog.add_filter("프로그램", &["exe"])
    } else {
        dialog.set_directory("/Applications")
    };
    let Some(file) = dialog.blocking_pick_file() else {
        return Ok(None);
    };
    file.into_path()
        .ok()
        .and_then(|path| path.into_os_string().into_string().ok())
        .map(Some)
        .ok_or_else(|| Error::usage("앱 경로에 쓸 수 없는 글자가 있습니다."))
}

// 불편한 점 보내기. 토큰은 화면으로 넘기지 않고, 주소도 화면에서 받지 않는다.

/// 창을 열 때 쓰는 값
#[derive(Serialize)]
struct Opened {
    draft: Draft,
    about: String,
}

/// 다른 프로세스에서 열려 있으면 없음
#[tauri::command(async)]
fn feedback_open(feedback: State<Feedback>) -> Option<Opened> {
    let draft = feedback.open()?;
    let about = feedback.about().into();
    Some(Opened { draft, about })
}

#[tauri::command(async)]
fn feedback_account(feedback: State<Feedback>) -> SignedIn {
    feedback.signed_in()
}

#[tauri::command(async)]
fn feedback_sign_out(feedback: State<Feedback>) -> bool {
    feedback.sign_out()
}

/// 누른 차례대로 저장되도록 다른 스레드로 넘기지 않는다.
#[tauri::command]
fn feedback_write(feedback: State<Feedback>, title: String, body: String) {
    feedback.write(title, body);
}

#[tauri::command]
fn feedback_clear(feedback: State<Feedback>) {
    feedback.clear();
}

#[tauri::command]
fn feedback_start(feedback: State<Feedback>, title: String, body: String) {
    feedback.start(title, body);
}

#[tauri::command]
fn feedback_cancel(feedback: State<Feedback>) -> bool {
    feedback.cancel()
}

#[tauri::command]
fn feedback_close(feedback: State<Feedback>) -> bool {
    feedback.close()
}

#[derive(Serialize)]
struct NotSent {
    unknown: bool,
    message: String,
}

impl From<Failure> for NotSent {
    fn from(failure: Failure) -> Self {
        Self {
            unknown: failure == Failure::Unknown,
            message: failure.message().into(),
        }
    }
}

/// 이슈 번호를 낸다. `progress`는 로그인 코드를, 보내기 시작하면 없음을 받는다.
#[tauri::command]
async fn feedback_send(
    app: AppHandle,
    progress: Channel<Option<String>>,
) -> std::result::Result<u64, NotSent> {
    let worker = app.clone();
    let sent = tauri::async_runtime::spawn_blocking(move || {
        let feedback = worker.state::<Feedback>();
        let issue = feedback.send(&|code| {
            let _ = progress.send(code.map(String::from));
            if code.is_some() {
                feedback.open_page(Page::Login);
            }
        })?;
        Ok(issue.number)
    });
    sent.await
        .unwrap_or_else(|_| Err(app.state::<Feedback>().crashed()))
        .map_err(NotSent::from)
}

#[tauri::command(async)]
fn feedback_page(feedback: State<Feedback>, page: Page) {
    feedback.open_page(page);
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Some(done) = platform::run_hidden() {
        return done;
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Feedback::new(platform::user_dir().ok(), APP))
        .invoke_handler(tauri::generate_handler![
            read,
            read_pf,
            diagnose,
            preview,
            apply,
            save_protected,
            pick_app,
            feedback_open,
            feedback_account,
            feedback_sign_out,
            feedback_write,
            feedback_clear,
            feedback_start,
            feedback_cancel,
            feedback_close,
            feedback_send,
            feedback_page
        ])
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && !may_quit(window.app_handle())
            {
                api.prevent_close();
            }
        });
    #[cfg(target_os = "macos")]
    let app = app.setup(|app| {
        quit::guard(app.handle().clone());
        Ok(())
    });
    #[cfg(target_os = "macos")]
    let app = app.menu(menu).on_menu_event(|app, event| {
        if event.id() == MANUAL {
            app.state::<Feedback>().open_page(Page::Manual);
        } else if event.id() == QUIT
            && let Some(window) = app.get_webview_window("main")
        {
            let _ = window.close();
        }
    });
    match app.run(tauri::generate_context!()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("화면을 띄우지 못했습니다: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
const QUIT: &str = "quit";
#[cfg(target_os = "macos")]
const MANUAL: &str = "manual";

/// 기본 메뉴의 끝내기는 바꾸는 중에도 앱을 끝내므로, 창 닫기와 같은 길로 보낸다.
#[cfg(target_os = "macos")]
fn menu(app: &AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem as Item, Submenu};
    let quit = MenuItem::with_id(app, QUIT, "Hossam Firewall 끝내기", true, Some("Cmd+Q"))?;
    let main = Submenu::with_items(
        app,
        "Hossam Firewall",
        true,
        &[
            &Item::about(app, Some("Hossam Firewall에 관하여"), None)?,
            &Item::separator(app)?,
            &Item::hide(app, Some("Hossam Firewall 가리기"))?,
            &Item::separator(app)?,
            &quit,
        ],
    )?;
    // 이 메뉴가 있어야 입력 칸에서 복사와 붙여넣기 단축키가 듣는다.
    let edit = Submenu::with_items(
        app,
        "편집",
        true,
        &[
            &Item::undo(app, Some("실행 취소"))?,
            &Item::redo(app, Some("다시 실행"))?,
            &Item::separator(app)?,
            &Item::cut(app, Some("오려두기"))?,
            &Item::copy(app, Some("복사하기"))?,
            &Item::paste(app, Some("붙여넣기"))?,
            &Item::select_all(app, Some("전체 선택"))?,
        ],
    )?;
    let manual = MenuItem::with_id(app, MANUAL, "사용법", true, None::<&str>)?;
    let help = Submenu::with_items(app, "도움말", true, &[&manual])?;
    Menu::with_items(app, &[&main, &edit, &help])
}
