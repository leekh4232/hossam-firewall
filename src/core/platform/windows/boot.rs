//! 「재부팅까지」 넣은 규칙을 부팅 때 지우는 예약 작업
//!
//! 작업은 SYSTEM으로 돌므로 사용자가 고칠 수 있는 실행 파일을 부르지 않는다.
//! 관리자만 쓰는 폴더에 이 실행 파일을 복사해 두고 그것을 부른다.

use std::thread::sleep;
use std::time::Duration;

use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::*;
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;

use super::admin::{shared_dir, write_shared};
use super::firewall::Firewall;
use super::rules::{self, Rules};
use crate::core::error::{Error, Result};

const TASK: &str = "hossam-firewall-clean-temporary";
const PROGRAM: &str = "hossam-firewall.exe";
/// 관리자와 시스템만 바꾸고 일반 사용자는 보기만 한다.
const TASK_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// 임시 규칙을 넣기 전에 부른다. 이미 있으면 새 판으로 바꾼다.
pub fn install() -> Result<()> {
    let program = std::fs::read(std::env::current_exe()?)?;
    let program = write_shared(PROGRAM, &program)?;
    let xml = task_xml(&program.to_string_lossy());
    let none = VARIANT::default();
    // SAFETY: COM 호출에 넘기는 글과 값은 호출이 끝날 때까지 살아 있다.
    unsafe {
        folder()?.RegisterTask(
            &BSTR::from(TASK),
            &BSTR::from(xml),
            TASK_CREATE_OR_UPDATE.0,
            &VARIANT::from("S-1-5-18"),
            &none,
            TASK_LOGON_SERVICE_ACCOUNT,
            &VARIANT::from(TASK_SDDL),
        )?;
    }
    Ok(())
}

/// 부팅 때 예약 작업이 부른다. 방화벽 서비스가 늦게 뜰 수 있어 1분까지 다시 해 본다.
pub fn clean() -> Result<()> {
    let mut result = remove_temporary();
    for _ in 0..30 {
        if result.is_ok() {
            break;
        }
        sleep(Duration::from_secs(2));
        result = remove_temporary();
    }
    result?;
    // 지울 규칙이 없으면 작업도 남기지 않는다. 다음 임시 규칙을 넣을 때 다시 만든다.
    // 실행 파일은 지금 돌고 있는 자신이라 지우지 못한다.
    delete_task()
}

/// 임시 규칙이 하나도 남지 않았으면 작업과 복사해 둔 실행 파일을 지운다.
/// 방금 지운 규칙 `removed`는 목록에 늦게 반영될 수 있어 세지 않는다.
pub fn uninstall_if_unused(firewall: &Firewall, removed: &[String]) -> Result<()> {
    let rules = firewall.rules()?;
    let left = |name: &String| rules::temporary(name) && !removed.contains(name);
    if hides_names(&rules) || rules.list.iter().any(|r| left(&r.name)) {
        return Ok(());
    }
    delete_task()?;
    std::fs::remove_file(shared_dir()?.join(PROGRAM))?;
    Ok(())
}

fn delete_task() -> Result<()> {
    unsafe { folder()?.DeleteTask(&BSTR::from(TASK), 0) }?;
    Ok(())
}

/// 이름을 못 읽은 규칙은 임시 규칙일 수 있다.
fn hides_names(rules: &Rules) -> bool {
    !rules.skipped.is_empty() || rules.list.iter().any(|r| r.lacks(&["name"]))
}

fn remove_temporary() -> Result<()> {
    let firewall = Firewall::open()?;
    let rules = firewall.rules()?;
    for rule in rules.list.iter().filter(|r| rules::temporary(&r.name)) {
        firewall.remove_named(&rule.name)?;
    }
    // 작업을 남기고 다음 부팅 때 다시 본다.
    if hides_names(&rules) {
        return Err(Error::failed(
            "unreadable_rules",
            "읽지 못한 방화벽 규칙이 있습니다.",
        ));
    }
    Ok(())
}

/// COM은 [`Firewall::open`]이 먼저 켠다.
fn folder() -> Result<ITaskFolder> {
    let none = VARIANT::default();
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        service.Connect(&none, &none, &none, &none)?;
        Ok(service.GetFolder(&BSTR::from("\\"))?)
    }
}

/// 기본값대로면 배터리로 켰을 때 돌지 않으므로 전원 조건을 끈다.
fn task_xml(program: &str) -> String {
    let program = program.replace('&', "&amp;").replace('<', "&lt;");
    let argument = super::CLEAN;
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>hossam-firewall이 재부팅까지만 넣은 방화벽 규칙을 지움</Description></RegistrationInfo>
<Triggers><BootTrigger/></Triggers>
<Principals><Principal id="system"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings>
<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
<ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
</Settings>
<Actions Context="system"><Exec><Command>{program}</Command><Arguments>{argument}</Arguments></Exec></Actions>
</Task>"#
    )
}
