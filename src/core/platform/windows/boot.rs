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

use super::admin::write_shared;
use super::firewall::Firewall;
use super::rules;
use crate::core::error::{Error, Result};

const TASK: &str = "hossam-firewall-clean-temporary";
/// 관리자와 시스템만 바꾸고 일반 사용자는 보기만 한다.
const TASK_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// 임시 규칙을 넣기 전에 부른다. 이미 있으면 새 판으로 바꾼다.
pub fn install() -> Result<()> {
    let program = std::fs::read(std::env::current_exe()?)?;
    let program = write_shared("hossam-firewall.exe", &program)?;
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
    unsafe { folder()?.DeleteTask(&BSTR::from(TASK), 0) }?;
    Ok(())
}

fn remove_temporary() -> Result<()> {
    let firewall = Firewall::open()?;
    let rules = firewall.rules()?;
    for rule in rules.list.iter().filter(|r| rules::temporary(&r.name)) {
        firewall.remove(&rule.name)?;
    }
    // 이름을 못 읽은 규칙이 임시 규칙일 수 있어 작업을 남기고 다음 부팅 때 다시 본다.
    if !rules.skipped.is_empty() || rules.list.iter().any(|r| r.lacks(&["name"])) {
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
