//! 핵심 기능. 메뉴와 명령이 똑같이 부르며 화면과 출력 형식은 모른다.

pub mod error;
pub mod history;
pub mod model;
pub mod platform;
pub mod protect;

use std::thread::sleep;
use std::time::Duration;

use serde::Serialize;
use serde_json::json;

use error::{Error, Kind, Result};
use history::{History, Record, Status};
use model::{Change, State, Via};
use protect::{Item, Setup};

pub struct Request {
    pub change: Change,
    pub keep: bool,
    pub via: Via,
    /// 보호 대상을 막을 때 사람이 다시 입력한 글
    pub typed: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Applied {
    pub changed: bool,
    /// 바꿀 것이 없었으면 기록도 없다.
    pub record: Option<u64>,
    pub before: Option<State>,
    pub after: Option<State>,
    #[serde(skip)]
    pub warnings: Vec<&'static str>,
}

/// 원래 변경을 그대로 하거나, 기록해 둔 값으로 되돌린다.
pub enum Goal {
    Do,
    Restore { expect: State, want: State },
}

struct Plan {
    change: Change,
    goal: Goal,
    undone: Option<u64>,
}

fn history() -> Result<History> {
    History::open(platform::user_dir()?)
}

pub fn records() -> Result<Vec<Record>> {
    history()?.load(platform::boot_time())
}

/// 결과에 늘 함께 내는 경고
pub fn warnings() -> Vec<&'static str> {
    match protect::load().map(|l| l.setup) {
        Ok(Setup::Registered) => vec![],
        Ok(Setup::Pending) => vec!["protected_setup_pending"],
        Ok(Setup::Untrusted) | Err(_) => vec!["protected_list_untrusted"],
    }
}

/// 이 변경으로 막히는 보호 대상. 메뉴가 다시 입력을 받을지 정할 때 쓴다.
pub fn protected_hits(change: &Change) -> Result<Vec<Item>> {
    let plan = plan(change)?;
    protect::hits(&plan.change, plan.undone.is_some())
}

fn plan(change: &Change) -> Result<Plan> {
    let Change::Undo { record: id } = *change else {
        return Ok(Plan {
            change: platform::resolve(change.clone())?,
            goal: Goal::Do,
            undone: None,
        });
    };
    let record = records()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| Error::failed("not_found", format!("기록 {id}번이 없습니다.")))?;
    match (record.status, record.change, record.before, record.after) {
        (_, Change::Undo { .. }, ..) => Err(Error::failed(
            "not_undoable",
            "되돌린 기록은 다시 되돌릴 수 없습니다.",
        )
        .next("같은 변경을 새로 하세요.")),
        (Status::Applied, change, Some(before), Some(after)) => Ok(Plan {
            change,
            goal: Goal::Restore {
                expect: after,
                want: before,
            },
            undone: Some(id),
        }),
        _ => Err(Error::failed(
            "not_undoable",
            format!("기록 {id}번은 적용된 상태가 아니라 되돌릴 수 없습니다."),
        )),
    }
}

pub fn apply(request: Request) -> Result<Applied> {
    let history = history()?;
    let _lock = history.lock()?;
    let plan = plan(&request.change)?;
    let undo = plan.undone.is_some();
    protect::guard(&plan.change, undo, request.via, request.typed.as_deref())?;

    let recorded = if undo {
        request.change.clone()
    } else {
        plan.change.clone()
    };
    let keep = request.keep || !platform::TEMPORARY_RULES;
    let mut record = history.begin(request.via, recorded, keep)?;
    let result = execute(&plan, &request, &mut record);
    match &result {
        Ok(_) if record.before == record.after => {
            history.discard(record.id)?;
            return Ok(Applied {
                changed: false,
                record: None,
                before: record.before,
                after: record.after,
                warnings: result?,
            });
        }
        Ok(_) => record.status = Status::Applied,
        Err(e) => {
            record.status = Status::Failed;
            record.error = Some(e.code.into());
        }
    }
    history.finish(&record, plan.undone.filter(|_| result.is_ok()))?;
    let mut warnings = result?;
    if !request.keep && !undo && plan.change.is_port() && !platform::TEMPORARY_RULES {
        warnings.push("temporary_not_supported");
    }
    Ok(Applied {
        changed: true,
        record: Some(record.id),
        before: record.before,
        after: record.after,
        warnings,
    })
}

fn execute(plan: &Plan, request: &Request, record: &mut Record) -> Result<Vec<&'static str>> {
    // 맥 pf는 관리자만 읽을 수 있어 읽기, 바꾸기, 확인을 인증 한 번에 한다.
    #[cfg(target_os = "macos")]
    if let Change::PortOpen { port, protocol } | Change::PortClose { port, protocol } = plan.change
    {
        let open = matches!(plan.change, Change::PortOpen { .. });
        let done = platform::set_port(port, protocol, open, request.keep, &plan.goal, request.via)?;
        record.before = Some(done.before);
        record.after = done.after;
        return done.result;
    }

    let change = &plan.change;
    let before = platform::read_state(change)?;
    record.before = Some(before.clone());
    let want = match &plan.goal {
        Goal::Do => platform::wanted(change, record.id)?,
        Goal::Restore { expect, want } if before == *expect => want.clone(),
        Goal::Restore { expect, .. } => return Err(changed_elsewhere(expect, &before)),
    };
    if before == want {
        record.after = Some(before);
        return Ok(vec![]);
    }
    let set = platform::set_state(platform::Set {
        change: change.clone(),
        undo: plan.undone.is_some(),
        from: before,
        to: want.clone(),
        via: request.via,
        typed: request.typed.clone(),
    });
    // 윈도우는 새 규칙이 보이기까지 조금 늦을 수 있어 짧게 다시 읽는다.
    let mut after = platform::read_state(change)?;
    for _ in 0..10 {
        if after == want || set.is_err() {
            break;
        }
        sleep(Duration::from_millis(200));
        after = platform::read_state(change)?;
    }
    record.after = Some(after.clone());
    if after == want {
        return Ok(vec![]);
    }
    set?;
    Err(Error::failed(
        "verify_failed",
        "바꾼 뒤 다시 읽은 값이 원하는 값과 다릅니다.",
    )
    .details(json!({"wanted": want, "now": after})))
}

pub fn changed_elsewhere(expect: &State, now: &State) -> Error {
    Error::new(
        Kind::Changed,
        "changed_elsewhere",
        "그 사이 다른 곳에서 바뀌어 되돌리지 않았습니다. 아무것도 바꾸지 않았습니다.",
    )
    .details(json!({"recorded": expect, "now": now}))
}
