//! 핵심 기능. 명령과 화면이 똑같이 부르며 화면과 출력 형식은 모른다.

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

/// 확인 대화상자에 보일 「바뀔 내용」. 아무것도 바꾸지 않는다.
#[derive(Debug, Serialize)]
pub struct Preview {
    /// 되돌리기면 되돌릴 원래 변경
    pub change: Change,
    /// 권한 없이 읽지 못하는 맥 포트 규칙은 없음
    pub before: Option<State>,
    pub after: Option<State>,
    /// 막히는 보호 대상. 있으면 첫 대상을 다시 입력받는다.
    pub hits: Vec<Item>,
    /// 새로 만드는 시스템 파일
    pub installs: Vec<&'static str>,
}

pub fn preview(change: &Change, keep: bool) -> Result<Preview> {
    let Plan {
        change,
        goal,
        undone,
    } = plan(change)?;
    let hits = protect::hits(&change, undone.is_some())?;
    let installs = platform::installs(&change, keep && undone.is_none());
    let before = if cfg!(target_os = "macos") && change.is_port() {
        None
    } else {
        Some(platform::read_state(&change)?)
    };
    let after = match (goal, &before) {
        (Goal::Do, Some(_)) => Some(platform::wanted(&change, keep || !change.is_port(), 0)?),
        (Goal::Do, None) => None,
        (Goal::Restore { expect, .. }, Some(now)) if expect != *now => {
            return Err(changed_elsewhere(&expect, now));
        }
        (Goal::Restore { want, .. }, _) => Some(want),
    };
    Ok(Preview {
        change,
        before,
        after,
        hits,
        installs,
    })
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

/// `confirming`은 인증과 적용이 끝나고 다시 읽어 확인하기 직전에 부른다.
pub fn apply(request: Request, confirming: &dyn Fn()) -> Result<Applied> {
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
    // 유지 기간은 포트 규칙에만 있다.
    let keep = request.keep || !plan.change.is_port();
    let mut record = history.begin(request.via, recorded, keep)?;
    let result = match execute(&plan, &request, &mut record, confirming) {
        // 사람이 그만둔 변경은 바뀐 것도 실패한 것도 아니라 기록하지 않는다.
        Err(e) if e.code == "auth_canceled" => {
            history.discard(record.id)?;
            return Err(e);
        }
        result => result,
    };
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
    Ok(Applied {
        changed: true,
        record: Some(record.id),
        before: record.before,
        after: record.after,
        warnings: result?,
    })
}

fn execute(
    plan: &Plan,
    request: &Request,
    record: &mut Record,
    confirming: &dyn Fn(),
) -> Result<Vec<&'static str>> {
    // 맥 pf는 관리자만 읽을 수 있어 읽기, 바꾸기, 확인을 인증 한 번에 한다.
    #[cfg(target_os = "macos")]
    if let Change::PortOpen { port, protocol } | Change::PortClose { port, protocol } = plan.change
    {
        let open = matches!(plan.change, Change::PortOpen { .. });
        let done = platform::set_port(port, protocol, open, request.keep, &plan.goal)?;
        record.before = Some(done.before);
        record.after = done.after;
        return done.result;
    }

    let change = &plan.change;
    let before = platform::read_state(change)?;
    record.before = Some(before.clone());
    let want = match &plan.goal {
        Goal::Do => platform::wanted(change, record.keep, record.id)?,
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
    if set.is_ok() {
        confirming();
    }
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
