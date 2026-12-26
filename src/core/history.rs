use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::PathBuf;

use chrono::{DateTime, Local, SecondsFormat};
use serde::{Deserialize, Serialize};

use super::error::{Error, Result};
use super::model::{Change, State, Via};
use super::platform::with_user_files;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Applied,
    Failed,
    Undone,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub time: String,
    pub via: Via,
    #[serde(flatten)]
    pub change: Change,
    pub keep: bool,
    pub before: Option<State>,
    pub after: Option<State>,
    pub status: Status,
    pub undone_by: Option<u64>,
    /// 실패했을 때의 오류 코드
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct History {
    dir: PathBuf,
}

impl History {
    pub fn open(dir: PathBuf) -> Result<Self> {
        with_user_files(&dir, || fs::create_dir_all(&dir))?;
        Ok(Self { dir })
    }

    /// 한 번에 변경 하나만 한다. 돌려준 파일을 놓으면 잠금이 풀린다.
    pub fn lock(&self) -> Result<File> {
        let file = with_user_files(&self.dir, || File::create(self.dir.join("lock")))?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(Error::failed(
                "busy",
                "다른 변경이 진행 중입니다. 아무것도 바꾸지 않았습니다.",
            )
            .next("진행 중인 변경이 끝난 뒤 다시 시도하세요.")),
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// 재부팅으로 사라진 변경은 읽을 때 `expired`로 바꿔 보인다.
    pub fn load(&self, booted: Option<DateTime<Local>>) -> Result<Vec<Record>> {
        let mut records = self.read()?;
        for r in &mut records {
            let before_boot = DateTime::parse_from_rfc3339(&r.time)
                .ok()
                .zip(booted)
                .is_some_and(|(time, boot)| time < boot);
            if r.status == Status::Applied && r.change.is_port() && !r.keep && before_boot {
                r.status = Status::Expired;
            }
        }
        Ok(records)
    }

    pub fn begin(&self, via: Via, change: Change, keep: bool) -> Result<Record> {
        let mut records = self.read()?;
        let record = Record {
            id: records.iter().map(|r| r.id).max().unwrap_or(0) + 1,
            time: Local::now().to_rfc3339_opts(SecondsFormat::Secs, false),
            via,
            change,
            keep,
            before: None,
            after: None,
            status: Status::Pending,
            undone_by: None,
            error: None,
        };
        records.push(record.clone());
        self.write(&records)?;
        Ok(record)
    }

    /// 같은 번호의 기록을 바꾼다. `undone`이 있으면 그 기록을 되돌린 것으로 표시한다.
    pub fn finish(&self, record: &Record, undone: Option<u64>) -> Result<()> {
        let mut records = self.read()?;
        for r in &mut records {
            if r.id == record.id {
                *r = record.clone();
            } else if Some(r.id) == undone {
                r.status = Status::Undone;
                r.undone_by = Some(record.id);
            }
        }
        self.write(&records)
    }

    /// 바꿀 것이 없던 변경과 인증 창에서 취소한 변경은 기록으로 남기지 않는다.
    pub fn discard(&self, id: u64) -> Result<()> {
        let mut records = self.read()?;
        records.retain(|r| r.id != id);
        self.write(&records)
    }

    fn path(&self) -> PathBuf {
        self.dir.join("history.jsonl")
    }

    fn write(&self, records: &[Record]) -> Result<()> {
        let mut text = String::new();
        for r in records {
            text += &serde_json::to_string(r)?;
            text.push('\n');
        }
        let new = self.dir.join("history.jsonl.new");
        with_user_files(&self.dir, || {
            fs::write(&new, text)?;
            fs::rename(new, self.path())
        })
    }

    fn read(&self) -> Result<Vec<Record>> {
        let path = self.path();
        let text = with_user_files(&self.dir, || match fs::read_to_string(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
            text => text,
        })?;
        text.lines()
            .map(|line| {
                serde_json::from_str(line).map_err(|e| {
                    Error::failed("bad_history", format!("변경 기록을 읽지 못했습니다: {e}"))
                        .next(format!("파일을 확인하세요: {}", path.display()))
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::Proto;
    use chrono::TimeDelta;

    #[test]
    fn records_survive_rewrite_and_expire_after_boot() {
        let dir = std::env::temp_dir().join(format!("hossam-firewall-test-{}", std::process::id()));
        let history = History::open(dir.clone()).unwrap();
        let change = Change::PortClose {
            port: 8080,
            protocol: Proto::Tcp,
        };
        let mut first = history.begin(Via::Command, change.clone(), false).unwrap();
        first.status = Status::Applied;
        history.finish(&first, None).unwrap();
        let undo = Change::Undo { record: first.id };
        let mut second = history.begin(Via::Gui, undo, true).unwrap();
        assert_eq!(second.id, first.id + 1);

        let later = Local::now() + TimeDelta::hours(1);
        assert_eq!(
            history.load(Some(later)).unwrap()[0].status,
            Status::Expired
        );
        assert_eq!(history.load(None).unwrap()[0].status, Status::Applied);

        second.status = Status::Applied;
        history.finish(&second, Some(first.id)).unwrap();
        let first = &history.load(None).unwrap()[0];
        assert_eq!(first.change, change);
        assert_eq!(
            (first.status, first.undone_by),
            (Status::Undone, Some(second.id))
        );

        let _held = history.lock().unwrap();
        assert_eq!(history.lock().unwrap_err().code, "busy");
        fs::remove_dir_all(dir).unwrap();
    }
}
