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
    /// 다른 창이나 명령이 지금 하는 중. 파일에는 적지 않는다.
    Running,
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

impl Record {
    /// 실패했어도 바뀐 것이 남아 있으면 되돌릴 수 있다.
    pub fn undoable(&self) -> bool {
        let left = self.before.is_some() && self.after.is_some() && self.before != self.after;
        left && !matches!(self.change, Change::Undo { .. })
            && matches!(self.status, Status::Applied | Status::Failed)
    }
}

#[derive(Debug)]
pub struct Loaded {
    pub records: Vec<Record>,
    /// 못 읽은 줄의 번호. 1부터 센다.
    pub unreadable: Vec<usize>,
}

/// 못 읽은 줄은 다시 쓸 때 바이트 그대로 둔다. 새 판이 쓴 기록일 수 있다.
enum Line {
    Record(Box<Record>),
    Unreadable(Vec<u8>),
}

impl Line {
    fn parse(bytes: &[u8]) -> Self {
        match serde_json::from_slice(bytes) {
            Ok(record) => Self::Record(record),
            Err(_) => Self::Unreadable(bytes.into()),
        }
    }

    fn id(&self) -> Option<u64> {
        match self {
            Self::Record(record) => Some(record.id),
            Self::Unreadable(bytes) => {
                let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
                value.get("id")?.as_u64()
            }
        }
    }

    fn record(&mut self) -> Option<&mut Record> {
        match self {
            Self::Record(record) => Some(record),
            Self::Unreadable(_) => None,
        }
    }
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
    pub fn load(&self, booted: Option<DateTime<Local>>) -> Result<Loaded> {
        let mut records = Vec::new();
        let mut unreadable = Vec::new();
        for (index, line) in self.read()?.into_iter().enumerate() {
            match line {
                Line::Record(record) => records.push(*record),
                Line::Unreadable(_) => unreadable.push(index + 1),
            }
        }
        for r in &mut records {
            let before_boot = DateTime::parse_from_rfc3339(&r.time)
                .ok()
                .zip(booted)
                .is_some_and(|(time, boot)| time < boot);
            if r.status == Status::Applied && r.change.is_port() && !r.keep && before_boot {
                r.status = Status::Expired;
            }
        }
        if let Some(last) = records.last_mut()
            && last.status == Status::Pending
            && self.locked()
        {
            last.status = Status::Running;
        }
        Ok(Loaded {
            records,
            unreadable,
        })
    }

    fn locked(&self) -> bool {
        File::open(self.dir.join("lock"))
            .is_ok_and(|file| matches!(file.try_lock_shared(), Err(TryLockError::WouldBlock)))
    }

    pub fn begin(&self, via: Via, change: Change, keep: bool) -> Result<Record> {
        let mut lines = self.read()?;
        let record = Record {
            id: lines.iter().filter_map(Line::id).max().unwrap_or(0) + 1,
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
        lines.push(Line::Record(Box::new(record.clone())));
        self.write(&lines)?;
        Ok(record)
    }

    /// 같은 번호의 기록을 바꾼다. `undone`이 있으면 그 기록을 되돌린 것으로 표시한다.
    pub fn finish(&self, record: &Record, undone: Option<u64>) -> Result<()> {
        let mut lines = self.read()?;
        for r in lines.iter_mut().filter_map(Line::record) {
            if r.id == record.id {
                *r = record.clone();
            } else if Some(r.id) == undone {
                r.status = Status::Undone;
                r.undone_by = Some(record.id);
            }
        }
        self.write(&lines)
    }

    /// 바꿀 것이 없던 변경과 인증 창에서 취소한 변경은 기록으로 남기지 않는다.
    pub fn discard(&self, id: u64) -> Result<()> {
        let mut lines = self.read()?;
        lines.retain(|line| !matches!(line, Line::Record(r) if r.id == id));
        self.write(&lines)
    }

    fn path(&self) -> PathBuf {
        self.dir.join("history.jsonl")
    }

    fn write(&self, lines: &[Line]) -> Result<()> {
        let mut text = Vec::new();
        for line in lines {
            match line {
                Line::Record(record) => serde_json::to_writer(&mut text, record)?,
                Line::Unreadable(bytes) => text.extend(bytes),
            }
            text.push(b'\n');
        }
        let new = self.dir.join("history.jsonl.new");
        with_user_files(&self.dir, || {
            fs::write(&new, text)?;
            fs::rename(new, self.path())
        })
    }

    fn read(&self) -> Result<Vec<Line>> {
        let path = self.path();
        let text = with_user_files(&self.dir, || match fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            text => text,
        })?;
        let text = text.strip_suffix(b"\n").unwrap_or(&text);
        if text.is_empty() {
            return Ok(Vec::new());
        }
        Ok(text.split(|byte| *byte == b'\n').map(Line::parse).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::Proto;
    use chrono::TimeDelta;

    #[test]
    fn records_survive_rewrite_and_expire_after_boot() {
        let dir =
            std::env::temp_dir().join(format!("mallang-firewall-test-{}", std::process::id()));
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
            history.load(Some(later)).unwrap().records[0].status,
            Status::Expired
        );
        assert_eq!(
            history.load(None).unwrap().records[0].status,
            Status::Applied
        );

        second.status = Status::Applied;
        history.finish(&second, Some(first.id)).unwrap();
        let first = &history.load(None).unwrap().records[0];
        assert_eq!(first.change, change);
        assert_eq!(
            (first.status, first.undone_by),
            (Status::Undone, Some(second.id))
        );

        history.begin(Via::Gui, change, true).unwrap();
        let last = || history.load(None).unwrap().records.pop().unwrap().status;
        assert_eq!(last(), Status::Pending);
        let _held = history.lock().unwrap();
        assert_eq!(last(), Status::Running);
        assert_eq!(history.lock().unwrap_err().code, "busy");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_broken_line_does_not_stop_the_rest() {
        let dir = std::env::temp_dir().join(format!("mallang-firewall-bad-{}", std::process::id()));
        let history = History::open(dir.clone()).unwrap();
        let change = Change::StealthSet { enabled: true };
        history.begin(Via::Gui, change.clone(), true).unwrap();
        let broken: &[u8] = b"{\"id\":7,\"action\":\"new_action\"}\n\xff\xfe broken\n";
        let mut text = fs::read(history.path()).unwrap();
        text.extend(broken);
        fs::write(history.path(), text).unwrap();

        let loaded = history.load(None).unwrap();
        assert_eq!((loaded.records.len(), loaded.unreadable), (1, vec![2, 3]));
        // 못 읽은 기록의 번호도 다시 쓰지 않는다.
        let next = history.begin(Via::Gui, change, true).unwrap();
        assert_eq!(next.id, 8);
        history.discard(8).unwrap();
        assert!(fs::read(history.path()).unwrap().ends_with(broken));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failure_that_left_a_change_can_be_undone() {
        let state = |enabled| Some(State::Toggle { enabled });
        let mut record = Record {
            id: 1,
            time: String::new(),
            via: Via::Gui,
            change: Change::StealthSet { enabled: true },
            keep: true,
            before: state(false),
            after: state(true),
            status: Status::Failed,
            undone_by: None,
            error: None,
        };
        assert!(record.undoable());
        record.after = state(false);
        assert!(!record.undoable());
        record.after = state(true);
        record.status = Status::Pending;
        assert!(!record.undoable());
    }
}
