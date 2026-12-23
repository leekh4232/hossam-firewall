//! 보내기 한 번의 취소와 전송. 둘이 겹쳐도 잠금 하나로 판단해 하나만 일어난다.

use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::{Failure, lock};

#[derive(Clone, Copy, PartialEq)]
enum State {
    /// 로그인까지. 취소할 수 있다.
    Open,
    /// 등록 요청을 보내기 시작함. 취소할 수 없다.
    Posting,
    Canceled,
}

pub struct Job {
    state: Mutex<State>,
    canceled: Condvar,
    #[cfg(test)]
    pub waits: Mutex<Vec<u64>>,
}

impl Job {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::Open),
            canceled: Condvar::new(),
            #[cfg(test)]
            waits: Mutex::default(),
        }
    }

    /// 이미 보내기 시작했으면 `false`
    pub fn cancel(&self) -> bool {
        let mut state = lock(&self.state);
        if *state == State::Posting {
            return false;
        }
        *state = State::Canceled;
        self.canceled.notify_all();
        true
    }

    pub fn start_post(&self) -> Result<(), Failure> {
        let mut state = lock(&self.state);
        if *state == State::Canceled {
            return Err(Failure::Canceled);
        }
        *state = State::Posting;
        Ok(())
    }

    /// 전송이 끝남. 전송 중이었으면 `true`
    pub fn end_post(&self) -> bool {
        let mut state = lock(&self.state);
        let posting = *state == State::Posting;
        if posting {
            *state = State::Open;
        }
        posting
    }

    pub fn check(&self) -> Result<(), Failure> {
        match *lock(&self.state) {
            State::Canceled => Err(Failure::Canceled),
            _ => Ok(()),
        }
    }

    pub fn wait(&self, seconds: u64) -> Result<(), Failure> {
        #[cfg(test)]
        let seconds = {
            lock(&self.waits).push(seconds);
            0
        };
        let open = |state: &mut State| *state != State::Canceled;
        drop(self.canceled.wait_timeout_while(
            lock(&self.state),
            Duration::from_secs(seconds),
            open,
        ));
        self.check()
    }
}
