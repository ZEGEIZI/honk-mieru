//! Underlay scheduling controller mirroring `enfein/mieru/v3/pkg/protocol/scheduler.go`.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::cipher::KEY_REFRESH_INTERVAL;
use crate::rng::fixed_int_vh;

fn schedule_idle_time() -> Duration {
    static IDLE: OnceLock<Duration> = OnceLock::new();
    *IDLE.get_or_init(|| KEY_REFRESH_INTERVAL + Duration::from_secs(fixed_int_vh(61) as u64))
}

#[derive(Debug, Default)]
struct Inner {
    pending: usize,
    last_schedule_time: Option<Instant>,
    disable_time: Option<Instant>,
}

/// Controls whether a client underlay may accept new multiplexed sessions.
#[derive(Debug, Default)]
pub struct ScheduleController {
    inner: Mutex<Inner>,
}

impl ScheduleController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_pending(&self) -> bool {
        let mut inner = self.inner.lock();
        let now = Instant::now();
        if let Some(disable_at) = inner.disable_time
            && now >= disable_at
        {
            return false;
        }
        inner.pending += 1;
        inner.last_schedule_time = Some(now);
        true
    }

    pub fn dec_pending(&self) {
        let mut inner = self.inner.lock();
        inner.pending = inner.pending.saturating_sub(1);
        inner.last_schedule_time = Some(Instant::now());
    }

    pub fn is_disabled(&self) -> bool {
        let inner = self.inner.lock();
        inner
            .disable_time
            .is_some_and(|disable_at| Instant::now() >= disable_at)
    }

    pub fn has_disable_time(&self) -> bool {
        self.inner.lock().disable_time.is_some()
    }

    pub fn is_idle(&self) -> bool {
        let inner = self.inner.lock();
        let idle = schedule_idle_time();
        let now = Instant::now();
        inner
            .disable_time
            .is_some_and(|disable_at| now.saturating_duration_since(disable_at) > idle)
            && inner
                .last_schedule_time
                .is_none_or(|last| now.saturating_duration_since(last) > idle)
    }

    pub fn try_disable_idle(&self) -> bool {
        let mut inner = self.inner.lock();
        if inner.disable_time.is_some() || inner.pending > 0 {
            return false;
        }
        let now = Instant::now();
        if inner
            .last_schedule_time
            .is_some_and(|last| now.saturating_duration_since(last) < schedule_idle_time())
        {
            return false;
        }
        inner.disable_time = Some(now);
        true
    }

    pub fn set_remaining_time(&self, duration: Duration) {
        let mut inner = self.inner.lock();
        if inner.disable_time.is_some() {
            return;
        }
        inner.disable_time = Some(Instant::now() + duration);
    }
}
