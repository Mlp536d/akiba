//! Time sources: wall clock (message dates) and monotonic clock (lifetimes).

use akiba_proto::message::Timestamp;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Two time sources. `wall` can jump (manual change, time zone); `mono` never goes back.
pub trait Clock {
    /// Wall-clock time, milliseconds since the Unix epoch.
    fn wall(&self) -> Timestamp;
    /// Monotonic time elapsed since an arbitrary fixed origin.
    fn mono(&self) -> Duration;
}

/// Real clock: system time and an `Instant` taken at creation.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> SystemClock {
        SystemClock {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn wall(&self) -> Timestamp {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        Timestamp(u64::try_from(ms).unwrap_or(u64::MAX))
    }

    fn mono(&self) -> Duration {
        self.origin.elapsed()
    }
}

#[derive(Debug)]
struct ManualState {
    wall_ms: u64,
    mono: Duration,
}

/// Controllable clock for tests. Clones share the same state.
#[derive(Debug, Clone)]
pub struct ManualClock {
    state: Arc<Mutex<ManualState>>,
}

impl ManualClock {
    pub fn new(wall: Timestamp) -> ManualClock {
        ManualClock {
            state: Arc::new(Mutex::new(ManualState {
                wall_ms: wall.0,
                mono: Duration::ZERO,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ManualState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Advances both clocks.
    pub fn advance(&self, d: Duration) {
        let mut s = self.lock();
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        s.wall_ms = s.wall_ms.saturating_add(ms);
        s.mono += d;
    }

    /// Moves the wall clock only (positive or negative), as a manual time change would.
    pub fn shift_wall(&self, delta_ms: i64) {
        let mut s = self.lock();
        s.wall_ms = s.wall_ms.saturating_add_signed(delta_ms);
    }
}

impl Clock for ManualClock {
    fn wall(&self) -> Timestamp {
        Timestamp(self.lock().wall_ms)
    }

    fn mono(&self) -> Duration {
        self.lock().mono
    }
}
