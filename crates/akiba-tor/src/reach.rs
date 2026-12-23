//! Whether others can reach the private service, known only by connecting to it
//! as they would. arti's own service status is never read: it can say "running"
//! long after the service has become reachable, or without it being so.

use std::time::Duration;

use crate::keys::{IsolationToken, OnionAddress};
use crate::transport::Transport;

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);
const SEARCHING: Duration = Duration::from_secs(15);
const SETTLED: Duration = Duration::from_secs(5 * 60);
const FAILURES_BEFORE_UNREACHABLE: u8 = 3;

/// `since` is the clock given to `on_result` when the state was entered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reachability {
    #[default]
    Unknown,
    Reachable {
        since: Duration,
    },
    Unreachable {
        since: Duration,
    },
}

#[derive(Debug, Default)]
pub struct ReachabilityProbe {
    state: Reachability,
    failures: u8,
}

impl ReachabilityProbe {
    pub fn new() -> ReachabilityProbe {
        ReachabilityProbe::default()
    }

    /// Takes the result of a probe made at `now` and returns the state.
    pub fn on_result(&mut self, ok: bool, now: Duration) -> Reachability {
        if ok {
            self.failures = 0;
            if !matches!(self.state, Reachability::Reachable { .. }) {
                self.state = Reachability::Reachable { since: now };
            }
        } else {
            self.failures = self.failures.saturating_add(1);
            if self.failures >= FAILURES_BEFORE_UNREACHABLE
                && !matches!(self.state, Reachability::Unreachable { .. })
            {
                self.state = Reachability::Unreachable { since: now };
            }
        }
        self.state
    }

    /// Pause before the next probe.
    pub fn next_delay(&self) -> Duration {
        match self.state {
            Reachability::Reachable { .. } => SETTLED,
            Reachability::Unknown | Reachability::Unreachable { .. } => SEARCHING,
        }
    }
}

/// One isolated connection to the own service, closed at once. The transport
/// must already hold the probe's client key for `own`.
pub async fn probe_once<T: Transport>(transport: &T, own: &OnionAddress) -> bool {
    transport
        .connect_once(own, IsolationToken::fresh(), ATTEMPT_TIMEOUT)
        .await
        .is_ok()
}
