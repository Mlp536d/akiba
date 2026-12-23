//! Connecting to a peer: every attempt in a fresh isolation group, each one cut
//! at its timeout, pauses doubling up to a cap, all within a deadline.

use std::time::Duration;

use tokio::time::Instant;

use crate::keys::{IsolationToken, OnionAddress};
use crate::transport::{ConnectError, Transport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub attempt_timeout: Duration,
    pub first_pause: Duration,
    pub max_pause: Duration,
    pub deadline: Duration,
}

impl RetryPolicy {
    /// Reaching a contact's onion service.
    pub const PEER: RetryPolicy = RetryPolicy {
        attempt_timeout: Duration::from_secs(20),
        first_pause: Duration::from_secs(2),
        max_pause: Duration::from_secs(30),
        deadline: Duration::from_secs(180),
    };
}

/// Retries until a stream, a missing client key (retrying would not help), or
/// the deadline; then returns the last error.
pub async fn connect_with_retry<T: Transport>(
    transport: &T,
    to: &OnionAddress,
    policy: &RetryPolicy,
) -> Result<T::Stream, ConnectError> {
    let deadline = Instant::now() + policy.deadline;
    let mut pause = policy.first_pause;
    loop {
        let budget = policy
            .attempt_timeout
            .min(deadline.saturating_duration_since(Instant::now()));
        let attempt = transport.connect_once(to, IsolationToken::fresh(), budget);
        // Cut here as well, whatever the transport does with its timeout.
        let error = match tokio::time::timeout(budget, attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(ConnectError::AuthRequired)) => return Err(ConnectError::AuthRequired),
            Ok(Err(error)) => error,
            Err(_) => ConnectError::Timeout,
        };
        if deadline.saturating_duration_since(Instant::now()) <= pause {
            return Err(error);
        }
        tokio::time::sleep(pause).await;
        pause = pause.saturating_mul(2).min(policy.max_pause);
    }
}
