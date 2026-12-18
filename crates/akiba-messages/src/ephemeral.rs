//! In-memory store for ephemeral messages. Nothing here touches the disk.
//!
//! The 12 h lifetime is counted from the sending date, but enforced on the
//! monotonic clock: the deadline is fixed at insertion, so later wall-clock
//! changes cannot extend or shorten it.

use crate::clock::Clock;
use akiba_proto::message::{MessageError, MessageId, MessageMode, RoomId, SignedMessage};
use std::collections::HashMap;
use std::time::Duration;

/// Lifetime of an ephemeral message, from its sending date.
pub const EPHEMERAL_TTL: Duration = Duration::from_secs(12 * 3600);
/// Largest accepted lead of a sending date over the local wall clock.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    Duplicate,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EphemeralError {
    #[error("message is not ephemeral")]
    NotEphemeral,
    #[error("sending date is too far in the future")]
    TooFarInFuture,
    #[error("message has already expired")]
    Expired,
    #[error("invalid message: {0}")]
    Invalid(MessageError),
}

struct Entry {
    msg: SignedMessage,
    /// Monotonic deadline.
    deadline: Duration,
}

pub struct EphemeralStore<C: Clock> {
    clock: C,
    entries: HashMap<MessageId, Entry>,
}

impl<C: Clock> EphemeralStore<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            entries: HashMap::new(),
        }
    }

    /// Checks, in order: signature, mode, future skew, expiry, duplicate.
    pub fn insert(&mut self, msg: SignedMessage) -> Result<InsertOutcome, EphemeralError> {
        msg.verify().map_err(EphemeralError::Invalid)?;
        if msg.message.mode != MessageMode::Ephemeral {
            return Err(EphemeralError::NotEphemeral);
        }
        let wall = self.clock.wall().0;
        let sent = msg.message.sent_at.0;
        let skew_ms = MAX_FUTURE_SKEW.as_millis() as u64;
        let ttl_ms = EPHEMERAL_TTL.as_millis() as u64;
        if sent > wall.saturating_add(skew_ms) {
            return Err(EphemeralError::TooFarInFuture);
        }
        let expiry = sent.saturating_add(ttl_ms);
        if expiry <= wall {
            return Err(EphemeralError::Expired);
        }
        if self.entries.contains_key(&msg.message.id) {
            return Ok(InsertOutcome::Duplicate);
        }
        let deadline = self.clock.mono() + Duration::from_millis(expiry - wall);
        self.entries.insert(msg.message.id, Entry { msg, deadline });
        Ok(InsertOutcome::Inserted)
    }

    /// Live messages of a room (after purging), ordered by sending date then id.
    pub fn messages(&mut self, room: &RoomId) -> Vec<&SignedMessage> {
        self.purge_expired();
        let mut out: Vec<&SignedMessage> = self
            .entries
            .values()
            .map(|e| &e.msg)
            .filter(|m| &m.message.room == room)
            .collect();
        out.sort_by_key(|m| (m.message.sent_at, m.message.id.0));
        out
    }

    /// Time left before the message is purged, if it is still stored.
    pub fn remaining(&self, id: &MessageId) -> Option<Duration> {
        let e = self.entries.get(id)?;
        let now = self.clock.mono();
        (e.deadline > now).then(|| e.deadline - now)
    }

    /// Removes expired messages and returns how many were removed.
    pub fn purge_expired(&mut self) -> usize {
        let now = self.clock.mono();
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.deadline);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
