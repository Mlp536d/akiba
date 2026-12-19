//! In-memory store for ephemeral messages. Nothing here touches the disk.
//!
//! The 12 h lifetime is counted from the sending date. See [`EphemeralStore`]
//! for how it is enforced.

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
    /// Monotonic deadline, fixed at insertion.
    deadline: Duration,
    /// Wall-clock deadline (`sent_at + EPHEMERAL_TTL`), milliseconds since the epoch.
    expiry_wall: u64,
}

/// In-memory store of ephemeral messages.
///
/// An entry expires at the EARLIER of two deadlines:
/// - a monotonic deadline fixed at insertion (`mono + (expiry_wall - wall)`),
///   so moving the wall clock backwards cannot extend the lifetime;
/// - the wall deadline `sent_at + EPHEMERAL_TTL`, because the monotonic clock
///   does not count suspend on Linux (CLOCK_MONOTONIC) or macOS
///   (CLOCK_UPTIME_RAW): a laptop that slept for 8 h would otherwise keep the
///   message 8 h too long. A suspend looks like a forward wall-clock jump.
///
/// Purging is pull-only: nothing runs on its own, so the runtime must call
/// [`EphemeralStore::purge_expired`] periodically (a later plan).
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
        self.entries.insert(
            msg.message.id,
            Entry {
                msg,
                deadline,
                expiry_wall: expiry,
            },
        );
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
        let wall = self.clock.wall().0;
        if now >= e.deadline || wall >= e.expiry_wall {
            return None;
        }
        let by_mono = e.deadline - now;
        let by_wall = Duration::from_millis(e.expiry_wall - wall);
        Some(by_mono.min(by_wall))
    }

    /// Removes expired messages and returns how many were removed.
    pub fn purge_expired(&mut self) -> usize {
        let now = self.clock.mono();
        let before = self.entries.len();
        let wall = self.clock.wall().0;
        self.entries
            .retain(|_, e| now < e.deadline && wall < e.expiry_wall);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
