//! Keys of messages already seen, kept after the messages themselves are purged,
//! so a purged ephemeral message cannot be replayed as new.

use crate::clock::Clock;
use crate::ephemeral::{MAX_FUTURE_SKEW, MAX_LIFETIME};
use akiba_proto::message::MessageKey;
use std::collections::HashMap;
use std::time::Duration;

/// How long a key is remembered: an accepted message is at most `MAX_FUTURE_SKEW`
/// ahead of the local clock and stays acceptable at most `MAX_LIFETIME` after its
/// date.
pub const SEEN_RETENTION: Duration =
    Duration::from_secs(MAX_LIFETIME.as_secs() + MAX_FUTURE_SKEW.as_secs());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeenOutcome {
    /// Unknown key, now remembered.
    New,
    /// Known key with the same content.
    Same,
    /// Known key with other content: an equivocation. The first content is kept.
    Conflict,
}

/// The cache is full of live entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("seen-message cache is full")]
pub struct SeenFull;

struct SeenEntry {
    hash: [u8; 32],
    mono_deadline: Duration,
    wall_deadline: u64,
}

/// Seen message keys with the hash of their signed content.
///
/// An entry is forgotten only once BOTH deadlines have passed (monotonic and wall,
/// each `SEEN_RETENTION` after insertion): forgetting early would reopen a replay
/// window, for instance after the wall clock is moved back. Remembering longer only
/// costs memory, bounded by the capacity.
pub struct SeenCache<C: Clock> {
    clock: C,
    capacity: usize,
    entries: HashMap<MessageKey, SeenEntry>,
}

impl<C: Clock> SeenCache<C> {
    pub fn new(clock: C, capacity: usize) -> Self {
        Self {
            clock,
            capacity,
            entries: HashMap::new(),
        }
    }

    fn expired(&self, e: &SeenEntry) -> bool {
        self.clock.mono() >= e.mono_deadline && self.clock.wall().0 >= e.wall_deadline
    }

    /// What `check_and_insert` would answer, without remembering anything.
    pub fn lookup(&mut self, key: &MessageKey, hash: &[u8; 32]) -> SeenOutcome {
        match self.entries.get(key) {
            Some(e) if self.expired(e) => {
                self.entries.remove(key);
                SeenOutcome::New
            }
            Some(e) if &e.hash == hash => SeenOutcome::Same,
            Some(_) => SeenOutcome::Conflict,
            None => SeenOutcome::New,
        }
    }

    /// Whether `key` is remembered, whatever its content.
    pub fn contains(&mut self, key: &MessageKey) -> bool {
        match self.entries.get(key) {
            Some(e) if self.expired(e) => {
                self.entries.remove(key);
                false
            }
            Some(_) => true,
            None => false,
        }
    }

    pub fn check_and_insert(
        &mut self,
        key: MessageKey,
        hash: [u8; 32],
    ) -> Result<SeenOutcome, SeenFull> {
        let outcome = self.lookup(&key, &hash);
        if outcome != SeenOutcome::New {
            return Ok(outcome);
        }
        if self.entries.len() >= self.capacity {
            self.purge_expired();
            if self.entries.len() >= self.capacity {
                return Err(SeenFull);
            }
        }
        let retention_ms = SEEN_RETENTION.as_millis() as u64;
        self.entries.insert(
            key,
            SeenEntry {
                hash,
                mono_deadline: self.clock.mono() + SEEN_RETENTION,
                wall_deadline: self.clock.wall().0.saturating_add(retention_ms),
            },
        );
        Ok(SeenOutcome::New)
    }

    /// Forgets expired keys and returns how many were removed.
    pub fn purge_expired(&mut self) -> usize {
        let before = self.entries.len();
        let (mono, wall) = (self.clock.mono(), self.clock.wall().0);
        self.entries
            .retain(|_, e| mono < e.mono_deadline || wall < e.wall_deadline);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
