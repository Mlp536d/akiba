//! In-memory store for ephemeral messages. Nothing here touches the disk.
//!
//! Each message lives for the lifetime its author signed, counted from its
//! sending date, at most [`MAX_LIFETIME`] and the limit of its room. See
//! [`EphemeralStore`] for how it is enforced.

use crate::clock::Clock;
use crate::seen::{SeenCache, SeenOutcome};
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{
    Lifetime, MessageError, MessageKey, RoomId, SignedMessage, Timestamp, clamp,
};
use akiba_proto::pow::Proofs;
use akiba_proto::room_link::{Bucket, BucketSum, Held, KeyEntry};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

/// Longest lifetime of an ephemeral message, from its sending date, whatever
/// it or its room says.
pub const MAX_LIFETIME: Duration = Lifetime::MAX.duration();
/// Largest accepted lead of a sending date over the local wall clock.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    Duplicate,
}

/// Memory bounds of the store. A received message beyond them is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EphemeralLimits {
    pub max_total: usize,
    pub max_per_room: usize,
    /// Of one author in one room: one member cannot fill the room's share.
    pub max_per_author: usize,
    /// Keys remembered after purge (see [`crate::seen`]).
    pub seen_capacity: usize,
}

impl EphemeralLimits {
    pub const DEFAULT: EphemeralLimits = EphemeralLimits {
        max_total: 50_000,
        max_per_room: 5_000,
        max_per_author: 500,
        seen_capacity: 200_000,
    };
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
    /// Same author and id as a known message, with other content.
    #[error("another message was already seen with this author and id")]
    Equivocation,
    #[error("ephemeral store is full")]
    Full,
}

struct Entry {
    msg: SignedMessage,
    /// Monotonic deadline, fixed at insertion; only ever brought sooner
    /// ([`EphemeralStore::shorten`]).
    deadline: Duration,
    /// Wall-clock deadline (`sent_at` plus its lifetime), milliseconds since the epoch.
    expiry_wall: u64,
    /// The proof of work of a message of a public room: served with it, and
    /// gone with it.
    proofs: Option<Proofs>,
}

/// In-memory store of ephemeral messages.
///
/// An entry expires at the EARLIER of two deadlines:
/// - a monotonic deadline fixed at insertion (`mono + (expiry_wall - wall)`),
///   so moving the wall clock backwards cannot extend the lifetime;
/// - the wall deadline, `sent_at` plus its lifetime, because the monotonic clock
///   does not count suspend on Linux (CLOCK_MONOTONIC) or macOS
///   (CLOCK_UPTIME_RAW): a laptop that slept for 8 h would otherwise keep the
///   message 8 h too long. A suspend looks like a forward wall-clock jump.
///
/// Messages are keyed by (author, id); keys stay in a [`SeenCache`] after purge.
///
/// Purging is pull-only: nothing runs on its own, so the runtime must call
/// [`EphemeralStore::purge_expired`] periodically.
pub struct EphemeralStore<C: Clock + Clone> {
    clock: C,
    limits: EphemeralLimits,
    entries: HashMap<MessageKey, Entry>,
    per_room: HashMap<RoomId, usize>,
    per_author: HashMap<(RoomId, PublicIdentity), usize>,
    seen: SeenCache<C>,
}

impl<C: Clock + Clone> EphemeralStore<C> {
    pub fn new(clock: C) -> Self {
        Self::with_limits(clock, EphemeralLimits::DEFAULT)
    }

    pub fn with_limits(clock: C, limits: EphemeralLimits) -> Self {
        Self {
            seen: SeenCache::new(clock.clone(), limits.seen_capacity),
            clock,
            limits,
            entries: HashMap::new(),
            per_room: HashMap::new(),
            per_author: HashMap::new(),
        }
    }

    /// Messages held for `room`: a public room holds fewer than the store
    /// does (plan 5, decision 19).
    pub fn room_count(&self, room: &RoomId) -> usize {
        self.per_room.get(room).copied().unwrap_or(0)
    }

    /// Messages of `author` held for `room`: a public room holds fewer per
    /// author than the store does (plan 5, decision 19).
    pub fn author_count(&self, room: &RoomId, author: &PublicIdentity) -> usize {
        self.per_author.get(&(*room, *author)).copied().unwrap_or(0)
    }

    fn full_for(&self, room: &RoomId, author: &PublicIdentity) -> bool {
        let own = self.per_author.get(&(*room, *author)).copied().unwrap_or(0);
        self.entries.len() >= self.limits.max_total
            || self.room_count(room) >= self.limits.max_per_room
            || own >= self.limits.max_per_author
    }

    /// [`EphemeralStore::insert_within`] the longest lifetime.
    pub fn insert(&mut self, msg: SignedMessage) -> Result<InsertOutcome, EphemeralError> {
        self.insert_within(msg, Lifetime::MAX)
    }

    /// Stores `msg` until its sending date plus its lifetime, brought down to
    /// `max`, the limit of its room ([`clamp`]): only the local expiry
    /// changes, the message is kept as signed. Checks, in order: signature,
    /// mode, future skew, expiry, duplicate or equivocation, limits.
    pub fn insert_within(
        &mut self,
        msg: SignedMessage,
        max: Lifetime,
    ) -> Result<InsertOutcome, EphemeralError> {
        self.insert_entry(msg, max, None)
    }

    /// [`EphemeralStore::insert_within`], with the [`Proofs`] of a message of
    /// a public room, held as long as the message is. They are the caller's to
    /// check.
    pub fn insert_worked(
        &mut self,
        msg: SignedMessage,
        max: Lifetime,
        proofs: Proofs,
    ) -> Result<InsertOutcome, EphemeralError> {
        self.insert_entry(msg, max, Some(proofs))
    }

    fn insert_entry(
        &mut self,
        msg: SignedMessage,
        max: Lifetime,
        proofs: Option<Proofs>,
    ) -> Result<InsertOutcome, EphemeralError> {
        msg.verify().map_err(EphemeralError::Invalid)?;
        let Some(lifetime) = clamp(msg.message.mode, max).lifetime() else {
            return Err(EphemeralError::NotEphemeral);
        };
        let wall = self.clock.wall().0;
        let sent = msg.message.sent_at.0;
        let skew_ms = MAX_FUTURE_SKEW.as_millis() as u64;
        let lifetime_ms = lifetime.duration().as_millis() as u64;
        if sent > wall.saturating_add(skew_ms) {
            return Err(EphemeralError::TooFarInFuture);
        }
        let expiry = sent.saturating_add(lifetime_ms);
        if expiry <= wall {
            return Err(EphemeralError::Expired);
        }
        let key = msg.key();
        let hash = msg.message.content_hash();
        match self.seen.lookup(&key, &hash) {
            SeenOutcome::Same => return Ok(InsertOutcome::Duplicate),
            SeenOutcome::Conflict => return Err(EphemeralError::Equivocation),
            SeenOutcome::New => {}
        }
        let (room, author) = (msg.message.room, msg.message.author);
        if self.full_for(&room, &author) {
            self.purge_expired();
            if self.full_for(&room, &author) {
                return Err(EphemeralError::Full);
            }
        }
        if self.seen.check_and_insert(key, hash).is_err() {
            return Err(EphemeralError::Full);
        }
        let deadline = self.clock.mono() + Duration::from_millis(expiry - wall);
        self.entries.insert(
            key,
            Entry {
                msg,
                deadline,
                expiry_wall: expiry,
                proofs,
            },
        );
        *self.per_room.entry(room).or_insert(0) += 1;
        *self.per_author.entry((room, author)).or_insert(0) += 1;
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
        out.sort_by_key(|m| {
            (
                m.message.sent_at,
                m.message.id.0,
                m.message.author.to_bytes(),
            )
        });
        out
    }

    /// A live message.
    pub fn get(&self, key: &MessageKey) -> Option<&SignedMessage> {
        let e = self.entries.get(key)?;
        let live = self.clock.mono() < e.deadline && self.clock.wall().0 < e.expiry_wall;
        live.then_some(&e.msg)
    }

    /// The [`Proofs`] held with a live message, if it came with them.
    pub fn proofs(&self, key: &MessageKey) -> Option<Proofs> {
        let e = self.entries.get(key)?;
        let live = self.clock.mono() < e.deadline && self.clock.wall().0 < e.expiry_wall;
        live.then_some(e.proofs).flatten()
    }

    /// Whether the message is stored, or was and is still remembered: it is not
    /// to be taken again.
    pub fn knows(&mut self, key: &MessageKey) -> bool {
        self.entries.contains_key(key) || self.seen.contains(key)
    }

    /// The hours of `room`'s live messages, counting those dated from `since` on.
    pub fn digest(&mut self, room: &RoomId, since: Timestamp) -> Vec<(Bucket, BucketSum)> {
        let mut hours: BTreeMap<Bucket, BucketSum> = BTreeMap::new();
        for m in self.messages(room) {
            if m.message.sent_at >= since {
                let bucket = Bucket::of(m.message.mode, m.message.sent_at);
                hours
                    .entry(bucket)
                    .or_insert(BucketSum::EMPTY)
                    .add(&m.key(), false);
            }
        }
        hours.into_iter().collect()
    }

    /// The live messages of `room` in `hour` (as in [`Bucket::Hour`]), dated from
    /// `since` on.
    pub fn keys(&mut self, room: &RoomId, hour: u64, since: Timestamp) -> Vec<KeyEntry> {
        self.messages(room)
            .into_iter()
            .filter(|m| {
                m.message.sent_at >= since
                    && Bucket::of(m.message.mode, m.message.sent_at) == Bucket::Hour(hour)
            })
            .map(|m| KeyEntry {
                key: m.key(),
                at: m.message.sent_at,
                held: Held::Ephemeral,
            })
            .collect()
    }

    /// Time left before the message is purged, if it is still stored.
    pub fn remaining(&self, key: &MessageKey) -> Option<Duration> {
        let e = self.entries.get(key)?;
        let now = self.clock.mono();
        let wall = self.clock.wall().0;
        if now >= e.deadline || wall >= e.expiry_wall {
            return None;
        }
        let by_mono = e.deadline - now;
        let by_wall = Duration::from_millis(e.expiry_wall - wall);
        Some(by_mono.min(by_wall))
    }

    /// Brings the end of `room`'s messages down to their sending date plus
    /// `max`, the room's new limit: never later than the end they had, so a
    /// raised limit lengthens nothing. Returns how many ended sooner; those
    /// already over go at the next [`EphemeralStore::purge_expired`].
    pub fn shorten(&mut self, room: &RoomId, max: Lifetime) -> usize {
        let (now, wall) = (self.clock.mono(), self.clock.wall().0);
        let max_ms = max.duration().as_millis() as u64;
        let mut moved = 0;
        for e in self.entries.values_mut() {
            if e.msg.message.room != *room {
                continue;
            }
            let end = e.msg.message.sent_at.0.saturating_add(max_ms);
            if end < e.expiry_wall {
                e.expiry_wall = end;
                let deadline = now + Duration::from_millis(end.saturating_sub(wall));
                e.deadline = e.deadline.min(deadline);
                moved += 1;
            }
        }
        moved
    }

    /// Removes expired messages and returns how many were removed.
    pub fn purge_expired(&mut self) -> usize {
        let now = self.clock.mono();
        let before = self.entries.len();
        let wall = self.clock.wall().0;
        let (per_room, per_author) = (&mut self.per_room, &mut self.per_author);
        self.entries.retain(|_, e| {
            let keep = now < e.deadline && wall < e.expiry_wall;
            let (room, author) = (e.msg.message.room, e.msg.message.author);
            if !keep && let Some(n) = per_room.get_mut(&room) {
                *n -= 1;
                if *n == 0 {
                    per_room.remove(&room);
                }
            }
            if !keep && let Some(n) = per_author.get_mut(&(room, author)) {
                *n -= 1;
                if *n == 0 {
                    per_author.remove(&(room, author));
                }
            }
            keep
        });
        self.seen.purge_expired();
        before - self.entries.len()
    }

    /// Forgets every message of `room` and returns their keys. The keys stay in the
    /// seen cache, so a replay is a duplicate and is not shown again.
    pub fn remove_room(&mut self, room: &RoomId) -> Vec<MessageKey> {
        let mut removed = Vec::new();
        self.entries.retain(|key, e| {
            let keep = e.msg.message.room != *room;
            if !keep {
                removed.push(*key);
            }
            keep
        });
        self.per_room.remove(room);
        self.per_author.retain(|(r, _), _| r != room);
        removed
    }

    /// Brings `room` under `max` messages, for one more: the expired ones go
    /// first, then, one at a time, the oldest of the author who holds the most
    /// there (the oldest message first between authors who hold as many).
    /// Many authors who fill a room push each other out before anyone who
    /// holds fewer: a newcomer always fits. Returns the keys gone; they stay
    /// in the seen cache, so a replay is a duplicate.
    pub fn make_room(&mut self, room: &RoomId, max: usize) -> Vec<MessageKey> {
        let mut gone = Vec::new();
        if self.room_count(room) < max {
            return gone;
        }
        self.purge_expired();
        while self.room_count(room) >= max {
            let per_author = &self.per_author;
            let heaviest = (self.entries.iter())
                .filter(|(_, e)| e.msg.message.room == *room)
                .min_by_key(|(_, e)| {
                    let m = &e.msg.message;
                    let held = per_author.get(&(m.room, m.author)).copied().unwrap_or(0);
                    (
                        std::cmp::Reverse(held),
                        m.sent_at,
                        m.id.0,
                        m.author.to_bytes(),
                    )
                })
                .map(|(key, _)| *key);
            let Some(key) = heaviest else {
                break;
            };
            self.remove(&key);
            gone.push(key);
        }
        gone
    }

    /// Forgets the messages of `author` in `room` and returns their keys,
    /// which stay in the seen cache: a replay is a duplicate.
    pub fn remove_author(&mut self, room: &RoomId, author: &PublicIdentity) -> Vec<MessageKey> {
        let keys: Vec<MessageKey> = (self.entries.iter())
            .filter(|(_, e)| e.msg.message.room == *room && e.msg.message.author == *author)
            .map(|(key, _)| *key)
            .collect();
        for key in &keys {
            self.remove(key);
        }
        keys
    }

    /// Takes one message out, with its counts.
    fn remove(&mut self, key: &MessageKey) {
        let Some(e) = self.entries.remove(key) else {
            return;
        };
        let (room, author) = (e.msg.message.room, e.msg.message.author);
        if let Some(n) = self.per_room.get_mut(&room) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_room.remove(&room);
            }
        }
        if let Some(n) = self.per_author.get_mut(&(room, author)) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_author.remove(&(room, author));
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
