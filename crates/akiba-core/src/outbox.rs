//! What waits for someone. A message is written only to an online contact
//! (ADR 0016): it is held here, in memory, until the contact acknowledges it,
//! and dropped when the contact goes offline. What a room has not taken yet
//! waits for a member: ephemeral messages in memory, of permanent ones only the
//! identifiers, sealed, the messages being in the permanent log. Deletions of
//! own permanent messages wait here too, sealed, until the contact applies them.
//!
//! What a contact never acknowledged is marked, so that it is not shown as
//! delivered: a permanent message by its identifier, sealed, from when it is
//! written; an ephemeral one in memory, once given up. Nothing is sent from a
//! mark.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::permanent::{PermanentError, PermanentLog, Quota, StoredEntry, append_in};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::{MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};

const VERSION: u8 = 1;
/// After the contact's identity: the record of the deletions waiting for it.
const DELETIONS: &[u8] = b"deletions";
/// After the contact's identity: the own permanent messages it never acknowledged.
const UNCONFIRMED: &[u8] = b"unconfirmed";
/// Deletions waiting for one contact: about 190 bytes each.
pub const MAX_DELETIONS: usize = 1000;

struct Waiting {
    message: SignedMessage,
    /// Of an ephemeral message: both deadlines count, as in `EphemeralStore`.
    ends: Option<(Duration, u64)>,
}

/// What the messages wait for: a contact (its identity) or a room (its id).
type Queue = [u8; 32];

#[derive(Default)]
pub struct Outbox {
    memory: HashMap<Queue, Vec<Waiting>>,
    /// Ephemeral messages given up: the contact never said it had them.
    lost: HashSet<MessageKey>,
}

/// The identifiers of the own messages a room has not taken, from the store.
fn parse_ids(record: Option<&[u8]>) -> Result<Vec<MessageId>, PermanentError> {
    let Some(record) = record else {
        return Ok(Vec::new());
    };
    let Some((&VERSION, ids)) = record.split_first() else {
        return Err(PermanentError::Damaged);
    };
    let (ids, rest) = ids.as_chunks::<16>();
    if !rest.is_empty() {
        return Err(PermanentError::Damaged);
    }
    Ok(ids.iter().copied().map(MessageId).collect())
}

fn encode_ids(ids: &[MessageId]) -> Vec<u8> {
    let mut record = vec![VERSION];
    ids.iter().for_each(|id| record.extend_from_slice(&id.0));
    record
}

fn deletions_key(contact: &PublicIdentity) -> Vec<u8> {
    [&contact.to_bytes()[..], DELETIONS].concat()
}

fn unconfirmed_key(contact: &PublicIdentity) -> Vec<u8> {
    [&contact.to_bytes()[..], UNCONFIRMED].concat()
}

fn parse_deletions(record: Option<&[u8]>) -> Result<Vec<SignedDeletion>, PermanentError> {
    let Some(record) = record else {
        return Ok(Vec::new());
    };
    let Some((&VERSION, rest)) = record.split_first() else {
        return Err(PermanentError::Damaged);
    };
    postcard::from_bytes(rest).map_err(|_| PermanentError::Damaged)
}

fn encode_deletions(deletions: &[SignedDeletion]) -> Result<Vec<u8>, PermanentError> {
    let mut record = vec![VERSION];
    let rest = postcard::to_allocvec(deletions).map_err(|_| PermanentError::Damaged)?;
    record.extend_from_slice(&rest);
    Ok(record)
}

/// Takes `id` out of the list under `key`; returns whether it was there. Read
/// first: a contact may acknowledge anything, as often as it likes, and each
/// write is a commit to the disk.
fn remove_id(store: &EncryptedStore, key: &[u8], id: MessageId) -> Result<bool, PermanentError> {
    let record = store.get(Table::Outbox, key)?;
    if !parse_ids(record.as_ref().map(|r| r.as_slice()))?.contains(&id) {
        return Ok(false);
    }
    store.update(|txn| {
        let record = txn.get(Table::Outbox, key)?;
        let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
        let before = ids.len();
        ids.retain(|kept| *kept != id);
        if ids.len() == before {
            return Ok(false);
        }
        if ids.is_empty() {
            txn.delete(Table::Outbox, key)?;
        } else {
            txn.put(Table::Outbox, key, &encode_ids(&ids))?;
        }
        Ok(true)
    })
}

impl Outbox {
    pub fn new() -> Outbox {
        Outbox::default()
    }

    /// Holds an own message for an online contact, until it is acknowledged.
    /// A permanent one is logged, and marked in the same transaction.
    pub fn push(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        contact: &PublicIdentity,
        message: SignedMessage,
    ) -> Result<(), PermanentError> {
        if message.message.mode == MessageMode::Permanent {
            // Our own messages: never limited.
            let key = unconfirmed_key(contact);
            store.update(|txn| {
                append_in(txn, &message, &Quota::NONE)?;
                let record = txn.get(Table::Outbox, &key)?;
                let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
                ids.push(message.message.id);
                txn.put(Table::Outbox, &key, &encode_ids(&ids))?;
                Ok::<_, PermanentError>(())
            })?;
        }
        self.hold(clock, contact.to_bytes(), message);
        Ok(())
    }

    /// Queues an own message of a room, until a member has it. A permanent one
    /// is logged in the same transaction.
    pub fn push_room(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        message: SignedMessage,
    ) -> Result<(), PermanentError> {
        let queue = message.message.room.0;
        if message.message.mode != MessageMode::Permanent {
            self.hold(clock, queue, message);
            return Ok(());
        }
        store.update(|txn| {
            append_in(txn, &message, &Quota::NONE)?;
            let record = txn.get(Table::Outbox, &queue)?;
            let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
            if !ids.contains(&message.message.id) {
                ids.push(message.message.id);
                txn.put(Table::Outbox, &queue, &encode_ids(&ids))?;
            }
            Ok(())
        })
    }

    fn hold(&mut self, clock: &impl Clock, queue: Queue, message: SignedMessage) {
        let ends = message.message.mode.lifetime().map(|lifetime| {
            let ttl = u64::try_from(lifetime.duration().as_millis()).unwrap_or(0);
            let wall = message.message.sent_at.0.saturating_add(ttl);
            // Never longer than the lifetime, even if the date is ahead.
            let left = wall.saturating_sub(clock.wall().0).min(ttl);
            let mono = clock.mono().saturating_add(Duration::from_millis(left));
            (mono, wall)
        });
        let waiting = self.memory.entry(queue).or_default();
        waiting.push(Waiting { message, ends });
    }

    /// Forgets expired ephemeral messages. To call regularly: nothing else does it.
    pub fn purge_expired(&mut self, clock: &impl Clock) {
        let (mono, wall) = (clock.mono(), clock.wall().0);
        self.memory.retain(|_, waiting| {
            waiting.retain(|w| w.ends.is_none_or(|(m, end)| mono < m && wall < end));
            !waiting.is_empty()
        });
    }

    /// At most `limit` messages waiting for `contact` and not in `skip`, oldest
    /// first; permanent ones only if `permanent`.
    pub fn next(
        &mut self,
        clock: &impl Clock,
        contact: &PublicIdentity,
        skip: &HashSet<MessageKey>,
        limit: usize,
        permanent: bool,
    ) -> Vec<SignedMessage> {
        self.purge_expired(clock);
        self.memory
            .get(&contact.to_bytes())
            .into_iter()
            .flatten()
            .filter(|w| permanent || w.ends.is_some())
            .map(|w| &w.message)
            .filter(|m| !skip.contains(&m.key()))
            .take(limit)
            .cloned()
            .collect()
    }

    /// At most `limit` messages of `me` in `room` that no member has yet.
    pub fn next_in_room(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        me: &PublicIdentity,
        room: &RoomId,
        limit: usize,
    ) -> Result<Vec<SignedMessage>, PermanentError> {
        self.purge_expired(clock);
        let held = self.memory.get(&room.0).into_iter().flatten();
        let mut out: Vec<SignedMessage> = held.take(limit).map(|w| w.message.clone()).collect();
        let record = store.get(Table::Outbox, &room.0)?;
        for id in parse_ids(record.as_ref().map(|r| r.as_slice()))? {
            if out.len() >= limit {
                break;
            }
            let key = MessageKey { author: *me, id };
            match PermanentLog::new(store).get(room, &key)? {
                Some(StoredEntry::Message { message, .. }) => out.push(message),
                // Deleted since: nothing left to send.
                Some(StoredEntry::Deleted { .. }) | None => {
                    self.done(store, room.0, &key)?;
                }
            }
        }
        Ok(out)
    }

    /// Removes an ephemeral message the contact did not take; returns whether it
    /// was waiting. A permanent one cannot be refused.
    pub fn refused(&mut self, contact: &PublicIdentity, key: &MessageKey) -> bool {
        let refused = self.release(contact.to_bytes(), |w| {
            w.ends.is_some() && w.message.key() == *key
        });
        if refused {
            self.lost.insert(*key);
        }
        refused
    }

    /// Removes what `taken` picks from memory; returns whether there was any.
    fn release(&mut self, queue: Queue, taken: impl Fn(&Waiting) -> bool) -> bool {
        let Some(waiting) = self.memory.get_mut(&queue) else {
            return false;
        };
        let before = waiting.len();
        waiting.retain(|w| !taken(w));
        let removed = waiting.len() < before;
        if waiting.is_empty() {
            self.memory.remove(&queue);
        }
        removed
    }

    /// Removes an acknowledged message and its mark; returns whether there was
    /// either. Writes nothing otherwise.
    pub fn delivered(
        &mut self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
        key: &MessageKey,
    ) -> Result<bool, PermanentError> {
        let waited = self.release(contact.to_bytes(), |w| w.message.key() == *key);
        let marked = remove_id(store, &unconfirmed_key(contact), key.id)?;
        Ok(waited || marked)
    }

    /// A member of `room` has the message; returns whether it was waiting.
    pub fn delivered_in_room(
        &mut self,
        store: &EncryptedStore,
        room: &RoomId,
        key: &MessageKey,
    ) -> Result<bool, PermanentError> {
        self.done(store, room.0, key)
    }

    fn done(
        &mut self,
        store: &EncryptedStore,
        queue: Queue,
        key: &MessageKey,
    ) -> Result<bool, PermanentError> {
        if self.release(queue, |w| w.message.key() == *key) {
            return Ok(true);
        }
        remove_id(store, &queue, key.id)
    }

    /// Gives up every message waiting for `contact`, of both modes, and says
    /// which. Deletions stay: they are for the contact's copy.
    pub fn drop_waiting(&mut self, contact: &PublicIdentity) -> Vec<MessageKey> {
        let dropped = self.memory.remove(&contact.to_bytes());
        let mut keys = Vec::new();
        for waiting in dropped.into_iter().flatten() {
            let key = waiting.message.key();
            if waiting.ends.is_some() {
                self.lost.insert(key);
            }
            keys.push(key);
        }
        keys
    }

    /// Takes a deleted message out of what waits for `contact`.
    pub fn withdraw(&mut self, contact: &PublicIdentity, key: &MessageKey) {
        self.release(contact.to_bytes(), |w| w.message.key() == *key);
    }

    /// The own messages `contact` never acknowledged, those still on their way
    /// included.
    pub fn unconfirmed(
        &self,
        store: &EncryptedStore,
        me: &PublicIdentity,
        contact: &PublicIdentity,
    ) -> Result<HashSet<MessageKey>, PermanentError> {
        let record = store.get(Table::Outbox, &unconfirmed_key(contact))?;
        let ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
        let marked = ids.into_iter().map(|id| MessageKey { author: *me, id });
        Ok(marked.chain(self.lost.iter().copied()).collect())
    }

    /// Forgets the marks of a conversation that is erased.
    pub fn forget_unconfirmed(
        &self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
    ) -> Result<(), StoreError> {
        store.delete(Table::Outbox, &unconfirmed_key(contact))?;
        Ok(())
    }

    /// Drops the messages an older version queued on disk for `contact`: they are
    /// never sent, and their text leaves the log, where it would pass for
    /// delivered. Returns whether there was a queue.
    pub fn drop_queued_by_older_version(
        store: &EncryptedStore,
        me: &Identity,
        contact: &PublicIdentity,
        room: &RoomId,
        now: Timestamp,
    ) -> Result<bool, PermanentError> {
        let queue = contact.to_bytes();
        let Some(record) = store.get(Table::Outbox, &queue)? else {
            return Ok(false);
        };
        let log = PermanentLog::new(store);
        // A record that does not read back is dropped all the same.
        for id in parse_ids(Some(record.as_slice())).unwrap_or_default() {
            let key = MessageKey {
                author: me.public(),
                id,
            };
            if let Some(StoredEntry::Message { .. }) = log.get(room, &key)? {
                log.delete_for_everyone(&SignedDeletion::sign(me, *room, key, now))?;
            }
        }
        // Last: after a crash before this, it is done again.
        store.delete(Table::Outbox, &queue)?;
        Ok(true)
    }

    /// Queues the deletion of an own permanent message. Returns `false`, and queues
    /// nothing, when [`MAX_DELETIONS`] wait already.
    pub fn push_deletion(
        &mut self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
        deletion: &SignedDeletion,
    ) -> Result<bool, PermanentError> {
        let key = deletions_key(contact);
        store.update(|txn| {
            let record = txn.get(Table::Outbox, &key)?;
            let mut deletions = parse_deletions(record.as_ref().map(|r| r.as_slice()))?;
            if deletions.iter().any(|d| d.target == deletion.target) {
                return Ok(true);
            }
            if deletions.len() >= MAX_DELETIONS {
                return Ok(false);
            }
            deletions.push(deletion.clone());
            txn.put(Table::Outbox, &key, &encode_deletions(&deletions)?)?;
            Ok(true)
        })
    }

    /// The deletions waiting for `contact`, oldest first.
    pub fn deletions(
        &self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
    ) -> Result<Vec<SignedDeletion>, PermanentError> {
        let record = store.get(Table::Outbox, &deletions_key(contact))?;
        parse_deletions(record.as_ref().map(|r| r.as_slice()))
    }

    /// Removes the deletion of `target`, applied by the contact; returns whether it
    /// was waiting. Writes nothing otherwise, as [`Outbox::delivered`].
    pub fn deletion_acked(
        &mut self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
        target: &MessageKey,
    ) -> Result<bool, PermanentError> {
        if !self
            .deletions(store, contact)?
            .iter()
            .any(|d| d.target == *target)
        {
            return Ok(false);
        }
        let key = deletions_key(contact);
        store.update(|txn| {
            let record = txn.get(Table::Outbox, &key)?;
            let mut deletions = parse_deletions(record.as_ref().map(|r| r.as_slice()))?;
            let before = deletions.len();
            deletions.retain(|d| d.target != *target);
            if deletions.len() == before {
                return Ok(false);
            }
            if deletions.is_empty() {
                txn.delete(Table::Outbox, &key)?;
            } else {
                txn.put(Table::Outbox, &key, &encode_deletions(&deletions)?)?;
            }
            Ok(true)
        })
    }

    /// Whether nothing waits for `contact`, deletions included, expired messages until
    /// `purge_expired`.
    pub fn is_empty(
        &self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
    ) -> Result<bool, StoreError> {
        Ok(!self.memory.contains_key(&contact.to_bytes())
            && store.get(Table::Outbox, &deletions_key(contact))?.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akiba_proto::identity::Identity;
    use akiba_store::kdf::KdfParams;

    #[test]
    fn acknowledging_an_unknown_room_message_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let fast = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let store = EncryptedStore::create(dir.path(), b"password", fast).unwrap();
        let contact = Identity::generate().public();
        let mut outbox = Outbox::new();
        let room = RoomId([7; 32]);
        let unknown = MessageKey {
            author: contact,
            id: MessageId([5; 16]),
        };
        // Locked while open, on Windows: only what the system says of it.
        let file = || {
            let meta = std::fs::metadata(dir.path().join("profile.redb")).unwrap();
            (meta.len(), meta.modified().unwrap())
        };
        let before = file();
        std::thread::sleep(Duration::from_millis(50));
        // Not one of the waiting messages: a member can send as many as it likes.
        for _ in 0..3 {
            assert!(!outbox.delivered_in_room(&store, &room, &unknown).unwrap());
        }
        assert!(file() == before, "the profile was written");
    }
}
