//! Messages waiting for a contact to acknowledge them. Ephemeral ones stay in
//! memory and expire; of permanent ones only the identifiers are kept here,
//! sealed, the messages being in the permanent log. Deletions of own permanent
//! messages wait here too, sealed, until the contact applies them.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::ephemeral::EPHEMERAL_TTL;
use akiba_messages::permanent::{PermanentError, PermanentLog, Quota, StoredEntry, append_in};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{MessageId, MessageKey, MessageMode, RoomId, SignedMessage};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};

const VERSION: u8 = 1;
/// After the contact's identity: the record of the deletions waiting for it.
const DELETIONS: &[u8] = b"deletions";
/// Deletions waiting for one contact: about 190 bytes each.
pub const MAX_DELETIONS: usize = 1000;

struct Waiting {
    message: SignedMessage,
    /// Both deadlines count, as in `EphemeralStore`.
    mono: Duration,
    wall: u64,
}

/// What the messages wait for: a contact (its identity) or a room (its id).
type Queue = [u8; 32];

#[derive(Default)]
pub struct Outbox {
    ephemeral: HashMap<Queue, Vec<Waiting>>,
}

/// The own messages waiting for `contact`, from the store.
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

impl Outbox {
    pub fn new() -> Outbox {
        Outbox::default()
    }

    /// Queues an own message. A permanent one is logged in the same transaction.
    pub fn push(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        contact: &PublicIdentity,
        message: SignedMessage,
    ) -> Result<(), PermanentError> {
        self.queue(store, clock, contact.to_bytes(), message)
    }

    /// [`Outbox::push`] for an own message of a room, until a member has it.
    pub fn push_room(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        message: SignedMessage,
    ) -> Result<(), PermanentError> {
        self.queue(store, clock, message.message.room.0, message)
    }

    fn queue(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        queue: Queue,
        message: SignedMessage,
    ) -> Result<(), PermanentError> {
        match message.message.mode {
            MessageMode::Ephemeral => {
                let ttl = u64::try_from(EPHEMERAL_TTL.as_millis()).unwrap_or(0);
                let wall = message.message.sent_at.0.saturating_add(ttl);
                // Never longer than the lifetime, even if the date is ahead.
                let left = wall.saturating_sub(clock.wall().0).min(ttl);
                self.ephemeral.entry(queue).or_default().push(Waiting {
                    message,
                    mono: clock.mono().saturating_add(Duration::from_millis(left)),
                    wall,
                });
                Ok(())
            }
            MessageMode::Permanent => store.update(|txn| {
                // Our own messages: never limited.
                append_in(txn, &message, &Quota::NONE)?;
                let record = txn.get(Table::Outbox, &queue)?;
                let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
                if !ids.contains(&message.message.id) {
                    ids.push(message.message.id);
                    txn.put(Table::Outbox, &queue, &encode_ids(&ids))?;
                }
                Ok(())
            }),
        }
    }

    /// Forgets expired ephemeral messages. To call regularly: nothing else does it
    /// for a contact that stays offline.
    pub fn purge_expired(&mut self, clock: &impl Clock) {
        let (mono, wall) = (clock.mono(), clock.wall().0);
        self.ephemeral.retain(|_, waiting| {
            waiting.retain(|w| mono < w.mono && wall < w.wall);
            !waiting.is_empty()
        });
    }

    /// At most `limit` messages of `me` waiting for `contact` and not in `skip`,
    /// oldest first within each mode; permanent ones only if `permanent`.
    pub fn next(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        (me, contact, room): (&PublicIdentity, &PublicIdentity, &RoomId),
        skip: &HashSet<MessageKey>,
        limit: usize,
        permanent: bool,
    ) -> Result<Vec<SignedMessage>, PermanentError> {
        let route = (me, contact.to_bytes(), room);
        self.waiting(store, clock, route, skip, limit, permanent)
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
        let route = (me, room.0, room);
        self.waiting(store, clock, route, &HashSet::new(), limit, true)
    }

    fn waiting(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        (me, queue, room): (&PublicIdentity, Queue, &RoomId),
        skip: &HashSet<MessageKey>,
        limit: usize,
        permanent: bool,
    ) -> Result<Vec<SignedMessage>, PermanentError> {
        self.purge_expired(clock);
        let mut out: Vec<SignedMessage> = self
            .ephemeral
            .get(&queue)
            .into_iter()
            .flatten()
            .map(|w| &w.message)
            .filter(|m| !skip.contains(&m.key()))
            .take(limit)
            .cloned()
            .collect();
        if !permanent {
            return Ok(out);
        }
        let record = store.get(Table::Outbox, &queue)?;
        for id in parse_ids(record.as_ref().map(|r| r.as_slice()))? {
            if out.len() >= limit {
                break;
            }
            let key = MessageKey { author: *me, id };
            if skip.contains(&key) {
                continue;
            }
            match PermanentLog::new(store).get(room, &key)? {
                Some(StoredEntry::Message { message, .. }) => out.push(message),
                // Deleted since: nothing left to send.
                Some(StoredEntry::Deleted { .. }) | None => {
                    self.done(store, queue, &key)?;
                }
            }
        }
        Ok(out)
    }

    /// Removes an ephemeral message the contact did not take; returns whether it
    /// was waiting.
    pub fn refused(&mut self, contact: &PublicIdentity, key: &MessageKey) -> bool {
        self.drop_ephemeral(contact.to_bytes(), key)
    }

    fn drop_ephemeral(&mut self, queue: Queue, key: &MessageKey) -> bool {
        let Some(waiting) = self.ephemeral.get_mut(&queue) else {
            return false;
        };
        let before = waiting.len();
        waiting.retain(|w| w.message.key() != *key);
        let removed = waiting.len() < before;
        if waiting.is_empty() {
            self.ephemeral.remove(&queue);
        }
        removed
    }

    /// Removes an acknowledged message; returns whether it was waiting.
    pub fn delivered(
        &mut self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
        key: &MessageKey,
    ) -> Result<bool, PermanentError> {
        self.done(store, contact.to_bytes(), key)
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
        if self.drop_ephemeral(queue, key) {
            return Ok(true);
        }
        // Read first: a contact may acknowledge anything, as often as it likes, and
        // each write is a commit to the disk.
        let record = store.get(Table::Outbox, &queue)?;
        if !parse_ids(record.as_ref().map(|r| r.as_slice()))?.contains(&key.id) {
            return Ok(false);
        }
        store.update(|txn| {
            let record = txn.get(Table::Outbox, &queue)?;
            let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
            let before = ids.len();
            ids.retain(|id| *id != key.id);
            if ids.len() == before {
                return Ok(false);
            }
            if ids.is_empty() {
                txn.delete(Table::Outbox, &queue)?;
            } else {
                txn.put(Table::Outbox, &queue, &encode_ids(&ids))?;
            }
            Ok(true)
        })
    }

    /// Forgets every message waiting for `contact`, of both modes. Deletions stay:
    /// they are for the contact's copy.
    pub fn forget(
        &mut self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
    ) -> Result<(), PermanentError> {
        let key = contact.to_bytes();
        self.ephemeral.remove(&key);
        if store.get(Table::Outbox, &key)?.is_some() {
            store.delete(Table::Outbox, &key)?;
        }
        Ok(())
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
        Ok(!self.ephemeral.contains_key(&contact.to_bytes())
            && store.get(Table::Outbox, &contact.to_bytes())?.is_none()
            && store.get(Table::Outbox, &deletions_key(contact))?.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akiba_proto::identity::Identity;
    use akiba_store::kdf::KdfParams;

    #[test]
    fn acknowledging_an_unknown_message_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let fast = KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let store = EncryptedStore::create(dir.path(), b"password", fast).unwrap();
        let contact = Identity::generate().public();
        let mut outbox = Outbox::new();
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
        // Not one of the waiting messages: a contact can send as many as it likes.
        for _ in 0..3 {
            assert!(!outbox.delivered(&store, &contact, &unknown).unwrap());
        }
        assert!(file() == before, "the profile was written");
    }
}
