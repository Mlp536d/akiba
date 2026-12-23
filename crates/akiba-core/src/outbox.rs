//! Messages waiting for a contact to acknowledge them. Ephemeral ones stay in
//! memory and expire; of permanent ones only the identifiers are kept here,
//! sealed, the messages being in the permanent log.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::ephemeral::EPHEMERAL_TTL;
use akiba_messages::permanent::{PermanentError, PermanentLog, Quota, StoredEntry, append_in};
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{MessageId, MessageKey, MessageMode, RoomId, SignedMessage};
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};

const VERSION: u8 = 1;

struct Waiting {
    message: SignedMessage,
    /// Both deadlines count, as in `EphemeralStore`.
    mono: Duration,
    wall: u64,
}

#[derive(Default)]
pub struct Outbox {
    ephemeral: HashMap<PublicIdentity, Vec<Waiting>>,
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
        match message.message.mode {
            MessageMode::Ephemeral => {
                let ttl = u64::try_from(EPHEMERAL_TTL.as_millis()).unwrap_or(0);
                let wall = message.message.sent_at.0.saturating_add(ttl);
                // Never longer than the lifetime, even if the date is ahead.
                let left = wall.saturating_sub(clock.wall().0).min(ttl);
                self.ephemeral.entry(*contact).or_default().push(Waiting {
                    message,
                    mono: clock.mono().saturating_add(Duration::from_millis(left)),
                    wall,
                });
                Ok(())
            }
            MessageMode::Permanent => store.update(|txn| {
                // Our own messages: never limited.
                append_in(txn, &message, &Quota::NONE)?;
                let key = contact.to_bytes();
                let record = txn.get(Table::Outbox, &key)?;
                let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
                if !ids.contains(&message.message.id) {
                    ids.push(message.message.id);
                    txn.put(Table::Outbox, &key, &encode_ids(&ids))?;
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
    /// oldest first within each mode.
    pub fn next(
        &mut self,
        store: &EncryptedStore,
        clock: &impl Clock,
        (me, contact, room): (&PublicIdentity, &PublicIdentity, &RoomId),
        skip: &HashSet<MessageKey>,
        limit: usize,
    ) -> Result<Vec<SignedMessage>, PermanentError> {
        self.purge_expired(clock);
        let mut out: Vec<SignedMessage> = self
            .ephemeral
            .get(contact)
            .into_iter()
            .flatten()
            .map(|w| &w.message)
            .filter(|m| !skip.contains(&m.key()))
            .take(limit)
            .cloned()
            .collect();
        let record = store.get(Table::Outbox, &contact.to_bytes())?;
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
                    self.delivered(store, contact, &key)?;
                }
            }
        }
        Ok(out)
    }

    /// Removes an ephemeral message the contact did not take; returns whether it
    /// was waiting.
    pub fn refused(&mut self, contact: &PublicIdentity, key: &MessageKey) -> bool {
        let Some(waiting) = self.ephemeral.get_mut(contact) else {
            return false;
        };
        let before = waiting.len();
        waiting.retain(|w| w.message.key() != *key);
        let removed = waiting.len() < before;
        if waiting.is_empty() {
            self.ephemeral.remove(contact);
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
        if self.refused(contact, key) {
            return Ok(true);
        }
        // Read first: a contact may acknowledge anything, as often as it likes, and
        // each write is a commit to the disk.
        let record = store.get(Table::Outbox, &contact.to_bytes())?;
        if !parse_ids(record.as_ref().map(|r| r.as_slice()))?.contains(&key.id) {
            return Ok(false);
        }
        store.update(|txn| {
            let contact = contact.to_bytes();
            let record = txn.get(Table::Outbox, &contact)?;
            let mut ids = parse_ids(record.as_ref().map(|r| r.as_slice()))?;
            let before = ids.len();
            ids.retain(|id| *id != key.id);
            if ids.len() == before {
                return Ok(false);
            }
            if ids.is_empty() {
                txn.delete(Table::Outbox, &contact)?;
            } else {
                txn.put(Table::Outbox, &contact, &encode_ids(&ids))?;
            }
            Ok(true)
        })
    }

    /// Whether nothing waits for `contact`, expired messages included until
    /// `purge_expired`.
    pub fn is_empty(
        &self,
        store: &EncryptedStore,
        contact: &PublicIdentity,
    ) -> Result<bool, StoreError> {
        Ok(!self.ephemeral.contains_key(contact)
            && store.get(Table::Outbox, &contact.to_bytes())?.is_none())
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
