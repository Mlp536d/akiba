//! Permanent message log, stored only encrypted with the profile key.
//!
//! Record layout (all keys are fixed-length):
//! - `RoomLogs`: key = room id (32 bytes), value = next sequence number (postcard `u64`).
//! - `Messages`: key = room id (32) followed by the big-endian `u64` sequence number,
//!   value = one tag byte (0 message, 1 tombstone) then the wire bytes of the message
//!   or the 16-byte id of the deleted message.
//! - `MessageIndex`: key = room id (32) followed by the message id (16), value = sequence
//!   number (postcard `u64`).

use akiba_proto::message::{MessageError, MessageId, MessageMode, RoomId, SignedMessage};
use akiba_proto::wire;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError, WriteOp};
use zeroize::Zeroizing;

const TAG_MESSAGE: u8 = 0;
const TAG_DELETED: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum PermanentError {
    #[error("only permanent messages can be logged")]
    NotPermanent,
    #[error("invalid message: {0}")]
    Invalid(MessageError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("stored record is damaged")]
    Damaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendOutcome {
    Appended(u64),
    Duplicate(u64),
}

// Kept unboxed: the public shape is `Message { seq, message: SignedMessage }`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum StoredEntry {
    Message { seq: u64, message: SignedMessage },
    Deleted { seq: u64, id: MessageId },
}

/// Single-writer contract: appends and deletions on one store must not run
/// concurrently; the caller serializes them. A store-level lock or a
/// read-modify-write transaction will come with the plan that adds concurrent receive.
pub struct PermanentLog<'a> {
    store: &'a EncryptedStore,
}

fn counter_bytes(n: u64) -> Vec<u8> {
    // Encoding a plain `u64` into a Vec cannot fail.
    postcard::to_allocvec(&n).expect("u64 encoding is infallible")
}

fn parse_counter(bytes: &[u8]) -> Result<u64, PermanentError> {
    let (n, rest) = postcard::take_from_bytes::<u64>(bytes).map_err(|_| PermanentError::Damaged)?;
    if rest.is_empty() {
        Ok(n)
    } else {
        Err(PermanentError::Damaged)
    }
}

fn message_key(room: &RoomId, seq: u64) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[..32].copy_from_slice(&room.0);
    key[32..].copy_from_slice(&seq.to_be_bytes());
    key
}

fn index_key(room: &RoomId, id: &MessageId) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[..32].copy_from_slice(&room.0);
    key[32..].copy_from_slice(&id.0);
    key
}

impl<'a> PermanentLog<'a> {
    pub fn new(store: &'a EncryptedStore) -> PermanentLog<'a> {
        PermanentLog { store }
    }

    fn next_seq(&self, room: &RoomId) -> Result<u64, PermanentError> {
        match self.store.get(Table::RoomLogs, &room.0)? {
            None => Ok(0),
            Some(bytes) => parse_counter(&bytes),
        }
    }

    fn index_lookup(&self, room: &RoomId, id: &MessageId) -> Result<Option<u64>, PermanentError> {
        match self.store.get(Table::MessageIndex, &index_key(room, id))? {
            None => Ok(None),
            Some(bytes) => parse_counter(&bytes).map(Some),
        }
    }

    /// Appends a permanent message. The caller must serialize appends and deletions
    /// on one store (see [`PermanentLog`]).
    pub fn append(&self, msg: &SignedMessage) -> Result<AppendOutcome, PermanentError> {
        msg.verify().map_err(PermanentError::Invalid)?;
        if msg.message.mode != MessageMode::Permanent {
            return Err(PermanentError::NotPermanent);
        }
        let room = msg.message.room;
        if let Some(seq) = self.index_lookup(&room, &msg.message.id)? {
            return Ok(AppendOutcome::Duplicate(seq));
        }
        let seq = self.next_seq(&room)?;
        let next = seq.checked_add(1).ok_or(PermanentError::Damaged)?;

        // The wire bytes hold the message text in clear: keep them zeroizing.
        let wire_bytes = Zeroizing::new(wire::encode(msg));
        let mut value = Zeroizing::new(Vec::with_capacity(1 + wire_bytes.len()));
        value.push(TAG_MESSAGE);
        value.extend_from_slice(&wire_bytes);

        let mkey = message_key(&room, seq);
        let ikey = index_key(&room, &msg.message.id);
        let seq_bytes = counter_bytes(seq);
        let next_bytes = counter_bytes(next);
        self.store.write_batch(&[
            WriteOp::Put(Table::Messages, &mkey, &value),
            WriteOp::Put(Table::MessageIndex, &ikey, &seq_bytes),
            WriteOp::Put(Table::RoomLogs, &room.0, &next_bytes),
        ])?;
        Ok(AppendOutcome::Appended(seq))
    }

    pub fn read(
        &self,
        room: &RoomId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        let next = self.next_seq(room)?;
        let end = from_seq.saturating_add(limit as u64).min(next);
        let mut entries = Vec::new();
        for seq in from_seq..end {
            let value = self
                .store
                .get(Table::Messages, &message_key(room, seq))?
                .ok_or(PermanentError::Damaged)?;
            entries.push(Self::decode_entry(room, seq, &value)?);
        }
        Ok(entries)
    }

    fn decode_entry(room: &RoomId, seq: u64, value: &[u8]) -> Result<StoredEntry, PermanentError> {
        let (tag, rest) = value.split_first().ok_or(PermanentError::Damaged)?;
        match *tag {
            TAG_MESSAGE => {
                let message = wire::decode(rest).map_err(|_| PermanentError::Damaged)?;
                if message.message.room != *room {
                    return Err(PermanentError::Damaged);
                }
                Ok(StoredEntry::Message { seq, message })
            }
            TAG_DELETED => {
                let id: [u8; 16] = rest.try_into().map_err(|_| PermanentError::Damaged)?;
                Ok(StoredEntry::Deleted {
                    seq,
                    id: MessageId(id),
                })
            }
            _ => Err(PermanentError::Damaged),
        }
    }

    /// Replaces a stored message by a tombstone. Returns `false` if the message is
    /// unknown or already deleted. Permission checks belong to a later plan.
    /// The caller must serialize appends and deletions on one store (see [`PermanentLog`]).
    pub fn delete_for_everyone(
        &self,
        room: &RoomId,
        id: &MessageId,
    ) -> Result<bool, PermanentError> {
        let Some(seq) = self.index_lookup(room, id)? else {
            return Ok(false);
        };
        let key = message_key(room, seq);
        let value = self
            .store
            .get(Table::Messages, &key)?
            .ok_or(PermanentError::Damaged)?;
        match Self::decode_entry(room, seq, &value)? {
            StoredEntry::Deleted { id: stored, .. } if stored != *id => {
                Err(PermanentError::Damaged)
            }
            StoredEntry::Message { message, .. } if message.message.id != *id => {
                Err(PermanentError::Damaged)
            }
            StoredEntry::Deleted { .. } => Ok(false),
            StoredEntry::Message { .. } => {
                let mut tombstone = Vec::with_capacity(17);
                tombstone.push(TAG_DELETED);
                tombstone.extend_from_slice(&id.0);
                // The index entry stays so a replayed message is still a duplicate.
                self.store
                    .write_batch(&[WriteOp::Put(Table::Messages, &key, &tombstone)])?;
                Ok(true)
            }
        }
    }
}
