//! Permanent message log, stored only encrypted with the profile key.
//!
//! Record layout (all keys are fixed-length):
//! - `RoomLogs`: key = room id (32 bytes), value = next sequence number (postcard `u64`).
//! - `Messages`: key = room id (32) followed by the big-endian `u64` sequence number,
//!   value = one tag byte (0 message, 1 tombstone) then the wire bytes of the message,
//!   or for a tombstone the author (32 bytes) and id (16 bytes) of the deleted message.
//! - `MessageIndex`: key = room id (32), author (32), message id (16); value = postcard
//!   `(u64 sequence, [u8; 32] content hash)`. The index is never keyed on envelope bytes.
//!
//! Every append and deletion is one read-modify-write transaction
//! ([`EncryptedStore::update`]), so concurrent writers cannot lose or reuse a sequence.

use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{
    MessageError, MessageId, MessageKey, MessageMode, RoomId, SignedMessage,
};
use akiba_proto::wire;
use akiba_store::record::{RecordError, Table};
use akiba_store::store::{EncryptedStore, StoreError, StoreTxn};
use zeroize::Zeroizing;

const TAG_MESSAGE: u8 = 0;
const TAG_DELETED: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum PermanentError {
    #[error("only permanent messages can be logged")]
    NotPermanent,
    #[error("invalid message: {0}")]
    Invalid(MessageError),
    /// Same author and id as a logged message, with other content. The first is kept.
    #[error("another message was already logged with this author and id")]
    Equivocation,
    #[error("store error: {0}")]
    Store(StoreError),
    #[error("stored record is damaged")]
    Damaged,
}

impl From<StoreError> for PermanentError {
    /// The store is open, so the key is right: a record that fails authentication
    /// is damage, not a store error.
    fn from(e: StoreError) -> PermanentError {
        match e {
            StoreError::Record(RecordError::Decrypt | RecordError::BadPadding) => {
                PermanentError::Damaged
            }
            e => PermanentError::Store(e),
        }
    }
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
    Deleted { seq: u64, key: MessageKey },
}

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

fn index_value(seq: u64, hash: &[u8; 32]) -> Vec<u8> {
    postcard::to_allocvec(&(seq, hash)).expect("tuple encoding is infallible")
}

fn parse_index(bytes: &[u8]) -> Result<(u64, [u8; 32]), PermanentError> {
    let (value, rest) =
        postcard::take_from_bytes::<(u64, [u8; 32])>(bytes).map_err(|_| PermanentError::Damaged)?;
    if rest.is_empty() {
        Ok(value)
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

fn index_key(room: &RoomId, key: &MessageKey) -> [u8; 80] {
    let mut out = [0u8; 80];
    out[..32].copy_from_slice(&room.0);
    out[32..64].copy_from_slice(&key.author.to_bytes());
    out[64..].copy_from_slice(&key.id.0);
    out
}

fn tombstone(key: &MessageKey) -> [u8; 49] {
    let mut out = [0u8; 49];
    out[0] = TAG_DELETED;
    out[1..33].copy_from_slice(&key.author.to_bytes());
    out[33..].copy_from_slice(&key.id.0);
    out
}

/// Record reader: inside a write transaction, or plain reads on the store.
type Read<'r> = dyn Fn(Table, &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> + 'r;

fn next_seq(txn: &StoreTxn<'_>, room: &RoomId) -> Result<u64, PermanentError> {
    match txn.get(Table::RoomLogs, &room.0)? {
        None => Ok(0),
        Some(bytes) => parse_counter(&bytes),
    }
}

fn index_lookup(
    read: &Read<'_>,
    room: &RoomId,
    key: &MessageKey,
) -> Result<Option<(u64, [u8; 32])>, PermanentError> {
    match read(Table::MessageIndex, &index_key(room, key))? {
        None => Ok(None),
        Some(bytes) => parse_index(&bytes).map(Some),
    }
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
            let bytes: &[u8; 48] = rest.try_into().map_err(|_| PermanentError::Damaged)?;
            let author = <[u8; 32]>::try_from(&bytes[..32]).map_err(|_| PermanentError::Damaged)?;
            let id = <[u8; 16]>::try_from(&bytes[32..]).map_err(|_| PermanentError::Damaged)?;
            let author =
                PublicIdentity::from_bytes(&author).map_err(|_| PermanentError::Damaged)?;
            Ok(StoredEntry::Deleted {
                seq,
                key: MessageKey {
                    author,
                    id: MessageId(id),
                },
            })
        }
        _ => Err(PermanentError::Damaged),
    }
}

/// Entry at the indexed sequence, checked to be the message the index names.
/// An index entry, once written, always points at the same sequence: messages are
/// only appended or replaced by their own tombstone.
fn indexed_entry(
    read: &Read<'_>,
    room: &RoomId,
    key: &MessageKey,
) -> Result<Option<StoredEntry>, PermanentError> {
    let Some((seq, hash)) = index_lookup(read, room, key)? else {
        return Ok(None);
    };
    let value = read(Table::Messages, &message_key(room, seq))?.ok_or(PermanentError::Damaged)?;
    let entry = decode_entry(room, seq, &value)?;
    let matches = match &entry {
        StoredEntry::Message { message, .. } => {
            message.key() == *key && message.message.content_hash() == hash
        }
        StoredEntry::Deleted { key: stored, .. } => stored == key,
    };
    if matches {
        Ok(Some(entry))
    } else {
        Err(PermanentError::Damaged)
    }
}

/// [`PermanentLog::append`] as part of a larger transaction.
pub fn append_in(
    txn: &mut StoreTxn<'_>,
    msg: &SignedMessage,
) -> Result<AppendOutcome, PermanentError> {
    msg.verify().map_err(PermanentError::Invalid)?;
    if msg.message.mode != MessageMode::Permanent {
        return Err(PermanentError::NotPermanent);
    }
    let room = msg.message.room;
    let key = msg.key();
    let hash = msg.message.content_hash();
    let found = index_lookup(&|t, k| txn.get(t, k), &room, &key)?;
    if let Some((seq, stored)) = found {
        return if stored == hash {
            Ok(AppendOutcome::Duplicate(seq))
        } else {
            Err(PermanentError::Equivocation)
        };
    }

    // The wire bytes hold the message text in clear: keep them zeroizing.
    let wire_bytes = Zeroizing::new(wire::encode(msg));
    let mut value = Zeroizing::new(Vec::with_capacity(1 + wire_bytes.len()));
    value.push(TAG_MESSAGE);
    value.extend_from_slice(&wire_bytes);

    let seq = next_seq(txn, &room)?;
    let next = seq.checked_add(1).ok_or(PermanentError::Damaged)?;
    txn.put(Table::Messages, &message_key(&room, seq), &value)?;
    txn.put(
        Table::MessageIndex,
        &index_key(&room, &key),
        &index_value(seq, &hash),
    )?;
    txn.put(Table::RoomLogs, &room.0, &counter_bytes(next))?;
    Ok(AppendOutcome::Appended(seq))
}

impl<'a> PermanentLog<'a> {
    pub fn new(store: &'a EncryptedStore) -> PermanentLog<'a> {
        PermanentLog { store }
    }

    /// Appends a permanent message, in one transaction.
    pub fn append(&self, msg: &SignedMessage) -> Result<AppendOutcome, PermanentError> {
        self.store.update(|txn| append_in(txn, msg))
    }

    /// The next sequence number of `room`: how many entries it has.
    fn next(&self, room: &RoomId) -> Result<u64, PermanentError> {
        match self.store.get(Table::RoomLogs, &room.0)? {
            None => Ok(0),
            Some(bytes) => parse_counter(&bytes),
        }
    }

    /// The last `limit` entries, oldest first.
    pub fn read_last(
        &self,
        room: &RoomId,
        limit: usize,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        let from = self.next(room)?.saturating_sub(limit as u64);
        self.read(room, from, limit)
    }

    pub fn read(
        &self,
        room: &RoomId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        let end = from_seq.saturating_add(limit as u64).min(self.next(room)?);
        let mut entries = Vec::new();
        for seq in from_seq..end {
            let value = self
                .store
                .get(Table::Messages, &message_key(room, seq))?
                .ok_or(PermanentError::Damaged)?;
            entries.push(decode_entry(room, seq, &value)?);
        }
        Ok(entries)
    }

    /// The logged message (or its tombstone) with this key in `room`.
    pub fn get(
        &self,
        room: &RoomId,
        key: &MessageKey,
    ) -> Result<Option<StoredEntry>, PermanentError> {
        indexed_entry(&|t, k| self.store.get(t, k), room, key)
    }

    /// Replaces a stored message by a tombstone, in one transaction. Returns `false`
    /// if the message is unknown or already deleted. Permission checks belong to a
    /// later plan.
    pub fn delete_for_everyone(
        &self,
        room: &RoomId,
        key: &MessageKey,
    ) -> Result<bool, PermanentError> {
        self.store.update(|txn| {
            let found = indexed_entry(&|t, k| txn.get(t, k), room, key)?;
            let Some(entry) = found else {
                return Ok(false);
            };
            match entry {
                StoredEntry::Deleted { .. } => Ok(false),
                StoredEntry::Message { seq, .. } => {
                    // The index entry stays so a replayed message is still a duplicate.
                    txn.put(Table::Messages, &message_key(room, seq), &tombstone(key))?;
                    Ok(true)
                }
            }
        })
    }
}
