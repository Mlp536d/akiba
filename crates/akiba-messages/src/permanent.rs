//! Permanent message log, stored only encrypted with the profile key.
//!
//! Record layout (all keys are fixed-length):
//! - `RoomLogs`: key = room id (32 bytes), value = postcard `(u64 first, u64 next,
//!   Option<Timestamp> erased_until)`: the entries still kept are `first..next`. A plan 2
//!   value is a bare `u64` next sequence, read as `(0, next, None)`.
//! - `RoomLogs`: key = room id (32) followed by `b"erase"`, value = postcard
//!   `(u64 target, Timestamp at)` while an erase is under way.
//! - `Messages`: key = room id (32) followed by the big-endian `u64` sequence number,
//!   value = one tag byte then: 0, the wire bytes of the message; 1 (plan 2 tombstone),
//!   the author (32 bytes) and id (16 bytes) of the deleted message; 2, the encoded
//!   [`SignedDeletion`]; 3, the proof of work of a message of a public room (24 bytes)
//!   and its author's profile work (24 bytes), then its wire bytes, as 0.
//! - `MessageIndex`: key = room id (32), author (32), message id (16); value = postcard
//!   `(u64 sequence, [u8; 32] content hash)`. The index is never keyed on envelope bytes.
//!   A deletion kept before its message has an all-zero hash.
//! - `Usage`: key = room id (32), or room id and author (64); value = postcard `u64`, the
//!   sealed bytes of the messages kept, for the room and for each author in it. A
//!   deletion kept ahead of its message counts for the author of its target.
//!
//! - `Digests`: the digest of the log by day ([`crate::digest`]).
//!
//! Every append, deletion and erase batch is one read-modify-write transaction
//! ([`EncryptedStore::update`]), so concurrent writers cannot lose or reuse a sequence,
//! and the digest always counts what the log holds.

use crate::digest::{self, Since};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{
    MessageError, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::pow::{PROOFS_BYTES, Proofs};
use akiba_proto::room_link::{Bucket, BucketSum, KeyEntry};
use akiba_proto::wire;
use akiba_store::record::{self, RecordError, Table};
use akiba_store::store::{EncryptedStore, StoreError, StoreTxn};
use zeroize::Zeroizing;

const TAG_MESSAGE: u8 = 0;
/// Plan 2 tombstone: still read, never written.
const TAG_DELETED: u8 = 1;
const TAG_DELETION: u8 = 2;
/// A message of a public room, with its [`Proofs`]: its work and its author's
/// profile work go with it.
const TAG_WORKED: u8 = 3;
/// Index hash of a deletion kept before its message.
const NO_HASH: [u8; 32] = [0u8; 32];
const ERASE_SUFFIX: &[u8] = b"erase";

/// Entries removed per transaction by [`PermanentLog::erase_step`].
pub const ERASE_BATCH: u64 = 1000;

#[derive(Debug, thiserror::Error)]
pub enum PermanentError {
    #[error("only permanent messages can be logged")]
    NotPermanent,
    #[error("invalid message: {0}")]
    Invalid(MessageError),
    /// Same author and id as a logged message, with other content. The first is kept.
    #[error("another message was already logged with this author and id")]
    Equivocation,
    /// No space left under the quota: for the author (`author`), or for the whole room.
    #[error("no space left for permanent messages")]
    QuotaReached { author: bool },
    #[error("invalid deletion")]
    InvalidDeletion,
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

/// Space allowed for permanent messages, in sealed bytes (after padding). `None` is
/// no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub room: Option<u64>,
    pub author: Option<u64>,
}

impl Quota {
    /// Our own messages.
    pub const NONE: Quota = Quota {
        room: None,
        author: None,
    };
    /// Messages of a contact in our conversation (owner decision, 23/12/2026).
    pub const CONTACT: Quota = Quota {
        room: None,
        author: Some(200_000_000),
    };
    /// Messages of a room.
    pub const ROOM: Quota = Quota {
        room: Some(500_000_000),
        author: Some(100_000_000),
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendOutcome {
    Appended(u64),
    /// Already logged, or deleted (also when the deletion came first).
    Duplicate(u64),
}

// Kept unboxed: the public shape is `Message { seq, message: SignedMessage }`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum StoredEntry {
    Message {
        seq: u64,
        message: SignedMessage,
    },
    /// `deletion` is `None` for a plan 2 tombstone.
    Deleted {
        seq: u64,
        key: MessageKey,
        deletion: Option<SignedDeletion>,
    },
}

pub struct PermanentLog<'a> {
    store: &'a EncryptedStore,
}

/// Range and erase date of a room's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Logs {
    first: u64,
    next: u64,
    erased_until: Option<Timestamp>,
}

/// Strict postcard read: the whole of `bytes`, as `T`, or `None`. A macro, so this
/// crate needs no direct serde dependency for the bound.
macro_rules! parse_exact {
    ($t:ty, $bytes:expr) => {
        match postcard::take_from_bytes::<$t>($bytes) {
            Ok((value, rest)) if rest.is_empty() => Some(value),
            _ => None,
        }
    };
}

/// A plan 2 counter is one varint: the triple, which starts with a whole varint and
/// has more after it, can never be read as one.
fn parse_logs(bytes: &[u8]) -> Result<Logs, PermanentError> {
    let logs = if let Some(next) = parse_exact!(u64, bytes) {
        Logs {
            first: 0,
            next,
            erased_until: None,
        }
    } else {
        let (first, next, erased_until) =
            parse_exact!((u64, u64, Option<Timestamp>), bytes).ok_or(PermanentError::Damaged)?;
        Logs {
            first,
            next,
            erased_until,
        }
    };
    if logs.first > logs.next {
        return Err(PermanentError::Damaged);
    }
    Ok(logs)
}

fn logs_bytes(logs: &Logs) -> Vec<u8> {
    postcard::to_allocvec(&(logs.first, logs.next, logs.erased_until))
        .expect("tuple encoding is infallible")
}

fn u64_bytes(n: u64) -> Vec<u8> {
    postcard::to_allocvec(&n).expect("u64 encoding is infallible")
}

fn index_value(seq: u64, hash: &[u8; 32]) -> Vec<u8> {
    postcard::to_allocvec(&(seq, hash)).expect("tuple encoding is infallible")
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

fn erase_key(room: &RoomId) -> Vec<u8> {
    [room.0.as_slice(), ERASE_SUFFIX].concat()
}

fn author_usage_key(room: &RoomId, author: &PublicIdentity) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&room.0);
    out[32..].copy_from_slice(&author.to_bytes());
    out
}

fn deletion_value(deletion: &SignedDeletion) -> Vec<u8> {
    [[TAG_DELETION].as_slice(), &deletion.encode()].concat()
}

/// Sealed bytes of a `Messages` value of `len` bytes.
fn sealed(len: usize) -> Result<u64, PermanentError> {
    record::sealed_len(len)
        .map(|n| n as u64)
        .ok_or(PermanentError::Damaged)
}

/// Record reader: inside a write transaction, or plain reads on the store.
pub(crate) type Read<'r> =
    dyn Fn(Table, &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> + 'r;

fn read_logs(read: &Read<'_>, room: &RoomId) -> Result<Logs, PermanentError> {
    match read(Table::RoomLogs, &room.0)? {
        None => Ok(Logs {
            first: 0,
            next: 0,
            erased_until: None,
        }),
        Some(bytes) => parse_logs(&bytes),
    }
}

fn read_pending(
    read: &Read<'_>,
    room: &RoomId,
) -> Result<Option<(u64, Timestamp)>, PermanentError> {
    match read(Table::RoomLogs, &erase_key(room))? {
        None => Ok(None),
        Some(bytes) => parse_exact!((u64, Timestamp), &bytes)
            .map(Some)
            .ok_or(PermanentError::Damaged),
    }
}

fn read_usage(read: &Read<'_>, key: &[u8]) -> Result<u64, PermanentError> {
    match read(Table::Usage, key)? {
        None => Ok(0),
        Some(bytes) => parse_exact!(u64, &bytes).ok_or(PermanentError::Damaged),
    }
}

fn add_usage(txn: &mut StoreTxn<'_>, key: &[u8], size: u64) -> Result<(), PermanentError> {
    let total = read_usage(&|t, k| txn.get(t, k), key)?.saturating_add(size);
    txn.put(Table::Usage, key, &u64_bytes(total))?;
    Ok(())
}

/// Saturates at zero, and drops the record there. Plan 2 messages were never
/// counted: giving their space back can only bring a count down early.
fn sub_usage(txn: &mut StoreTxn<'_>, key: &[u8], size: u64) -> Result<(), PermanentError> {
    let total = read_usage(&|t, k| txn.get(t, k), key)?.saturating_sub(size);
    if total == 0 {
        txn.delete(Table::Usage, key)?;
    } else {
        txn.put(Table::Usage, key, &u64_bytes(total))?;
    }
    Ok(())
}

fn charge(
    txn: &mut StoreTxn<'_>,
    room: &RoomId,
    author: &PublicIdentity,
    size: u64,
) -> Result<(), PermanentError> {
    add_usage(txn, &room.0, size)?;
    add_usage(txn, &author_usage_key(room, author), size)
}

fn refund(
    txn: &mut StoreTxn<'_>,
    room: &RoomId,
    author: &PublicIdentity,
    size: u64,
) -> Result<(), PermanentError> {
    sub_usage(txn, &room.0, size)?;
    sub_usage(txn, &author_usage_key(room, author), size)
}

fn index_lookup(
    read: &Read<'_>,
    room: &RoomId,
    key: &MessageKey,
) -> Result<Option<(u64, [u8; 32])>, PermanentError> {
    match read(Table::MessageIndex, &index_key(room, key))? {
        None => Ok(None),
        Some(bytes) => parse_exact!((u64, [u8; 32]), &bytes)
            .map(Some)
            .ok_or(PermanentError::Damaged),
    }
}

fn decode_entry(room: &RoomId, seq: u64, value: &[u8]) -> Result<StoredEntry, PermanentError> {
    let (tag, rest) = value.split_first().ok_or(PermanentError::Damaged)?;
    let rest = match *tag {
        TAG_WORKED => rest.get(PROOFS_BYTES..).ok_or(PermanentError::Damaged)?,
        _ => rest,
    };
    match *tag {
        TAG_MESSAGE | TAG_WORKED => {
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
                deletion: None,
            })
        }
        TAG_DELETION => {
            let deletion = SignedDeletion::decode(rest).map_err(|_| PermanentError::Damaged)?;
            if deletion.room != *room {
                return Err(PermanentError::Damaged);
            }
            Ok(StoredEntry::Deleted {
                seq,
                key: deletion.target,
                deletion: Some(deletion),
            })
        }
        _ => Err(PermanentError::Damaged),
    }
}

/// A record as read, in clear in memory only, wiped once dropped.
type Record = Zeroizing<Vec<u8>>;

/// Entry at the indexed sequence, checked to be the message the index names, with
/// its stored value. An index entry, once written, always points at
/// the same sequence: messages are only appended or replaced by their own deletion.
fn indexed_entry(
    read: &Read<'_>,
    room: &RoomId,
    key: &MessageKey,
) -> Result<Option<(StoredEntry, Record)>, PermanentError> {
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
        Ok(Some((entry, value)))
    } else {
        Err(PermanentError::Damaged)
    }
}

fn check_quota(
    txn: &StoreTxn<'_>,
    room: &RoomId,
    author: &PublicIdentity,
    size: u64,
    quota: &Quota,
) -> Result<(), PermanentError> {
    let read: &Read<'_> = &|t, k| txn.get(t, k);
    if let Some(limit) = quota.author {
        let used = read_usage(read, &author_usage_key(room, author))?;
        if used.saturating_add(size) > limit {
            return Err(PermanentError::QuotaReached { author: true });
        }
    }
    if let Some(limit) = quota.room {
        let used = read_usage(read, &room.0)?;
        if used.saturating_add(size) > limit {
            return Err(PermanentError::QuotaReached { author: false });
        }
    }
    Ok(())
}

/// Appends at the end of `room`'s log: returns the sequence used.
fn push_entry(txn: &mut StoreTxn<'_>, room: &RoomId, value: &[u8]) -> Result<u64, PermanentError> {
    let mut logs = read_logs(&|t, k| txn.get(t, k), room)?;
    let seq = logs.next;
    logs.next = seq.checked_add(1).ok_or(PermanentError::Damaged)?;
    txn.put(Table::Messages, &message_key(room, seq), value)?;
    txn.put(Table::RoomLogs, &room.0, &logs_bytes(&logs))?;
    Ok(seq)
}

/// [`PermanentLog::append_with`] as part of a larger transaction. A message already
/// logged, or deleted, is a duplicate before any quota is looked at.
pub fn append_in(
    txn: &mut StoreTxn<'_>,
    msg: &SignedMessage,
    quota: &Quota,
) -> Result<AppendOutcome, PermanentError> {
    append_entry_in(txn, msg, None, quota)
}

fn append_entry_in(
    txn: &mut StoreTxn<'_>,
    msg: &SignedMessage,
    proofs: Option<&Proofs>,
    quota: &Quota,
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
        if stored == hash {
            return Ok(AppendOutcome::Duplicate(seq));
        }
        // A deleted message stays deleted, whatever its content was.
        return match indexed_entry(&|t, k| txn.get(t, k), &room, &key)? {
            Some((StoredEntry::Deleted { .. }, _)) => Ok(AppendOutcome::Duplicate(seq)),
            _ => Err(PermanentError::Equivocation),
        };
    }

    // The wire bytes hold the message text in clear: keep them zeroizing.
    let wire_bytes = Zeroizing::new(wire::encode(msg));
    let mut value = Zeroizing::new(Vec::with_capacity(1 + PROOFS_BYTES + wire_bytes.len()));
    match proofs {
        None => value.push(TAG_MESSAGE),
        Some(proofs) => {
            value.push(TAG_WORKED);
            value.extend_from_slice(&proofs.to_bytes());
        }
    }
    value.extend_from_slice(&wire_bytes);
    let size = sealed(value.len())?;
    check_quota(txn, &room, &key.author, size, quota)?;

    let seq = push_entry(txn, &room, &value)?;
    txn.put(
        Table::MessageIndex,
        &index_key(&room, &key),
        &index_value(seq, &hash),
    )?;
    charge(txn, &room, &key.author, size)?;
    digest::add_in(txn, &room, &key, msg.message.sent_at, false)?;
    Ok(AppendOutcome::Appended(seq))
}

/// [`PermanentLog::delete_dated`] as part of a larger transaction.
pub fn delete_in(
    txn: &mut StoreTxn<'_>,
    deletion: &SignedDeletion,
    at: Timestamp,
    quota: &Quota,
) -> Result<bool, PermanentError> {
    deletion
        .verify()
        .map_err(|_| PermanentError::InvalidDeletion)?;
    let room = deletion.room;
    let key = deletion.target;
    let value = deletion_value(deletion);
    let found = indexed_entry(&|t, k| txn.get(t, k), &room, &key)?;
    match found {
        Some((StoredEntry::Deleted { .. }, _)) => Ok(false),
        Some((StoredEntry::Message { seq, message }, stored)) => {
            // The index entry stays so a replayed message is still a duplicate.
            txn.put(Table::Messages, &message_key(&room, seq), &value)?;
            refund(txn, &room, &message.message.author, sealed(stored.len())?)?;
            digest::mark_deleted_in(txn, &room, &key, message.message.sent_at)?;
            Ok(true)
        }
        None => {
            let size = sealed(value.len())?;
            check_quota(txn, &room, &key.author, size, quota)?;
            let seq = push_entry(txn, &room, &value)?;
            txn.put(
                Table::MessageIndex,
                &index_key(&room, &key),
                &index_value(seq, &NO_HASH),
            )?;
            charge(txn, &room, &key.author, size)?;
            digest::add_in(txn, &room, &key, at, true)?;
            Ok(true)
        }
    }
}

impl<'a> PermanentLog<'a> {
    pub fn new(store: &'a EncryptedStore) -> PermanentLog<'a> {
        PermanentLog { store }
    }

    /// Appends one of our own permanent messages: no quota.
    pub fn append(&self, msg: &SignedMessage) -> Result<AppendOutcome, PermanentError> {
        self.append_with(msg, &Quota::NONE)
    }

    /// Appends a permanent message under `quota`, in one transaction.
    pub fn append_with(
        &self,
        msg: &SignedMessage,
        quota: &Quota,
    ) -> Result<AppendOutcome, PermanentError> {
        self.store.update(|txn| append_in(txn, msg, quota))
    }

    /// [`PermanentLog::append_with`] a message of a public room and its
    /// [`Proofs`], sealed in the same record: served again with it, gone with
    /// it. They are the caller's to check. A duplicate keeps those first logged.
    pub fn append_worked_with(
        &self,
        msg: &SignedMessage,
        proofs: &Proofs,
        quota: &Quota,
    ) -> Result<AppendOutcome, PermanentError> {
        self.store
            .update(|txn| append_entry_in(txn, msg, Some(proofs), quota))
    }

    /// The [`Proofs`] logged with the message of this key in `room`, if it
    /// came with them and is not deleted.
    pub fn proofs(
        &self,
        room: &RoomId,
        key: &MessageKey,
    ) -> Result<Option<Proofs>, PermanentError> {
        let found = indexed_entry(&|t, k| self.store.get(t, k), room, key)?;
        let Some((StoredEntry::Message { .. }, value)) = found else {
            return Ok(None);
        };
        match value.split_first() {
            Some((&TAG_WORKED, rest)) => {
                let bytes = rest.get(..PROOFS_BYTES).ok_or(PermanentError::Damaged)?;
                let bytes: &[u8; PROOFS_BYTES] =
                    bytes.try_into().map_err(|_| PermanentError::Damaged)?;
                Ok(Some(Proofs::from_bytes(bytes)))
            }
            _ => Ok(None),
        }
    }

    fn logs(&self, room: &RoomId) -> Result<Logs, PermanentError> {
        read_logs(&|t, k| self.store.get(t, k), room)
    }

    /// Sealed bytes taken in `room` by the messages of `author` that are kept.
    pub fn usage(&self, room: &RoomId, author: &PublicIdentity) -> Result<u64, PermanentError> {
        read_usage(
            &|t, k| self.store.get(t, k),
            &author_usage_key(room, author),
        )
    }

    /// Date of the last finished erase of `room`.
    pub fn erased_until(&self, room: &RoomId) -> Result<Option<Timestamp>, PermanentError> {
        Ok(self.logs(room)?.erased_until)
    }

    /// Date of an erase of `room` started and not finished: [`PermanentLog::erase`]
    /// finishes it.
    pub fn pending_erase(&self, room: &RoomId) -> Result<Option<Timestamp>, PermanentError> {
        Ok(read_pending(&|t, k| self.store.get(t, k), room)?.map(|(_, at)| at))
    }

    /// Entries `start..end`, oldest first.
    fn read_range(
        &self,
        room: &RoomId,
        start: u64,
        end: u64,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        let mut entries = Vec::new();
        for seq in start..end {
            let value = self
                .store
                .get(Table::Messages, &message_key(room, seq))?
                .ok_or(PermanentError::Damaged)?;
            entries.push(decode_entry(room, seq, &value)?);
        }
        Ok(entries)
    }

    /// The last `limit` entries, oldest first.
    pub fn read_last(
        &self,
        room: &RoomId,
        limit: usize,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        Ok(self.read_before(room, None, limit)?.0)
    }

    /// Up to `limit` entries just before sequence `before_seq` (the end of the log when
    /// `None`), oldest first, and whether older entries are left.
    pub fn read_before(
        &self,
        room: &RoomId,
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<StoredEntry>, bool), PermanentError> {
        let logs = self.logs(room)?;
        let end = before_seq
            .map_or(logs.next, |b| b.min(logs.next))
            .max(logs.first);
        let start = end.saturating_sub(limit as u64).max(logs.first);
        Ok((self.read_range(room, start, end)?, start > logs.first))
    }

    pub fn read(
        &self,
        room: &RoomId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<StoredEntry>, PermanentError> {
        let logs = self.logs(room)?;
        let start = from_seq.max(logs.first);
        let end = start.saturating_add(limit as u64).min(logs.next);
        self.read_range(room, start, end.max(start))
    }

    /// The logged message (or its deletion) with this key in `room`.
    pub fn get(
        &self,
        room: &RoomId,
        key: &MessageKey,
    ) -> Result<Option<StoredEntry>, PermanentError> {
        Ok(indexed_entry(&|t, k| self.store.get(t, k), room, key)?.map(|(entry, _)| entry))
    }

    /// Applies a signed deletion, in one transaction: the message is replaced by the
    /// whole deletion and its space is given back. A deletion of a message not received
    /// yet is kept, and the message is refused when it comes. Returns `false` if the
    /// message was already deleted.
    ///
    /// Only the signature is checked: whether `deletion.by` may delete the target is
    /// the caller's decision. No quota: see [`PermanentLog::delete_with`].
    pub fn delete_for_everyone(&self, deletion: &SignedDeletion) -> Result<bool, PermanentError> {
        self.delete_with(deletion, &Quota::NONE)
    }

    /// [`PermanentLog::delete_for_everyone`], where a deletion kept ahead of its
    /// message takes space like a message of the target's author, under `quota`.
    /// Replacing a message that is there is never refused. A deletion kept ahead
    /// is counted in the digest on the day of its own date.
    pub fn delete_with(
        &self,
        deletion: &SignedDeletion,
        quota: &Quota,
    ) -> Result<bool, PermanentError> {
        self.delete_dated(deletion, deletion.at, quota)
    }

    /// [`PermanentLog::delete_with`], where a deletion kept ahead of its message is
    /// counted in the digest at `at`, the date its message is said to have.
    pub fn delete_dated(
        &self,
        deletion: &SignedDeletion,
        at: Timestamp,
        quota: &Quota,
    ) -> Result<bool, PermanentError> {
        self.store.update(|txn| delete_in(txn, deletion, at, quota))
    }

    /// Sealed bytes taken in `room` by all the messages kept.
    pub fn room_usage(&self, room: &RoomId) -> Result<u64, PermanentError> {
        read_usage(&|t, k| self.store.get(t, k), &room.0)
    }

    /// The periods of `room`'s log, counting what is dated from `since` on.
    pub fn digest(
        &self,
        room: &RoomId,
        since: Timestamp,
    ) -> Result<Vec<(Bucket, BucketSum)>, PermanentError> {
        digest::digest(&|t, k| self.store.get(t, k), room, since)
    }

    /// The entries of `day` (as in [`Bucket::Day`]) dated from `since` on.
    pub fn keys(
        &self,
        room: &RoomId,
        day: u64,
        since: Timestamp,
    ) -> Result<Vec<KeyEntry>, PermanentError> {
        digest::keys(&|t, k| self.store.get(t, k), room, day, since)
    }

    /// Nothing dated before this is kept any more: the start of the last erase,
    /// finished or not, as a bound for both kinds.
    pub fn erased_since(&self, room: &RoomId) -> Result<Since, PermanentError> {
        let at = self
            .erased_until(room)?
            .max(self.pending_erase(room)?)
            .unwrap_or(Timestamp(0));
        Ok(Since {
            ephemeral: at,
            permanent: at,
        })
    }

    /// Erases every entry of `room` kept on this computer, by batches of
    /// [`ERASE_BATCH`]. An erase that was interrupted is finished first, with its own
    /// date; entries that came after its start are kept.
    pub fn erase(&self, room: &RoomId, now: Timestamp) -> Result<(), PermanentError> {
        while !self.erase_step(room, now)? {}
        Ok(())
    }

    /// Erases `room` and then the record of its erases: nothing of it is left,
    /// as for a room never seen. [`PermanentLog::erase`] keeps the date, for a
    /// conversation that goes on.
    pub fn forget(&self, room: &RoomId, now: Timestamp) -> Result<(), PermanentError> {
        self.erase(room, now)?;
        self.store.update(|txn| {
            txn.delete(Table::RoomLogs, &room.0)?;
            Ok::<_, PermanentError>(())
        })
    }

    /// One batch of [`PermanentLog::erase`], in one transaction. Returns whether the
    /// erase is finished; until then, [`PermanentLog::pending_erase`] gives its date.
    pub fn erase_step(&self, room: &RoomId, now: Timestamp) -> Result<bool, PermanentError> {
        self.store.update(|txn| {
            let mut logs = read_logs(&|t, k| txn.get(t, k), room)?;
            let pending = read_pending(&|t, k| txn.get(t, k), room)?;
            let (target, at) = pending.unwrap_or((logs.next, now));
            if target < logs.first || target > logs.next {
                return Err(PermanentError::Damaged);
            }
            if pending.is_none() {
                // What comes during the erase is counted again from nothing.
                digest::wipe_in(txn, room)?;
            }
            let end = target.min(logs.first.saturating_add(ERASE_BATCH));
            for seq in logs.first..end {
                let key = message_key(room, seq);
                let value = txn
                    .get(Table::Messages, &key)?
                    .ok_or(PermanentError::Damaged)?;
                match decode_entry(room, seq, &value)? {
                    StoredEntry::Message { message, .. } => {
                        txn.delete(Table::MessageIndex, &index_key(room, &message.key()))?;
                        refund(txn, room, &message.message.author, sealed(value.len())?)?;
                    }
                    StoredEntry::Deleted { key: target, .. } => {
                        // Only a deletion kept ahead of its message was counted.
                        let ahead = index_lookup(&|t, k| txn.get(t, k), room, &target)?
                            .is_some_and(|(_, hash)| hash == NO_HASH);
                        if ahead {
                            refund(txn, room, &target.author, sealed(value.len())?)?;
                        }
                        txn.delete(Table::MessageIndex, &index_key(room, &target))?;
                    }
                }
                txn.delete(Table::Messages, &key)?;
            }
            logs.first = end;
            let done = end == target;
            if done {
                if pending.is_some() {
                    txn.delete(Table::RoomLogs, &erase_key(room))?;
                }
                logs.erased_until = Some(at);
            } else if pending.is_none() {
                let bytes =
                    postcard::to_allocvec(&(target, at)).map_err(|_| PermanentError::Damaged)?;
                txn.put(Table::RoomLogs, &erase_key(room), &bytes)?;
            }
            txn.put(Table::RoomLogs, &room.0, &logs_bytes(&logs))?;
            Ok(done)
        })
    }
}
