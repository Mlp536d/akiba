//! Digests of a room's messages by period, and what a member may receive.
//!
//! Two members compare digests ([`akiba_proto::room_link::RoomDigest`]) and only
//! list the keys of the periods that differ. The digest of permanent messages is
//! kept with the log, updated in the transaction that changes it; ephemeral ones
//! are counted in memory ([`crate::ephemeral::EphemeralStore::digest`]).
//!
//! Record layout in `Digests` (all keys fixed-length):
//! - key = room id (32): postcard `Vec<(u64 day, BucketSum)>`, by day;
//! - key = room id (32), day (big-endian `u64`), chunk (big-endian `u32`): postcard
//!   `Vec<(MessageKey, Timestamp, bool deleted)>`, the entries of that day in the
//!   order they came, [`CHUNK`] per record. A deletion takes the place, and the
//!   date, of its message; one kept ahead of it, the date it was given.

use akiba_proto::message::{MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::room_link::{Bucket, BucketSum, Held, KeyEntry};
use akiba_store::record::Table;
use akiba_store::store::StoreTxn;

use crate::permanent::{PermanentError, Read};

/// Entries of a day per record.
pub const CHUNK: u32 = 64;
const DAY_MS: u64 = 24 * 3_600_000;

/// What a member may receive (design 5.4): with the history, every permanent
/// message; never an ephemeral one, nor without it a permanent one, dated
/// before its arrival.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberView {
    pub joined_at: Timestamp,
    pub history: bool,
}

/// From when messages of each kind are counted, listed and taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Since {
    pub ephemeral: Timestamp,
    pub permanent: Timestamp,
}

impl MemberView {
    pub fn since(&self) -> Since {
        Since {
            ephemeral: self.joined_at,
            permanent: if self.history {
                Timestamp(0)
            } else {
                self.joined_at
            },
        }
    }
}

impl Since {
    pub const ALL: Since = Since {
        ephemeral: Timestamp(0),
        permanent: Timestamp(0),
    };

    pub fn from(&self, mode: MessageMode) -> Timestamp {
        match mode {
            MessageMode::Ephemeral(_) => self.ephemeral,
            MessageMode::Permanent => self.permanent,
        }
    }

    pub fn admits(&self, mode: MessageMode, at: Timestamp) -> bool {
        at >= self.from(mode)
    }

    /// Whether some of the period is admitted.
    pub fn admits_bucket(&self, bucket: Bucket) -> bool {
        bucket.span().1 > self.from(bucket.mode())
    }

    /// The later of the two bounds, kind by kind.
    pub fn narrow(self, other: Since) -> Since {
        Since {
            ephemeral: self.ephemeral.max(other.ephemeral),
            permanent: self.permanent.max(other.permanent),
        }
    }
}

type Days = Vec<(u64, BucketSum)>;
type Entry = (MessageKey, Timestamp, bool);

/// Strict postcard read of the whole of `bytes`, as `T`. A macro, so this crate
/// needs no direct serde dependency for the bound.
macro_rules! parse {
    ($t:ty, $bytes:expr) => {
        match postcard::take_from_bytes::<$t>($bytes) {
            Ok((value, rest)) if rest.is_empty() => Some(value),
            _ => None,
        }
    };
}

fn days_bytes(days: &Days) -> Result<Vec<u8>, PermanentError> {
    postcard::to_allocvec(days).map_err(|_| PermanentError::Damaged)
}

fn entries_bytes(entries: &[Entry]) -> Result<Vec<u8>, PermanentError> {
    postcard::to_allocvec(entries).map_err(|_| PermanentError::Damaged)
}

fn chunk_key(room: &RoomId, day: u64, chunk: u32) -> [u8; 44] {
    let mut key = [0u8; 44];
    key[..32].copy_from_slice(&room.0);
    key[32..40].copy_from_slice(&day.to_be_bytes());
    key[40..].copy_from_slice(&chunk.to_be_bytes());
    key
}

fn day_of(at: Timestamp) -> u64 {
    at.0 / DAY_MS
}

fn read_days(read: &Read<'_>, room: &RoomId) -> Result<Days, PermanentError> {
    match read(Table::Digests, &room.0)? {
        None => Ok(Vec::new()),
        Some(bytes) => parse!(Days, &bytes).ok_or(PermanentError::Damaged),
    }
}

fn read_chunk(
    read: &Read<'_>,
    room: &RoomId,
    day: u64,
    chunk: u32,
) -> Result<Vec<Entry>, PermanentError> {
    match read(Table::Digests, &chunk_key(room, day, chunk))? {
        None => Ok(Vec::new()),
        Some(bytes) => parse!(Vec<Entry>, &bytes)
            .filter(|entries| entries.len() <= CHUNK as usize)
            .ok_or(PermanentError::Damaged),
    }
}

fn chunks(sum: &BucketSum) -> u32 {
    sum.count.div_ceil(CHUNK)
}

/// Every entry of `day`, in the order they came.
fn day_entries(
    read: &Read<'_>,
    room: &RoomId,
    day: u64,
    sum: &BucketSum,
) -> Result<Vec<Entry>, PermanentError> {
    let mut entries = Vec::new();
    for chunk in 0..chunks(sum) {
        entries.extend(read_chunk(read, room, day, chunk)?);
    }
    if entries.len() != sum.count as usize {
        return Err(PermanentError::Damaged);
    }
    Ok(entries)
}

/// Counts a new entry of the log: a message, or a deletion kept ahead of it.
pub(crate) fn add_in(
    txn: &mut StoreTxn<'_>,
    room: &RoomId,
    key: &MessageKey,
    at: Timestamp,
    deleted: bool,
) -> Result<(), PermanentError> {
    let day = day_of(at);
    let mut days = read_days(&|t, k| txn.get(t, k), room)?;
    let i = match days.binary_search_by_key(&day, |(d, _)| *d) {
        Ok(i) => i,
        Err(i) => {
            days.insert(i, (day, BucketSum::EMPTY));
            i
        }
    };
    let count = days[i].1.count;
    if count == u32::MAX {
        // Never in practice: a room's quota holds far fewer.
        return Err(PermanentError::Damaged);
    }
    let chunk = count / CHUNK;
    let mut entries = read_chunk(&|t, k| txn.get(t, k), room, day, chunk)?;
    if entries.len() != (count % CHUNK) as usize {
        return Err(PermanentError::Damaged);
    }
    entries.push((*key, at, deleted));
    txn.put(
        Table::Digests,
        &chunk_key(room, day, chunk),
        &entries_bytes(&entries)?,
    )?;
    days[i].1.add(key, deleted);
    txn.put(Table::Digests, &room.0, &days_bytes(&days)?)?;
    Ok(())
}

/// The message of `key`, dated `at`, is replaced by its deletion. Nothing if it
/// is not counted (an erase started after it came).
pub(crate) fn mark_deleted_in(
    txn: &mut StoreTxn<'_>,
    room: &RoomId,
    key: &MessageKey,
    at: Timestamp,
) -> Result<(), PermanentError> {
    let day = day_of(at);
    let mut days = read_days(&|t, k| txn.get(t, k), room)?;
    let Ok(i) = days.binary_search_by_key(&day, |(d, _)| *d) else {
        return Ok(());
    };
    for chunk in 0..chunks(&days[i].1) {
        let mut entries = read_chunk(&|t, k| txn.get(t, k), room, day, chunk)?;
        let Some(entry) = entries.iter_mut().find(|(k, ..)| k == key) else {
            continue;
        };
        if entry.2 {
            return Ok(());
        }
        entry.2 = true;
        txn.put(
            Table::Digests,
            &chunk_key(room, day, chunk),
            &entries_bytes(&entries)?,
        )?;
        days[i].1.mark_deleted(key);
        txn.put(Table::Digests, &room.0, &days_bytes(&days)?)?;
        return Ok(());
    }
    Ok(())
}

/// Forgets the digest of `room`: at the start of an erase.
pub(crate) fn wipe_in(txn: &mut StoreTxn<'_>, room: &RoomId) -> Result<(), PermanentError> {
    let days = read_days(&|t, k| txn.get(t, k), room)?;
    for (day, sum) in &days {
        for chunk in 0..chunks(sum) {
            txn.delete(Table::Digests, &chunk_key(room, *day, chunk))?;
        }
    }
    txn.delete(Table::Digests, &room.0)?;
    Ok(())
}

/// The periods of `room`'s log, counting only what is dated from `since` on.
pub(crate) fn digest(
    read: &Read<'_>,
    room: &RoomId,
    since: Timestamp,
) -> Result<Vec<(Bucket, BucketSum)>, PermanentError> {
    let mut out = Vec::new();
    for (day, sum) in read_days(read, room)? {
        let bucket = Bucket::Day(day);
        let (start, end) = bucket.span();
        if end <= since || sum.count == 0 {
            continue;
        }
        if start >= since {
            out.push((bucket, sum));
            continue;
        }
        let mut part = BucketSum::EMPTY;
        for (key, at, deleted) in day_entries(read, room, day, &sum)? {
            if at >= since {
                part.add(&key, deleted);
            }
        }
        if part.count > 0 {
            out.push((bucket, part));
        }
    }
    Ok(out)
}

/// The entries of `day` dated from `since` on.
pub(crate) fn keys(
    read: &Read<'_>,
    room: &RoomId,
    day: u64,
    since: Timestamp,
) -> Result<Vec<KeyEntry>, PermanentError> {
    let days = read_days(read, room)?;
    let Ok(i) = days.binary_search_by_key(&day, |(d, _)| *d) else {
        return Ok(Vec::new());
    };
    Ok(day_entries(read, room, day, &days[i].1)?
        .into_iter()
        .filter(|(_, at, _)| *at >= since)
        .map(|(key, at, deleted)| KeyEntry {
            key,
            at,
            held: if deleted {
                Held::Deleted
            } else {
                Held::Permanent
            },
        })
        .collect())
}
