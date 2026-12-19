//! Encrypted redb store: every value is sealed and every key is a keyed hash.

use crate::kdf::{KdfError, KdfParams, StoreKeys, derive_master_key};
use crate::lock::ProfileLock;
use crate::record::{self, RecordError, Table};
use redb::{
    Database, DatabaseError, ReadableDatabase, ReadableTable, StorageError, TableDefinition,
    TableError, TransactionError, WriteTransaction,
};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use zeroize::Zeroizing;

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");

const FORMAT_VERSION: u16 = 1;
const CHECK_NAME: &str = "check";
const CHECK_KEY: &[u8] = b"check";
const CHECK_VALUE: &[u8] = b"akiba-check-v1";
/// Sealed check record length: nonce (24) + 256-byte bucket + tag (16).
const CHECK_SEALED_LEN: usize = 296;
const DB_FILE: &str = "profile.redb";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    AlreadyExists,
    /// Another handle or process holds the profile (profile lock, or redb's
    /// own file lock). The profile is intact.
    #[error("profile is already open")]
    AlreadyOpen,
    #[error("wrong password")]
    WrongPassword,
    /// The file is damaged or malformed (bad structure, truncation, failed
    /// integrity check). Only for real damage: an intact profile that cannot
    /// be opened for another reason (format upgrade, interrupted repair, I/O)
    /// never reads as corrupted, since a UI could offer a reset.
    #[error("profile file is corrupted")]
    Corrupted,
    /// The key derivation costs are outside the accepted limits. Returned by
    /// `create` before any disk access. Not enough memory to run them is `Io`
    /// with `ErrorKind::OutOfMemory`.
    #[error("invalid key derivation parameters")]
    InvalidKdfParams,
    #[error("unsupported profile format {0}")]
    UnsupportedFormat(u16),
    #[error("record error: {0}")]
    Record(#[from] RecordError),
    /// A real operating system I/O failure (permissions, sharing violation,
    /// device error). The profile may well be intact.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A storage engine condition that is not damage (for example a redb
    /// format upgrade is required). The message names the case and never
    /// carries profile content.
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl From<KdfError> for StoreError {
    fn from(e: KdfError) -> StoreError {
        match e {
            KdfError::InvalidParams => StoreError::InvalidKdfParams,
            KdfError::OutOfMemory => StoreError::Io(ErrorKind::OutOfMemory.into()),
        }
    }
}

fn backend<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Backend(e.to_string())
}

/// Maps a redb storage error met while opening: real I/O failures stay `Io`,
/// except `InvalidData` and `UnexpectedEof` (redb's "not a database" and
/// truncation reports), which mean a damaged file.
fn storage_error(e: StorageError) -> StoreError {
    match e {
        StorageError::Io(io)
            if !matches!(io.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) =>
        {
            StoreError::Io(io)
        }
        StorageError::PreviousIo => {
            StoreError::Backend("redb refused access after an earlier I/O failure".into())
        }
        _ => StoreError::Corrupted,
    }
}

fn open_error(e: DatabaseError) -> StoreError {
    match e {
        DatabaseError::Storage(s) => storage_error(s),
        DatabaseError::DatabaseAlreadyOpen | DatabaseError::LockProtocolMismatch => {
            StoreError::AlreadyOpen
        }
        DatabaseError::UpgradeRequired(_) => {
            StoreError::Backend("redb file format upgrade required".into())
        }
        DatabaseError::RepairAborted => StoreError::Backend("redb repair aborted".into()),
        _ => StoreError::Corrupted,
    }
}

fn transaction_error(e: TransactionError) -> StoreError {
    match e {
        TransactionError::Storage(s) => storage_error(s),
        _ => StoreError::Corrupted,
    }
}

fn table_error(e: TableError) -> StoreError {
    match e {
        TableError::Storage(s) => storage_error(s),
        _ => StoreError::Corrupted,
    }
}

/// One write of a batch. `Debug` shows only tables and lengths: keys and
/// values are plaintext.
#[derive(Clone, Copy)]
pub enum WriteOp<'a> {
    Put(Table, &'a [u8], &'a [u8]),
    Delete(Table, &'a [u8]),
}

impl std::fmt::Debug for WriteOp<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteOp::Put(t, k, v) => write!(
                f,
                "Put({t:?}, key: {} bytes, value: {} bytes)",
                k.len(),
                v.len()
            ),
            WriteOp::Delete(t, k) => write!(f, "Delete({t:?}, key: {} bytes)", k.len()),
        }
    }
}

/// A read-modify-write transaction (see [`EncryptedStore::update`]). Reads see the
/// transaction's own writes. Same encryption as the store's methods.
pub struct StoreTxn<'a> {
    tx: &'a WriteTransaction,
    keys: &'a StoreKeys,
}

impl std::fmt::Debug for StoreTxn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreTxn { .. }")
    }
}

impl StoreTxn<'_> {
    pub fn get(&self, table: Table, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let rkey = record::record_key(self.keys, table, key);
        let records = self.tx.open_table(RECORDS).map_err(backend)?;
        let Some(guard) = records.get(rkey.as_slice()).map_err(backend)? else {
            return Ok(None);
        };
        Ok(Some(record::open(self.keys, table, key, guard.value())?))
    }

    pub fn put(&mut self, table: Table, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        let rkey = record::record_key(self.keys, table, key);
        let sealed = record::seal(self.keys, table, key, value)?;
        let mut records = self.tx.open_table(RECORDS).map_err(backend)?;
        records
            .insert(rkey.as_slice(), sealed.as_slice())
            .map_err(backend)?;
        Ok(())
    }

    /// Returns whether a record was removed.
    pub fn delete(&mut self, table: Table, key: &[u8]) -> Result<bool, StoreError> {
        let rkey = record::record_key(self.keys, table, key);
        let mut records = self.tx.open_table(RECORDS).map_err(backend)?;
        let removed = records.remove(rkey.as_slice()).map_err(backend)?;
        Ok(removed.is_some())
    }
}

/// An open profile database. Fields drop in order: the database closes
/// before the lock is released.
pub struct EncryptedStore {
    db: Database,
    keys: StoreKeys,
    _lock: ProfileLock,
}

impl std::fmt::Debug for EncryptedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncryptedStore { .. }")
    }
}

impl EncryptedStore {
    /// Creates a new profile database in `dir` (created if missing).
    pub fn create(
        dir: &Path,
        password: &[u8],
        params: KdfParams,
    ) -> Result<EncryptedStore, StoreError> {
        // Validate and derive before touching the disk: parameters that
        // `open` would reject must never produce a profile.
        if !params.within_limits() {
            return Err(StoreError::InvalidKdfParams);
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(backend)?;
        let master = derive_master_key(password, &salt, &params)?;
        fs::create_dir_all(dir)?;
        let lock = ProfileLock::acquire(dir)?;
        let path = dir.join(DB_FILE);
        if path.try_exists()? {
            return Err(StoreError::AlreadyExists);
        }
        let keys = StoreKeys::from_master(&master);
        drop(master);

        let db = Database::create(&path).map_err(open_error)?;
        // The check record lives in `meta` under a plaintext key, so its
        // absence is detectable without the password (unlike records in `r`).
        let sealed = record::seal(&keys, Table::Check, CHECK_KEY, CHECK_VALUE)?;
        debug_assert_eq!(sealed.len(), CHECK_SEALED_LEN);
        let mut kdf = Vec::with_capacity(12);
        kdf.extend_from_slice(&params.m_cost_kib.to_le_bytes());
        kdf.extend_from_slice(&params.t_cost.to_le_bytes());
        kdf.extend_from_slice(&params.p_cost.to_le_bytes());
        let tx = db.begin_write().map_err(backend)?;
        {
            let mut meta = tx.open_table(META).map_err(backend)?;
            meta.insert("format", FORMAT_VERSION.to_le_bytes().as_slice())
                .map_err(backend)?;
            meta.insert("salt", salt.as_slice()).map_err(backend)?;
            meta.insert("kdf", kdf.as_slice()).map_err(backend)?;
            meta.insert(CHECK_NAME, sealed.as_slice())
                .map_err(backend)?;
            // Create the records table so reads never hit a missing table.
            tx.open_table(RECORDS).map_err(backend)?;
        }
        tx.commit().map_err(backend)?;
        Ok(EncryptedStore {
            db,
            keys,
            _lock: lock,
        })
    }

    /// Opens an existing profile database.
    pub fn open(dir: &Path, password: &[u8]) -> Result<EncryptedStore, StoreError> {
        let path = dir.join(DB_FILE);
        if !path.try_exists()? {
            return Err(StoreError::NotFound);
        }
        let lock = ProfileLock::acquire(dir)?;
        let db = Database::open(&path).map_err(open_error)?;
        let (salt, params, check) = read_meta(&db)?;
        // The stored costs are unauthenticated: bound them before deriving.
        if !params.within_limits() {
            return Err(StoreError::Corrupted);
        }
        let master = derive_master_key(password, &salt, &params).map_err(|e| match e {
            // The costs passed `within_limits`: Argon2 refusing them means bad data.
            KdfError::InvalidParams => StoreError::Corrupted,
            KdfError::OutOfMemory => StoreError::from(e),
        })?;
        let keys = StoreKeys::from_master(&master);
        drop(master);

        match record::open(&keys, Table::Check, CHECK_KEY, &check) {
            Ok(v) if v.as_slice() == CHECK_VALUE => {}
            // Authenticated, so the password is right but the content is not.
            Ok(_) | Err(RecordError::BadPadding) => return Err(StoreError::Corrupted),
            Err(RecordError::Decrypt) => return Err(StoreError::WrongPassword),
            Err(e) => return Err(StoreError::Record(e)),
        }
        // Every read expects the records table: its absence is damage, reported now.
        {
            let tx = db.begin_read().map_err(transaction_error)?;
            tx.open_table(RECORDS).map_err(table_error)?;
        }
        Ok(EncryptedStore {
            db,
            keys,
            _lock: lock,
        })
    }

    pub fn put(&self, table: Table, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.write_batch(&[WriteOp::Put(table, key, value)])
    }

    pub fn get(&self, table: Table, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let rkey = record::record_key(&self.keys, table, key);
        let tx = self.db.begin_read().map_err(backend)?;
        let records = tx.open_table(RECORDS).map_err(backend)?;
        let Some(guard) = records.get(rkey.as_slice()).map_err(backend)? else {
            return Ok(None);
        };
        Ok(Some(record::open(&self.keys, table, key, guard.value())?))
    }

    /// Returns whether a record was removed.
    pub fn delete(&self, table: Table, key: &[u8]) -> Result<bool, StoreError> {
        let rkey = record::record_key(&self.keys, table, key);
        let tx = self.db.begin_write().map_err(backend)?;
        let existed = {
            let mut records = tx.open_table(RECORDS).map_err(backend)?;
            let removed = records.remove(rkey.as_slice()).map_err(backend)?;
            removed.is_some()
        };
        tx.commit().map_err(backend)?;
        Ok(existed)
    }

    /// Runs `f` in one write transaction: committed if `f` returns `Ok`, rolled back
    /// otherwise. Write transactions are serialized, so a read-modify-write here
    /// never loses a concurrent write.
    pub fn update<T, E: From<StoreError>>(
        &self,
        f: impl FnOnce(&mut StoreTxn<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let tx = self.db.begin_write().map_err(backend)?;
        let result = f(&mut StoreTxn {
            tx: &tx,
            keys: &self.keys,
        });
        match result {
            Ok(value) => {
                tx.commit().map_err(backend)?;
                Ok(value)
            }
            Err(e) => {
                // Nothing was committed; an abort failure changes nothing for the caller.
                let _ = tx.abort();
                Err(e)
            }
        }
    }

    /// Applies all operations in one transaction, in order.
    pub fn write_batch(&self, ops: &[WriteOp<'_>]) -> Result<(), StoreError> {
        // Seal everything first so a record error aborts before any write.
        let mut prepared = Vec::with_capacity(ops.len());
        for op in ops {
            match *op {
                WriteOp::Put(table, key, value) => {
                    let rkey = record::record_key(&self.keys, table, key);
                    let sealed = record::seal(&self.keys, table, key, value)?;
                    prepared.push((rkey, Some(sealed)));
                }
                WriteOp::Delete(table, key) => {
                    prepared.push((record::record_key(&self.keys, table, key), None));
                }
            }
        }
        let tx = self.db.begin_write().map_err(backend)?;
        {
            let mut records = tx.open_table(RECORDS).map_err(backend)?;
            for (rkey, sealed) in &prepared {
                match sealed {
                    Some(s) => {
                        records
                            .insert(rkey.as_slice(), s.as_slice())
                            .map_err(backend)?;
                    }
                    None => {
                        records.remove(rkey.as_slice()).map_err(backend)?;
                    }
                }
            }
        }
        tx.commit().map_err(backend)?;
        Ok(())
    }
}

/// Reads and strictly parses `meta`. Any damage is `Corrupted`.
fn read_meta(db: &Database) -> Result<([u8; 16], KdfParams, Vec<u8>), StoreError> {
    let tx = db.begin_read().map_err(transaction_error)?;
    let meta = tx.open_table(META).map_err(table_error)?;
    let fetch = |name: &str| -> Result<Vec<u8>, StoreError> {
        match meta.get(name).map_err(storage_error)? {
            Some(v) => Ok(v.value().to_vec()),
            None => Err(StoreError::Corrupted),
        }
    };
    let format: [u8; 2] = fetch("format")?
        .try_into()
        .map_err(|_| StoreError::Corrupted)?;
    let format = u16::from_le_bytes(format);
    if format != FORMAT_VERSION {
        return Err(StoreError::UnsupportedFormat(format));
    }
    let salt: [u8; 16] = fetch("salt")?
        .try_into()
        .map_err(|_| StoreError::Corrupted)?;
    let kdf: [u8; 12] = fetch("kdf")?
        .try_into()
        .map_err(|_| StoreError::Corrupted)?;
    let check = fetch(CHECK_NAME)?;
    if check.len() != CHECK_SEALED_LEN {
        return Err(StoreError::Corrupted);
    }
    let word = |i: usize| u32::from_le_bytes([kdf[i], kdf[i + 1], kdf[i + 2], kdf[i + 3]]);
    Ok((
        salt,
        KdfParams {
            m_cost_kib: word(0),
            t_cost: word(4),
            p_cost: word(8),
        },
        check,
    ))
}
