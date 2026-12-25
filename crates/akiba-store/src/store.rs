//! Encrypted redb store: every value is sealed and every key is a keyed hash.

use crate::kdf::{KdfError, KdfParams, MasterKey, StoreKeys, argon2id_32};
use crate::lock::ProfileLock;
use crate::record::{self, RecordError, Table};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use redb::{
    CompactionMode, Database, DatabaseError, ReadableDatabase, ReadableTable, StorageError,
    TableDefinition, TableError, TransactionError, WriteTransaction,
};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use zeroize::Zeroizing;

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const RECORDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("r");

/// Format 2: records are sealed under a random data key, itself wrapped under the
/// key derived from the password (`meta` row `wrap`).
const FORMAT_VERSION: u16 = 2;
const WRAP_NAME: &str = "wrap";
/// Wrapped data key: nonce (24) + encrypted key (32) + tag (16).
const WRAP_LEN: usize = 72;
const WRAP_AD_PREFIX: &[u8] = b"akiba/store/v2/wrap";
const CHECK_NAME: &str = "check";
const CHECK_KEY: &[u8] = b"check";
const CHECK_VALUE: &[u8] = b"akiba-check-v1";
/// Sealed check record length: nonce (24) + 256-byte bucket + tag (16).
const CHECK_SEALED_LEN: usize = 296;
/// Present in `meta` when a compaction is asked for the next opening.
const COMPACT_NAME: &str = "compact";
const DB_FILE: &str = "profile.redb";
/// A new profile is written here, then renamed: a crash never leaves a half-made
/// `profile.redb`. A leftover is deleted by the next `create`.
const PARTIAL_FILE: &str = "profile.redb.partial";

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

fn rng_error() -> StoreError {
    StoreError::Record(RecordError::Rng)
}

fn kdf_bytes(params: &KdfParams) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    out[4..8].copy_from_slice(&params.t_cost.to_le_bytes());
    out[8..].copy_from_slice(&params.p_cost.to_le_bytes());
    out
}

/// The wrap is bound to the salt and the costs: lowering the stored costs makes
/// the password look wrong instead of opening the profile with a weaker key.
fn wrap_ad(salt: &[u8; 16], kdf: &[u8; 12]) -> Vec<u8> {
    [WRAP_AD_PREFIX, salt, kdf].concat()
}

fn wrap_data_key(
    wrap_key: &[u8; 32],
    data_key: &[u8; 32],
    salt: &[u8; 16],
    kdf: &[u8; 12],
) -> Result<[u8; WRAP_LEN], StoreError> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| rng_error())?;
    let ciphertext = XChaCha20Poly1305::new(wrap_key.into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: data_key,
                aad: &wrap_ad(salt, kdf),
            },
        )
        .map_err(|_| StoreError::Backend("data key wrapping failed".into()))?;
    let mut out = [0u8; WRAP_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ciphertext);
    Ok(out)
}

/// `None` when the key does not open the wrap: wrong password, or tampered
/// salt, costs or wrap.
fn unwrap_data_key(
    wrap_key: &[u8; 32],
    wrap: &[u8; WRAP_LEN],
    salt: &[u8; 16],
    kdf: &[u8; 12],
) -> Option<Zeroizing<[u8; 32]>> {
    let (nonce, ciphertext) = wrap.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().ok()?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(wrap_key.into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &wrap_ad(salt, kdf),
                },
            )
            .ok()?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(plain.get(..32)?);
    (plain.len() == 32).then_some(key)
}

/// Key from the stored costs, which passed `within_limits`: Argon2 refusing them
/// means bad data; a lack of memory stays an I/O condition.
fn derive_stored(
    password: &[u8],
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    argon2id_32(password, salt, params).map_err(|e| match e {
        KdfError::InvalidParams => StoreError::Corrupted,
        KdfError::OutOfMemory => StoreError::from(e),
    })
}

/// Profile directory readable by its owner only (Unix), created or reset.
fn make_private(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Writes a whole new database at `path`. The file is closed on return.
fn write_new_database(
    path: &Path,
    keys: &StoreKeys,
    salt: &[u8; 16],
    kdf: &[u8; 12],
    wrap: &[u8; WRAP_LEN],
    initial: &[WriteOp<'_>],
) -> Result<(), StoreError> {
    // The check record lives in `meta` under a plaintext key, so its absence is
    // detectable without the password (unlike records in `r`).
    let check = record::seal(keys, Table::Check, CHECK_KEY, CHECK_VALUE)?;
    debug_assert_eq!(check.len(), CHECK_SEALED_LEN);
    let db = Database::create(path).map_err(open_error)?;
    let tx = db.begin_write().map_err(backend)?;
    {
        let mut meta = tx.open_table(META).map_err(backend)?;
        meta.insert("format", FORMAT_VERSION.to_le_bytes().as_slice())
            .map_err(backend)?;
        meta.insert("salt", salt.as_slice()).map_err(backend)?;
        meta.insert("kdf", kdf.as_slice()).map_err(backend)?;
        meta.insert(WRAP_NAME, wrap.as_slice()).map_err(backend)?;
        meta.insert(CHECK_NAME, check.as_slice()).map_err(backend)?;
        // Create the records table so reads never hit a missing table.
        tx.open_table(RECORDS).map_err(backend)?;
    }
    let mut txn = StoreTxn { tx: &tx, keys };
    for op in initial {
        match *op {
            WriteOp::Put(table, key, value) => txn.put(table, key, value)?,
            WriteOp::Delete(table, key) => {
                txn.delete(table, key)?;
            }
        }
    }
    tx.commit().map_err(backend)?;
    Ok(())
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
        Self::create_with(dir, password, params, &[])
    }

    /// Creates a new profile database holding `initial` records. Everything is
    /// written to `profile.redb.partial`, renamed to `profile.redb` only once
    /// complete; on failure the partial file is deleted.
    pub fn create_with(
        dir: &Path,
        password: &[u8],
        params: KdfParams,
        initial: &[WriteOp<'_>],
    ) -> Result<EncryptedStore, StoreError> {
        // Validate and derive before touching the disk: parameters that
        // `open` would reject must never produce a profile.
        if !params.within_limits() {
            return Err(StoreError::InvalidKdfParams);
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| rng_error())?;
        let kdf = kdf_bytes(&params);
        let wrap_key = argon2id_32(password, &salt, &params)?;
        let mut data_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(data_key.as_mut()).map_err(|_| rng_error())?;
        let wrap = wrap_data_key(&wrap_key, &data_key, &salt, &kdf)?;
        drop(wrap_key);
        let keys = StoreKeys::from_master(&MasterKey::from_bytes(&data_key));
        drop(data_key);

        fs::create_dir_all(dir)?;
        make_private(dir)?;
        let lock = ProfileLock::acquire(dir)?;
        let path = dir.join(DB_FILE);
        if path.try_exists()? {
            return Err(StoreError::AlreadyExists);
        }
        let partial = dir.join(PARTIAL_FILE);
        if partial.try_exists()? {
            fs::remove_file(&partial)?;
        }
        let written = write_new_database(&partial, &keys, &salt, &kdf, &wrap, initial)
            .and_then(|()| fs::rename(&partial, &path).map_err(StoreError::from));
        if let Err(e) = written {
            // Best effort: the error that matters is the one being returned.
            let _ = fs::remove_file(&partial);
            return Err(e);
        }
        let db = Database::open(&path).map_err(open_error)?;
        Ok(EncryptedStore {
            db,
            keys,
            _lock: lock,
        })
    }

    /// Whether `dir` holds a store, readable or not.
    pub fn exists(dir: &Path) -> Result<bool, StoreError> {
        Ok(dir.join(DB_FILE).try_exists()?)
    }

    /// Opens an existing profile database.
    pub fn open(dir: &Path, password: &[u8]) -> Result<EncryptedStore, StoreError> {
        let path = dir.join(DB_FILE);
        if !path.try_exists()? {
            return Err(StoreError::NotFound);
        }
        make_private(dir)?;
        let lock = ProfileLock::acquire(dir)?;
        let mut db = Database::open(&path).map_err(open_error)?;
        let meta = read_meta(&db)?;
        // The stored costs are unauthenticated until the wrap opens: bound them
        // before deriving.
        if !meta.params.within_limits() {
            return Err(StoreError::Corrupted);
        }
        let wrap_key = derive_stored(password, &meta.salt, &meta.params)?;
        let data_key = unwrap_data_key(&wrap_key, &meta.wrap, &meta.salt, &meta.kdf)
            .ok_or(StoreError::WrongPassword)?;
        drop(wrap_key);
        let keys = StoreKeys::from_master(&MasterKey::from_bytes(&data_key));
        drop(data_key);

        // The wrap authenticated the password: a check record that does not open
        // is damage.
        match record::open(&keys, Table::Check, CHECK_KEY, &meta.check) {
            Ok(v) if v.as_slice() == CHECK_VALUE => {}
            Ok(_) | Err(RecordError::BadPadding | RecordError::Decrypt) => {
                return Err(StoreError::Corrupted);
            }
            Err(e) => return Err(StoreError::Record(e)),
        }
        // Every read expects the records table: its absence is damage, reported now.
        {
            let tx = db.begin_read().map_err(transaction_error)?;
            tx.open_table(RECORDS).map_err(table_error)?;
        }
        // Before any record is read: nothing else holds a transaction yet.
        if compaction_requested(&db)? {
            compact(&mut db);
        }
        Ok(EncryptedStore {
            db,
            keys,
            _lock: lock,
        })
    }

    /// Asks for the file to be compacted at the next opening, so the space of erased
    /// records goes back to the system. Done by `open`, before any read.
    pub fn request_compaction(&self) -> Result<(), StoreError> {
        let tx = self.db.begin_write().map_err(backend)?;
        {
            let mut meta = tx.open_table(META).map_err(backend)?;
            meta.insert(COMPACT_NAME, [1u8].as_slice())
                .map_err(backend)?;
        }
        tx.commit().map_err(backend)?;
        Ok(())
    }

    /// Whether a compaction is waiting for the next opening.
    pub fn compaction_pending(&self) -> Result<bool, StoreError> {
        compaction_requested(&self.db)
    }

    /// Argon2id costs the profile is currently wrapped with.
    pub fn kdf_params(&self) -> Result<KdfParams, StoreError> {
        Ok(read_meta(&self.db)?.params)
    }

    /// Wraps the data key under a new password (and new costs, with a new salt).
    /// Records are not resealed: only `salt`, `kdf` and `wrap` change.
    pub fn change_password(
        &self,
        old: &[u8],
        new: &[u8],
        params: KdfParams,
    ) -> Result<(), StoreError> {
        if !params.within_limits() {
            return Err(StoreError::InvalidKdfParams);
        }
        let meta = read_meta(&self.db)?;
        let old_key = derive_stored(old, &meta.salt, &meta.params)?;
        let data_key = unwrap_data_key(&old_key, &meta.wrap, &meta.salt, &meta.kdf)
            .ok_or(StoreError::WrongPassword)?;
        drop(old_key);
        // The data key must be the one this store uses: the check record proves it.
        let keys = StoreKeys::from_master(&MasterKey::from_bytes(&data_key));
        match record::open(&keys, Table::Check, CHECK_KEY, &meta.check) {
            Ok(v) if v.as_slice() == CHECK_VALUE => {}
            _ => return Err(StoreError::Corrupted),
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| rng_error())?;
        let kdf = kdf_bytes(&params);
        let new_key = argon2id_32(new, &salt, &params)?;
        let wrap = wrap_data_key(&new_key, &data_key, &salt, &kdf)?;
        let tx = self.db.begin_write().map_err(backend)?;
        {
            let mut meta = tx.open_table(META).map_err(backend)?;
            meta.insert("salt", salt.as_slice()).map_err(backend)?;
            meta.insert("kdf", kdf.as_slice()).map_err(backend)?;
            meta.insert(WRAP_NAME, wrap.as_slice()).map_err(backend)?;
        }
        tx.commit().map_err(backend)?;
        Ok(())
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

fn compaction_requested(db: &Database) -> Result<bool, StoreError> {
    let tx = db.begin_read().map_err(transaction_error)?;
    let meta = tx.open_table(META).map_err(table_error)?;
    Ok(meta.get(COMPACT_NAME).map_err(storage_error)?.is_some())
}

/// Compacts, then clears the request. A failure is ignored: the request stays and
/// the next opening tries again. redb keeps the file consistent either way.
fn compact(db: &mut Database) {
    if db.compact(CompactionMode::Maximum).is_err() {
        return;
    }
    let cleared = db.begin_write().map_err(backend).and_then(|tx| {
        {
            let mut meta = tx.open_table(META).map_err(backend)?;
            meta.remove(COMPACT_NAME).map_err(backend)?;
        }
        tx.commit().map_err(backend)
    });
    // Not cleared: compacted again next time, which is harmless.
    let _ = cleared;
}

struct Meta {
    salt: [u8; 16],
    params: KdfParams,
    kdf: [u8; 12],
    wrap: [u8; WRAP_LEN],
    check: Vec<u8>,
}

/// Reads and strictly parses `meta`. Any damage is `Corrupted`.
fn read_meta(db: &Database) -> Result<Meta, StoreError> {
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
    let wrap: [u8; WRAP_LEN] = fetch(WRAP_NAME)?
        .try_into()
        .map_err(|_| StoreError::Corrupted)?;
    let check = fetch(CHECK_NAME)?;
    if check.len() != CHECK_SEALED_LEN {
        return Err(StoreError::Corrupted);
    }
    let word = |i: usize| u32::from_le_bytes([kdf[i], kdf[i + 1], kdf[i + 2], kdf[i + 3]]);
    Ok(Meta {
        salt,
        params: KdfParams {
            m_cost_kib: word(0),
            t_cost: word(4),
            p_cost: word(8),
        },
        kdf,
        wrap,
        check,
    })
}
