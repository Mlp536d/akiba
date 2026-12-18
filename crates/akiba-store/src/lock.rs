//! Single-instance lock: one running Akiba per profile directory.

use crate::store::StoreError;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

/// Exclusive lock on `dir/profile.lock`, released when dropped.
#[derive(Debug)]
pub struct ProfileLock {
    _file: File,
}

impl ProfileLock {
    /// Opens or creates `profile.lock` and takes an exclusive lock on it.
    pub fn acquire(dir: &Path) -> Result<ProfileLock, StoreError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("profile.lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(ProfileLock { _file: file }),
            Err(TryLockError::WouldBlock) => Err(StoreError::AlreadyOpen),
            Err(TryLockError::Error(e)) => Err(StoreError::Io(e)),
        }
    }
}
