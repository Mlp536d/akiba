//! Local profile: the identity secret and the nick, kept in the encrypted
//! store and unlocked with a password.

use std::fmt;
use std::path::Path;

use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::pow::{ProfileWork, WORK_BYTES};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::kdf::KdfParams;
use crate::record::{RecordError, Table};
use crate::store::{EncryptedStore, StoreError, WriteOp};

/// Minimum password length, counted in characters after NFC normalization.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// The password in NFC: the same password typed as composed or decomposed
/// characters (keyboard, input method, OS) gives the same key.
fn normalize(password: &str) -> Zeroizing<String> {
    // Reserved up front so growing the string leaves no unwiped copy behind
    // (NFC output can be longer than its input, at most 3 times).
    let mut out = Zeroizing::new(String::with_capacity(password.len() * 3));
    out.extend(password.nfc());
    out
}

/// Length of a password as [`MIN_PASSWORD_CHARS`] counts it.
pub fn password_chars(password: &str) -> usize {
    password.nfc().count()
}

fn check_length(password: &str) -> Result<(), ProfileError> {
    if password_chars(password) < MIN_PASSWORD_CHARS {
        return Err(ProfileError::PasswordTooShort);
    }
    Ok(())
}

const IDENTITY_KEY: &[u8] = b"self";
const NICK_KEY: &[u8] = b"nick";
/// The profile's proof of work (plan 5, decision 13).
const WORK_KEY: &[u8] = b"work";

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("password is too short")]
    PasswordTooShort,
    #[error(transparent)]
    Store(StoreError),
    #[error("profile data is missing or damaged")]
    Damaged,
}

impl From<StoreError> for ProfileError {
    /// Once the store is open the password is right: a record that fails
    /// authentication is damage, not a store error.
    fn from(e: StoreError) -> ProfileError {
        match e {
            StoreError::Record(RecordError::Decrypt | RecordError::BadPadding) => {
                ProfileError::Damaged
            }
            e => ProfileError::Store(e),
        }
    }
}

pub struct Profile {
    pub nick: Nick,
    pub identity: Identity,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("nick", &self.nick.as_str())
            .field("fingerprint", &self.identity.public().fingerprint())
            .finish()
    }
}

impl Profile {
    /// Creates a new profile with a fresh identity.
    pub fn create(
        dir: &Path,
        nick: Nick,
        password: &str,
        params: KdfParams,
    ) -> Result<(EncryptedStore, Profile), ProfileError> {
        let password = normalize(password);
        check_length(&password)?;
        let identity = Identity::generate();
        let secret = identity.secret_bytes();
        // Identity and nick are written with the profile itself: no profile
        // without an identity can exist on disk.
        let store = EncryptedStore::create_with(
            dir,
            password.as_bytes(),
            params,
            &[
                WriteOp::Put(Table::Identity, IDENTITY_KEY, secret.as_slice()),
                WriteOp::Put(Table::Profile, NICK_KEY, nick.as_str().as_bytes()),
            ],
        )?;
        Ok((store, Profile { nick, identity }))
    }

    /// Opens an existing profile.
    pub fn unlock(dir: &Path, password: &str) -> Result<(EncryptedStore, Profile), ProfileError> {
        let store = EncryptedStore::open(dir, normalize(password).as_bytes())?;
        let raw = store
            .get(Table::Identity, IDENTITY_KEY)?
            .ok_or(ProfileError::Damaged)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        if raw.len() != secret.len() {
            return Err(ProfileError::Damaged);
        }
        secret.copy_from_slice(&raw);
        let identity = Identity::from_secret_bytes(&secret);
        let nick_raw = store
            .get(Table::Profile, NICK_KEY)?
            .ok_or(ProfileError::Damaged)?;
        let nick = std::str::from_utf8(&nick_raw)
            .ok()
            // Plan 2 allowed some names that are refused now.
            .and_then(|s| Nick::from_saved(s).ok())
            .ok_or(ProfileError::Damaged)?;
        Ok((store, Profile { nick, identity }))
    }

    /// Changes the password, keeping the current Argon2id costs. Records are not
    /// resealed (see [`EncryptedStore::change_password`]).
    pub fn change_password(
        &self,
        store: &EncryptedStore,
        old: &str,
        new: &str,
    ) -> Result<(), ProfileError> {
        let new = normalize(new);
        check_length(&new)?;
        let params = store.kdf_params()?;
        store.change_password(normalize(old).as_bytes(), new.as_bytes(), params)?;
        Ok(())
    }

    /// The sealed proof of work of `me`. `None` when there is none, or when it
    /// no longer proves the profile's effort for `me` (an effort raised since):
    /// it is computed again. A record that does not open is damage.
    pub fn load_work(
        store: &EncryptedStore,
        me: &PublicIdentity,
    ) -> Result<Option<ProfileWork>, ProfileError> {
        let Some(raw) = store.get(Table::Profile, WORK_KEY)? else {
            return Ok(None);
        };
        let Ok(bytes) = <&[u8; WORK_BYTES]>::try_from(raw.as_slice()) else {
            return Ok(None);
        };
        let work = ProfileWork::from_bytes(bytes);
        Ok(work.verify(me).then_some(work))
    }

    /// Seals the proof of work, in place of any earlier one.
    pub fn save_work(store: &EncryptedStore, work: &ProfileWork) -> Result<(), ProfileError> {
        store.put(Table::Profile, WORK_KEY, &work.to_bytes())?;
        Ok(())
    }

    /// Changes the nick and persists it.
    pub fn set_nick(&mut self, store: &EncryptedStore, nick: Nick) -> Result<(), ProfileError> {
        store.put(Table::Profile, NICK_KEY, nick.as_str().as_bytes())?;
        self.nick = nick;
        Ok(())
    }
}
