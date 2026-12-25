//! MLS groups for Akiba: the X-Wing provider, the adapter that signs with the
//! profile identity, sealed group storage, a panic guard, the checks on
//! everything received, the conversation group ([`dm::DmGroup`]), the group
//! of a private room ([`room::RoomGroup`]) and the chain of its commits
//! ([`branch::Chain`]).
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod branch;
pub mod card;
pub mod checks;
pub mod dm;
pub mod epoch;
mod guard;
pub mod hpke;
mod provider;
pub mod room;
pub mod room_checks;
pub mod room_epoch;
mod signer;

use std::fmt;

use akiba_store::record::RecordError;
use akiba_store::store::StoreError;
use checks::Refusal;
use openmls::prelude::Ciphersuite;

pub use guard::guard;
pub use openmls_libcrux_crypto::Provider;
pub use provider::{load_group, restore, save_group, snapshot};
pub use signer::{IdentitySigner, credential};

/// X-Wing (X25519 + ML-KEM-768) | ChaCha20-Poly1305 | SHA-256 | Ed25519 (0x004D).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

/// Size of an X-Wing public key: ML-KEM-768 (1184) + X25519 (32).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

#[derive(Debug, thiserror::Error)]
pub enum MlsError {
    /// OpenMLS refused an operation. Holds only the error's name, never its
    /// content (which can carry group data).
    #[error("OpenMLS error: {0}")]
    OpenMls(String),
    #[error(transparent)]
    Store(StoreError),
    /// A saved group that does not decode or does not authenticate.
    #[error("saved MLS state is damaged")]
    Damaged,
    /// OpenMLS panicked (caught by [`guard`]) or the crypto provider failed.
    #[error("internal MLS error")]
    Internal,
    /// The group's state can no longer be trusted: it must be recreated.
    #[error("MLS group is broken")]
    Broken,
    /// Received data that the checks refuse ([`checks`]).
    #[error("refused: {0}")]
    Refused(Refusal),
    /// Bytes that are not the MLS message expected here.
    #[error("malformed MLS message")]
    Malformed,
    /// A handshake message or commit of another epoch (a late copy) or group.
    #[error("MLS message of another epoch")]
    WrongEpoch,
    /// The peer changed epoch first: the message can be opened again once this
    /// side has followed. The epoch is only claimed by the message.
    #[error("message of a later epoch")]
    EarlyEpoch,
    /// No own commit is pending.
    #[error("no pending commit")]
    NoPendingCommit,
    /// An own commit is already pending: one per epoch.
    #[error("a commit is already pending")]
    PendingCommit,
}

impl From<Refusal> for MlsError {
    fn from(refusal: Refusal) -> MlsError {
        MlsError::Refused(refusal)
    }
}

impl MlsError {
    /// `OpenMls` with only the name of `error`: the first identifier of its
    /// `Debug` form. Formatting stops there, so the rest is never built.
    pub fn openmls(error: &impl fmt::Debug) -> MlsError {
        let mut name = NameOnly(String::new());
        let _ = fmt::write(&mut name, format_args!("{error:?}"));
        MlsError::OpenMls(name.0)
    }
}

struct NameOnly(String);

impl fmt::Write for NameOnly {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if !(c.is_alphanumeric() || c == '_') {
                return Err(fmt::Error);
            }
            self.0.push(c);
        }
        Ok(())
    }
}

impl From<StoreError> for MlsError {
    /// Once the store is open the password is right: a record that fails
    /// authentication is damage, not a store error.
    fn from(e: StoreError) -> MlsError {
        match e {
            StoreError::Record(RecordError::Decrypt | RecordError::BadPadding) => MlsError::Damaged,
            e => MlsError::Store(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    #[allow(dead_code)]
    enum Sample {
        LeafNodeMismatch { secret: Vec<u8> },
        Plain,
    }

    #[test]
    fn openmls_error_keeps_only_the_name() {
        let e = MlsError::openmls(&Sample::LeafNodeMismatch {
            secret: vec![42, 43],
        });
        assert!(matches!(&e, MlsError::OpenMls(n) if n == "LeafNodeMismatch"));
        assert!(matches!(MlsError::openmls(&Sample::Plain), MlsError::OpenMls(n) if n == "Plain"));
    }
}
