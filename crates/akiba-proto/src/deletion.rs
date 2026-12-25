//! Signed deletion of a permanent message, for everyone.
//!
//! A deletion only proves who asked for it. Whether `by` may delete the target (its
//! author, or the owner or a moderator of the room) is checked by the caller.

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::identity::{Identity, PublicIdentity};
use crate::message::{MessageKey, RoomId, Timestamp, sig_bytes};
use crate::wire::WireError;

const DELETION_DOMAIN: &[u8] = b"akiba/delete/v1";

/// Largest accepted encoded deletion, in bytes. A deletion takes about 190.
pub const MAX_DELETION_BYTES: usize = 256;

/// Versions of deletions this build reads: they appeared with version 2.
const DELETION_VERSIONS: std::ops::RangeInclusive<u16> = 2..=PROTOCOL_VERSION;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum DeletionError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("bad signature")]
    BadSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDeletion {
    pub version: u16,
    pub room: RoomId,
    pub target: MessageKey,
    pub by: PublicIdentity,
    pub at: Timestamp,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl SignedDeletion {
    pub fn sign(by: &Identity, room: RoomId, target: MessageKey, at: Timestamp) -> SignedDeletion {
        let mut deletion = SignedDeletion {
            version: PROTOCOL_VERSION,
            room,
            target,
            by: by.public(),
            at,
            signature: [0u8; 64],
        };
        deletion.signature = by.sign(DELETION_DOMAIN, &deletion.signing_bytes());
        deletion
    }

    /// Postcard of every field but the signature.
    fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(
            self.version,
            self.room,
            self.target,
            self.by.to_bytes(),
            self.at,
        ))
        .expect("tuple encoding cannot fail")
    }

    /// Checks the version, then the signature of `by`.
    pub fn verify(&self) -> Result<(), DeletionError> {
        if !DELETION_VERSIONS.contains(&self.version) {
            return Err(DeletionError::UnsupportedVersion(self.version));
        }
        self.by
            .verify(DELETION_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| DeletionError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("deletion encoding cannot fail")
    }

    /// Strict parse: bounded size, known version read first, no trailing bytes.
    /// Does not check the signature: see [`SignedDeletion::verify`].
    pub fn decode(bytes: &[u8]) -> Result<SignedDeletion, WireError> {
        if bytes.len() > MAX_DELETION_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = crate::wire::peek_version(bytes)?;
        if !DELETION_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (deletion, rest) =
            postcard::take_from_bytes::<SignedDeletion>(bytes).map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(deletion)
    }
}
