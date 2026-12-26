//! Signed certificate of a room commit, and what a newcomer receives.
//!
//! Each commit of a private room comes with a [`CommitCert`] signed by its
//! committer: the epoch it was made in, the hash of the commit before it, its
//! own hash, the hash of the group context and the digest of the room state
//! after it, and the committer's rank in that epoch; for a departure committed
//! by another member, the leaver's [`LeaveNote`]. The certs chain by
//! `parent`, so two halves of a split room can tell where they parted and which
//! branch to keep (`akiba_mls::branch`). A cert only proves who signed what:
//! that it matches its commit is checked by whoever opens the commit.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::PROTOCOL_VERSION;
use crate::identity::{Identity, PublicIdentity};
use crate::message::{RoomId, sig_bytes};
use crate::room::{Authority, MAX_MODERATORS, Rank, RoomState};
use crate::wire::{WireError, peek_version};

const CERT_DOMAIN: &[u8] = b"akiba/room/commit/v1";
const GENESIS_DOMAIN: &[u8] = b"akiba/room/genesis/v1";
const STATE_DOMAIN: &[u8] = b"akiba/room/state/v1";
const LEAVE_DOMAIN: &[u8] = b"akiba/room/leave/v1";

/// Largest accepted encoded cert, in bytes. A cert takes about 340 at most.
pub const MAX_CERT_BYTES: usize = 400;

/// Certs a newcomer receives: the last ones of the chain.
pub const JOIN_CERTS: usize = 256;

/// Largest accepted Welcome in a [`JoinInfo`]: 512 KiB, the bound of a commit.
pub const MAX_WELCOME_BYTES: usize = 512 * 1024;

/// Largest accepted encoded [`JoinInfo`]: the Welcome, the certs and one
/// authority per cert at most.
pub const MAX_JOIN_INFO_BYTES: usize = MAX_WELCOME_BYTES
    + JOIN_CERTS * MAX_CERT_BYTES
    + (JOIN_CERTS + 1) * (16 + 33 + 1 + MAX_MODERATORS * 32)
    + 16;

/// Versions of certs and join infos this build reads: they appeared with version 2.
const CHAIN_VERSIONS: std::ops::RangeInclusive<u16> = 2..=PROTOCOL_VERSION;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum CertError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("bad signature")]
    BadSignature,
}

/// SHA-256("akiba/room/state/v1" || state encoded in `version`): what a cert
/// of `version` says the room state is after its commit. A new cert uses
/// [`PROTOCOL_VERSION`]; one received or kept is checked by
/// [`CommitCert::names_state`], under its own version.
/// It does not check that `version` can carry `state`: before version 4, what
/// the version lacks is left out of the digest.
pub fn state_digest(version: u16, state: &RoomState) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(STATE_DOMAIN);
    hasher.update(state.encode_in(version));
    hasher.finalize().into()
}

/// A member's signed wish to leave a room in an epoch. Another member commits
/// the departure, and its cert carries this note: whoever checks the branch
/// later, without the commit, knows the leaver asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveNote(#[serde(with = "sig_bytes")] pub [u8; 64]);

impl LeaveNote {
    pub fn sign(by: &Identity, room: RoomId, epoch: u64) -> LeaveNote {
        LeaveNote(by.sign(
            LEAVE_DOMAIN,
            &Self::signing_bytes(PROTOCOL_VERSION, room, epoch, &by.public()),
        ))
    }

    /// Signed by `who`, to leave `room` in `epoch`, under any version a cert
    /// may have: a cert kept from an earlier version is still replayed.
    pub fn verify(&self, who: &PublicIdentity, room: RoomId, epoch: u64) -> bool {
        CHAIN_VERSIONS.rev().any(|version| {
            who.verify(
                LEAVE_DOMAIN,
                &Self::signing_bytes(version, room, epoch, who),
                &self.0,
            )
            .is_ok()
        })
    }

    fn signing_bytes(version: u16, room: RoomId, epoch: u64, who: &PublicIdentity) -> Vec<u8> {
        postcard::to_allocvec(&(version, room, epoch, who.to_bytes()))
            .expect("tuple encoding cannot fail")
    }
}

/// What a [`CommitCert`] says about its commit, before it is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertFields {
    pub room: RoomId,
    pub epoch: u64,
    pub parent: [u8; 32],
    pub hash: [u8; 32],
    pub context: [u8; 32],
    pub state: [u8; 32],
    pub rank: Rank,
    pub external: bool,
    pub leave: Option<LeaveNote>,
}

/// The signed certificate of one commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitCert {
    pub version: u16,
    pub room: RoomId,
    /// The epoch the commit was made in: it moves the group to `epoch + 1`.
    pub epoch: u64,
    /// Hash of the commit before it, [`CommitCert::genesis`] for the first one.
    pub parent: [u8; 32],
    /// SHA-256 of the commit's bytes.
    pub hash: [u8; 32],
    /// SHA-256 of the group context after the commit.
    pub context: [u8; 32],
    /// [`state_digest`] of the room state after the commit.
    pub state: [u8; 32],
    pub committer: PublicIdentity,
    /// The committer's rank in `epoch`, by the authority of that epoch: what
    /// the commit window ranked it by. `Member` for an external commit.
    pub rank: Rank,
    /// A member coming back by an external commit.
    pub external: bool,
    /// The leaver's note, for a departure; `None` for any other commit.
    pub leave: Option<LeaveNote>,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl CommitCert {
    /// The parent of a room's first commit: SHA-256("akiba/room/genesis/v1" || room).
    pub fn genesis(room: RoomId) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(GENESIS_DOMAIN);
        hasher.update(room.0);
        hasher.finalize().into()
    }

    pub fn sign(by: &Identity, fields: CertFields) -> CommitCert {
        Self::signed_in(PROTOCOL_VERSION, by, fields)
    }

    /// A cert as `version` signed it: one kept from an earlier version, for
    /// tests. Its `state` must be [`state_digest`] in that version.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn sign_as(version: u16, by: &Identity, fields: CertFields) -> CommitCert {
        Self::signed_in(version, by, fields)
    }

    fn signed_in(version: u16, by: &Identity, fields: CertFields) -> CommitCert {
        let mut cert = CommitCert {
            version,
            room: fields.room,
            epoch: fields.epoch,
            parent: fields.parent,
            hash: fields.hash,
            context: fields.context,
            state: fields.state,
            committer: by.public(),
            rank: fields.rank,
            external: fields.external,
            leave: fields.leave,
            signature: [0u8; 64],
        };
        cert.signature = by.sign(CERT_DOMAIN, &cert.signing_bytes());
        cert
    }

    /// Whether this cert says `state` is the room's after its commit: its
    /// digest taken under the version signed with the cert, one this build
    /// reads. A cert kept from an earlier version stays checkable.
    /// A state its version cannot carry is named by no cert of that version.
    pub fn names_state(&self, state: &RoomState) -> bool {
        CHAIN_VERSIONS.contains(&self.version)
            && state.fits(self.version)
            && self.state == state_digest(self.version, state)
    }

    /// Postcard of every field but the signature.
    fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(
            self.version,
            self.room,
            self.epoch,
            self.parent,
            self.hash,
            self.context,
            self.state,
            self.committer.to_bytes(),
            self.rank,
            self.external,
            self.leave,
        ))
        .expect("tuple encoding cannot fail")
    }

    /// Checks the version, then the signature of the committer.
    pub fn verify(&self) -> Result<(), CertError> {
        if !CHAIN_VERSIONS.contains(&self.version) {
            return Err(CertError::UnsupportedVersion(self.version));
        }
        self.committer
            .verify(CERT_DOMAIN, &self.signing_bytes(), &self.signature)
            .map_err(|_| CertError::BadSignature)
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("cert encoding cannot fail")
    }

    /// Strict parse: bounded size, known version read first, no trailing bytes.
    /// Does not check the signature: see [`CommitCert::verify`].
    pub fn decode(bytes: &[u8]) -> Result<CommitCert, WireError> {
        if bytes.len() > MAX_CERT_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !CHAIN_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let (cert, rest) =
            postcard::take_from_bytes::<CommitCert>(bytes).map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        if !cert.is_bounded() {
            return Err(WireError::Malformed);
        }
        Ok(cert)
    }

    /// A moderator's place within [`MAX_MODERATORS`]; an external commit ranked
    /// as a plain member, with no departure.
    pub(crate) fn is_bounded(&self) -> bool {
        let place = match self.rank {
            Rank::Moderator(i) => i < MAX_MODERATORS,
            Rank::Owner | Rank::Member => true,
        };
        place && (!self.external || (self.rank == Rank::Member && self.leave.is_none()))
    }
}

/// What a newcomer receives from whoever adds it: the Welcome, the last
/// [`JOIN_CERTS`] certs of the chain at most, and the authority in effect
/// from each listed epoch on (the first one at or before the first cert).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinInfo {
    pub welcome: Vec<u8>,
    pub certs: Vec<CommitCert>,
    pub authorities: Vec<(u64, Authority)>,
}

impl JoinInfo {
    /// Version, then the join info.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(&(PROTOCOL_VERSION, self)).expect("join info encoding cannot fail")
    }

    /// Strict parse: bounded size, known version read first, no trailing
    /// bytes, bounded lists, at least one cert and one authority. Signatures
    /// and links are checked when the chain is built from it.
    pub fn decode(bytes: &[u8]) -> Result<JoinInfo, WireError> {
        if bytes.len() > MAX_JOIN_INFO_BYTES {
            return Err(WireError::TooLarge);
        }
        let version = peek_version(bytes)?;
        if !CHAIN_VERSIONS.contains(&version) {
            return Err(WireError::UnsupportedVersion(version));
        }
        let ((_, info), rest) = postcard::take_from_bytes::<(u16, JoinInfo)>(bytes)
            .map_err(|_| WireError::Malformed)?;
        if !rest.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        let bounded = info.welcome.len() <= MAX_WELCOME_BYTES
            && (1..=JOIN_CERTS).contains(&info.certs.len())
            && (1..=JOIN_CERTS + 1).contains(&info.authorities.len())
            && info
                .authorities
                .iter()
                .all(|(_, a)| a.moderators.len() <= MAX_MODERATORS)
            && info.certs.iter().all(CommitCert::is_bounded);
        if !bounded {
            return Err(WireError::Malformed);
        }
        Ok(info)
    }
}
