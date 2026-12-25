//! A link between two members of a private room, without I/O. The caller carries
//! frames and closes the connection on any error.
//!
//! ```text
//! caller                                  member called
//! Hello(nonce, identity, X-Wing key)  ->
//!                                     <-  Offer(nonce, identity, sealed secret)
//! sealed: Proof                       ->
//!                                     <-  sealed: Proof
//! ```
//!
//! Each link has its own secret, so what it carries (certs, group state,
//! history) does not depend on the room's MLS epoch: a member who is behind
//! still reads it. A proof signs the two openings and the address of the service
//! that was called, which is that member's service for this room alone. The
//! member called answers everyone alike until the proof, and only then looks up
//! what the caller may receive.

use std::fmt;

use akiba_mls::{MlsError, hpke};
use akiba_proto::SESSION_VERSIONS;
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::room_link::{
    Parts, RoomBody, RoomOpening, decode_opening, decode_proof, encode_opening, encode_proof,
};
use akiba_proto::wire::WireError;
use akiba_tor::OnionAddress;
use sha2::{Digest, Sha256};

use crate::framing::{FrameCryptoError, FrameKeys, FrameOpener, FrameSealer};
use crate::random;
use crate::session::CloseReason;

const PROOF_DOMAIN: &[u8] = b"akiba/room/link/v1";
const CALLER_TO_CALLED: &[u8] = b"akiba/room/link/v1/c2s";
const CALLED_TO_CALLER: &[u8] = b"akiba/room/link/v1/s2c";
const CLIENT: u8 = 0;
const SERVER: u8 = 1;

/// What the other side of a link may receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Member,
    /// Removed or gone in `epoch`: only the commit that says so.
    Departed {
        epoch: u64,
    },
    /// Not of this room: told apart from a bad proof by nobody.
    Refused,
}

/// An authenticated link: its peer, and its keys.
pub struct RoomLink {
    pub peer: PublicIdentity,
    /// What `peer` may receive. The side that called a member sees it as
    /// [`Access::Member`].
    pub access: Access,
    sealer: FrameSealer,
    opener: FrameOpener,
    parts: Parts,
}

impl RoomLink {
    fn new(peer: PublicIdentity, access: Access, keys: FrameKeys) -> RoomLink {
        let (sealer, opener) = keys.split();
        RoomLink {
            peer,
            access,
            sealer,
            opener,
            parts: Parts::default(),
        }
    }

    /// The frames that carry `body`, to write in this order with nothing between
    /// them. A body over its bounds gives an error and seals nothing.
    pub fn seal(&mut self, body: &RoomBody) -> Result<Vec<Vec<u8>>, FrameCryptoError> {
        Parts::split(body)?
            .iter()
            .map(|plaintext| self.sealer.seal_bytes(plaintext))
            .collect()
    }

    /// Takes the next frame of the other side; the body once it is whole. After
    /// an error the connection must be closed.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<RoomBody>, FrameCryptoError> {
        let plaintext = self.opener.open_bytes(frame)?;
        Ok(self.parts.push(&plaintext)?)
    }

    fn prove(&mut self, me: &Identity, proof: &Proof, role: u8) -> Result<Vec<u8>, CloseReason> {
        let signature = me.sign(PROOF_DOMAIN, &proof.bytes(role));
        self.sealer
            .seal_bytes(&encode_proof(&signature))
            .map_err(|_| CloseReason::Protocol)
    }

    fn check(&mut self, frame: &[u8], proof: &Proof, role: u8) -> Result<(), CloseReason> {
        let plaintext = self
            .opener
            .open_bytes(frame)
            .map_err(|_| CloseReason::Refused)?;
        let signature = decode_proof(&plaintext).map_err(|_| CloseReason::Protocol)?;
        self.peer
            .verify(PROOF_DOMAIN, &proof.bytes(role), &signature)
            .map_err(|_| CloseReason::Refused)
    }
}

impl fmt::Debug for RoomLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoomLink({})", self.peer.fingerprint())
    }
}

/// What both proofs cover, besides the role of the signer.
struct Proof {
    server_onion: OnionAddress,
    /// SHA-256 of the two openings, each with its length.
    openings: [u8; 32],
}

impl Proof {
    fn new(server_onion: OnionAddress, hello: &[u8], offer: &[u8]) -> Proof {
        let mut hasher = Sha256::new();
        for frame in [hello, offer] {
            hasher.update((frame.len() as u64).to_be_bytes());
            hasher.update(frame);
        }
        Proof {
            server_onion,
            openings: hasher.finalize().into(),
        }
    }

    fn bytes(&self, role: u8) -> Vec<u8> {
        [&[role][..], &self.server_onion.to_bytes(), &self.openings].concat()
    }
}

/// A frame to send, then the link once the other side is proven.
#[derive(Debug)]
pub struct RoomAuthStep {
    pub send: Option<Vec<u8>>,
    pub link: Option<RoomLink>,
}

enum ClientState {
    WaitOffer {
        key: hpke::LinkSecretKey,
        hello: Vec<u8>,
    },
    WaitProof {
        link: Box<RoomLink>,
        proof: Proof,
    },
    Closed,
}

/// The side that connects to a member's service for this room.
pub struct RoomClientAuth {
    peer: PublicIdentity,
    server_onion: OnionAddress,
    state: ClientState,
}

impl RoomClientAuth {
    /// Calls `peer` at `server_onion`, the address of its card. Also returns the
    /// first frame to send.
    pub fn new(
        me: &Identity,
        peer: PublicIdentity,
        server_onion: OnionAddress,
    ) -> Result<(RoomClientAuth, Vec<u8>), MlsError> {
        let (key, kem) = hpke::ephemeral()?;
        let hello = encode_opening(&RoomOpening::Hello {
            nonce: *random(),
            identity: me.public(),
            kem,
        });
        let auth = RoomClientAuth {
            peer,
            server_onion,
            state: ClientState::WaitOffer {
                key,
                hello: hello.clone(),
            },
        };
        Ok((auth, hello))
    }

    pub fn on_frame(&mut self, me: &Identity, frame: &[u8]) -> Result<RoomAuthStep, CloseReason> {
        // Closed unless a branch below says otherwise.
        match std::mem::replace(&mut self.state, ClientState::Closed) {
            ClientState::WaitOffer { key, hello } => {
                let RoomOpening::Offer {
                    identity, sealed, ..
                } = read_opening(frame)?
                else {
                    return Err(CloseReason::Protocol);
                };
                if identity != self.peer || identity == me.public() {
                    return Err(CloseReason::Refused);
                }
                let secret = hpke::open_secret(key, &sealed).map_err(|_| CloseReason::Refused)?;
                let keys = FrameKeys::from_secret(&secret, CALLER_TO_CALLED, CALLED_TO_CALLER);
                let mut link = RoomLink::new(self.peer, Access::Member, keys);
                let proof = Proof::new(self.server_onion, &hello, frame);
                let send = link.prove(me, &proof, CLIENT)?;
                self.state = ClientState::WaitProof {
                    link: Box::new(link),
                    proof,
                };
                Ok(RoomAuthStep {
                    send: Some(send),
                    link: None,
                })
            }
            ClientState::WaitProof { mut link, proof } => {
                link.check(frame, &proof, SERVER)?;
                Ok(RoomAuthStep {
                    send: None,
                    link: Some(*link),
                })
            }
            ClientState::Closed => Err(CloseReason::Protocol),
        }
    }
}

/// An opening of an older version closes the link as [`CloseReason::OldVersion`].
fn read_opening(frame: &[u8]) -> Result<RoomOpening, CloseReason> {
    decode_opening(frame).map_err(|e| match e {
        WireError::UnsupportedVersion(v) if v < *SESSION_VERSIONS.start() => {
            CloseReason::OldVersion
        }
        _ => CloseReason::Protocol,
    })
}

enum ServerState {
    WaitHello,
    WaitProof { link: Box<RoomLink>, proof: Proof },
    Closed,
}

/// The side whose service for this room was reached.
pub struct RoomServerAuth {
    onion: OnionAddress,
    state: ServerState,
}

impl RoomServerAuth {
    /// `onion` is the address of this side's service for the room.
    pub fn new(onion: OnionAddress) -> RoomServerAuth {
        RoomServerAuth {
            onion,
            state: ServerState::WaitHello,
        }
    }

    /// `access` is asked once, and only about a caller that proved who it is.
    pub fn on_frame(
        &mut self,
        me: &Identity,
        frame: &[u8],
        access: impl FnOnce(&PublicIdentity) -> Access,
    ) -> Result<RoomAuthStep, CloseReason> {
        match std::mem::replace(&mut self.state, ServerState::Closed) {
            ServerState::WaitHello => {
                let RoomOpening::Hello { identity, kem, .. } = read_opening(frame)? else {
                    return Err(CloseReason::Protocol);
                };
                let (secret, sealed) =
                    hpke::seal_secret(&kem).map_err(|_| CloseReason::Protocol)?;
                let offer = encode_opening(&RoomOpening::Offer {
                    nonce: *random(),
                    identity: me.public(),
                    sealed,
                });
                let keys = FrameKeys::from_secret(&secret, CALLED_TO_CALLER, CALLER_TO_CALLED);
                self.state = ServerState::WaitProof {
                    link: Box::new(RoomLink::new(identity, Access::Refused, keys)),
                    proof: Proof::new(self.onion, frame, &offer),
                };
                Ok(RoomAuthStep {
                    send: Some(offer),
                    link: None,
                })
            }
            ServerState::WaitProof { mut link, proof } => {
                link.check(frame, &proof, CLIENT)?;
                link.access = access(&link.peer);
                if link.access == Access::Refused {
                    return Err(CloseReason::Refused);
                }
                let send = link.prove(me, &proof, SERVER)?;
                Ok(RoomAuthStep {
                    send: Some(send),
                    link: Some(*link),
                })
            }
            ServerState::Closed => Err(CloseReason::Protocol),
        }
    }
}
