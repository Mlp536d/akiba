//! A link to the public service of a session, without I/O. The caller carries
//! frames and closes the connection on any error.
//!
//! ```text
//! caller                                service called
//! Opening(Directory or Request)     ->
//!   then bodies both ways: nobody is named on either side.
//!
//! Opening(Room(listing))            ->
//! Hello(nonce, identity)            ->
//!                                   <-  Hello(nonce, identity)
//! Proof                             ->
//!                                   <-  Proof
//! ```
//!
//! On a room link, each proof signs the openings of both sides and the address
//! of the service that was called, as on a link of a private room (ADR 0014,
//! point 9): it cannot be passed on to another service, nor reused on another
//! link. The side called closes a room opening without a word unless it takes
//! part in that room, so its identity is shown only to callers of its own
//! public rooms; it then answers every caller alike until the proof, and only
//! then asks whether it takes this one. Nothing is encrypted beyond Tor: what a
//! public link carries is public, and whoever takes part in a public room says
//! so in its attendance.
//!
//! A link counts what it receives: past [`PUBLIC_FRAME_LIMIT`] frames or
//! [`PUBLIC_MESSAGE_LIMIT`] messages (live, or in the catch-up) per [`RATE_PERIOD`](crate::session::RATE_PERIOD), it is cut.

use std::fmt;
use std::time::Duration;

use akiba_proto::SESSION_VERSIONS;
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::listing::ListingId;
use akiba_proto::public::{
    PublicBody, PublicHello, PublicOpening, Purpose, decode_body, decode_hello, decode_opening,
    encode_body, encode_hello, encode_opening,
};
use akiba_proto::room_link::{decode_proof, encode_proof};
use akiba_proto::wire::WireError;
use akiba_tor::OnionAddress;
use sha2::{Digest, Sha256};

use crate::random;
use crate::session::{CloseReason, Rate};

/// Frames of any kind taken from a public link per [`RATE_PERIOD`](crate::session::RATE_PERIOD) (plan 5,
/// decision 19).
pub const PUBLIC_FRAME_LIMIT: usize = 300;
/// Messages of a public room taken from a public link per [`RATE_PERIOD`](crate::session::RATE_PERIOD).
pub const PUBLIC_MESSAGE_LIMIT: usize = 100;

const PROOF_DOMAIN: &[u8] = b"akiba/public/room/v1";
const CLIENT: u8 = 0;
const SERVER: u8 = 1;

/// An open public link: what it is for, who is on the other side if it had to
/// say, and what it received lately.
pub struct PublicLink {
    purpose: Purpose,
    peer: Option<PublicIdentity>,
    frames: Rate,
    messages: Rate,
}

impl PublicLink {
    fn new(purpose: Purpose, peer: Option<PublicIdentity>) -> PublicLink {
        PublicLink {
            purpose,
            peer,
            frames: Rate::default(),
            messages: Rate::default(),
        }
    }

    /// A directory or request link: the link, and its opening, to send first.
    /// `None` for a room, whose links go through [`PublicClientAuth`].
    pub fn call(purpose: Purpose) -> Option<(PublicLink, Vec<u8>)> {
        if matches!(purpose, Purpose::Room(_)) {
            return None;
        }
        Some((PublicLink::new(purpose, None), encode_opening(purpose)))
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Who the other side proved to be: nobody, but on a room link.
    pub fn peer(&self) -> Option<PublicIdentity> {
        self.peer
    }

    /// The frame that carries `body`. A body over its bounds gives an error, and
    /// nothing to send.
    pub fn seal(&self, body: &PublicBody) -> Result<Vec<u8>, WireError> {
        encode_body(body)
    }

    /// The body of the next frame of the other side, received at `now`. After
    /// an error the connection must be closed: the other side sent too much, or
    /// what does not read.
    pub fn open(&mut self, now: Duration, frame: &[u8]) -> Result<PublicBody, CloseReason> {
        if !self.frames.hit(now, PUBLIC_FRAME_LIMIT) {
            return Err(CloseReason::RateLimited);
        }
        let body = decode_body(frame).map_err(|_| CloseReason::Protocol)?;
        // Each message counts, live or in a batch of the catch-up.
        let messages = match &body {
            PublicBody::Live { .. } => 1,
            PublicBody::Items(items) => items.len(),
            _ => 0,
        };
        if !self.messages.hit_many(now, messages, PUBLIC_MESSAGE_LIMIT) {
            return Err(CloseReason::RateLimited);
        }
        Ok(body)
    }
}

/// What the link is for; never who is on it.
impl fmt::Debug for PublicLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.purpose {
            Purpose::Directory => f.write_str("PublicLink(directory)"),
            Purpose::Room(_) => f.write_str("PublicLink(room)"),
            Purpose::Request => f.write_str("PublicLink(request)"),
        }
    }
}

/// What both proofs of a room link cover, besides the role of the signer.
struct Proof {
    called: OnionAddress,
    /// SHA-256 of the caller's opening and hello, then the called side's hello,
    /// each with its length.
    openings: [u8; 32],
}

impl Proof {
    fn new(called: OnionAddress, frames: [&[u8]; 3]) -> Proof {
        let mut hasher = Sha256::new();
        for frame in frames {
            hasher.update((frame.len() as u64).to_be_bytes());
            hasher.update(frame);
        }
        Proof {
            called,
            openings: hasher.finalize().into(),
        }
    }

    fn bytes(&self, role: u8) -> Vec<u8> {
        [&[role][..], &self.called.to_bytes(), &self.openings].concat()
    }

    fn sign(&self, me: &Identity, role: u8) -> Vec<u8> {
        encode_proof(&me.sign(PROOF_DOMAIN, &self.bytes(role)))
    }

    fn check(&self, peer: &PublicIdentity, frame: &[u8], role: u8) -> Result<(), CloseReason> {
        let signature = decode_proof(frame).map_err(|_| CloseReason::Protocol)?;
        peer.verify(PROOF_DOMAIN, &self.bytes(role), &signature)
            .map_err(|_| CloseReason::Refused)
    }
}

/// An older version closes the link as [`CloseReason::OldVersion`].
fn read<T>(frame: &[u8], decode: fn(&[u8]) -> Result<T, WireError>) -> Result<T, CloseReason> {
    decode(frame).map_err(|e| match e {
        WireError::UnsupportedVersion(v) if v < *SESSION_VERSIONS.start() => {
            CloseReason::OldVersion
        }
        _ => CloseReason::Protocol,
    })
}

fn hello(me: &Identity) -> Vec<u8> {
    encode_hello(&PublicHello {
        nonce: *random(),
        identity: me.public(),
    })
}

/// A frame to send, then the link once it is open.
#[derive(Debug)]
pub struct PublicAuthStep {
    pub send: Option<Vec<u8>>,
    pub link: Option<PublicLink>,
}

// Kept unboxed: one per link being opened, for a few frames.
#[allow(clippy::large_enum_variant)]
enum ClientState {
    WaitHello { opening: Vec<u8>, hello: Vec<u8> },
    WaitProof { peer: PublicIdentity, proof: Proof },
    Closed,
}

/// The side that joins a public room through someone's public service.
pub struct PublicClientAuth {
    listing: ListingId,
    called: OnionAddress,
    state: ClientState,
}

impl PublicClientAuth {
    /// Links to the public room `listing` at the service `called`. Also returns
    /// the two frames to send first, in this order.
    pub fn room(
        me: &Identity,
        listing: ListingId,
        called: OnionAddress,
    ) -> (PublicClientAuth, Vec<Vec<u8>>) {
        let opening = encode_opening(Purpose::Room(listing));
        let hello = hello(me);
        let frames = vec![opening.clone(), hello.clone()];
        let auth = PublicClientAuth {
            listing,
            called,
            state: ClientState::WaitHello { opening, hello },
        };
        (auth, frames)
    }

    pub fn on_frame(&mut self, me: &Identity, frame: &[u8]) -> Result<PublicAuthStep, CloseReason> {
        // Closed unless a branch below says otherwise.
        match std::mem::replace(&mut self.state, ClientState::Closed) {
            ClientState::WaitHello { opening, hello } => {
                let theirs = read(frame, decode_hello)?;
                if theirs.identity == me.public() {
                    return Err(CloseReason::Refused);
                }
                let proof = Proof::new(self.called, [&opening, &hello, frame]);
                let send = proof.sign(me, CLIENT);
                self.state = ClientState::WaitProof {
                    peer: theirs.identity,
                    proof,
                };
                Ok(PublicAuthStep {
                    send: Some(send),
                    link: None,
                })
            }
            ClientState::WaitProof { peer, proof } => {
                proof.check(&peer, frame, SERVER)?;
                Ok(PublicAuthStep {
                    send: None,
                    link: Some(PublicLink::new(Purpose::Room(self.listing), Some(peer))),
                })
            }
            ClientState::Closed => Err(CloseReason::Protocol),
        }
    }
}

// Kept unboxed: as `ClientState`.
#[allow(clippy::large_enum_variant)]
enum ServerState {
    WaitOpening,
    WaitHello {
        listing: ListingId,
        opening: Vec<u8>,
    },
    WaitProof {
        listing: ListingId,
        peer: PublicIdentity,
        proof: Proof,
    },
    Closed,
}

/// The side whose public service was reached.
pub struct PublicServerAuth {
    onion: OnionAddress,
    state: ServerState,
}

impl PublicServerAuth {
    /// `onion` is the address of this side's public service.
    pub fn new(onion: OnionAddress) -> PublicServerAuth {
        PublicServerAuth {
            onion,
            state: ServerState::WaitOpening,
        }
    }

    /// `hosts` is asked about the room of a room opening, before anything is
    /// sent: one this side does not take part in is refused in silence, so
    /// that no caller learns who holds this address. `access` is asked once,
    /// and only about a caller of a room link that proved who it is.
    pub fn on_frame(
        &mut self,
        me: &Identity,
        frame: &[u8],
        hosts: impl FnOnce(&ListingId) -> bool,
        access: impl FnOnce(&ListingId, &PublicIdentity) -> bool,
    ) -> Result<PublicAuthStep, CloseReason> {
        match std::mem::replace(&mut self.state, ServerState::Closed) {
            ServerState::WaitOpening => {
                let PublicOpening { purpose, .. } = read(frame, decode_opening)?;
                let link = match purpose {
                    Purpose::Room(listing) if !hosts(&listing) => {
                        return Err(CloseReason::Refused);
                    }
                    Purpose::Room(listing) => {
                        self.state = ServerState::WaitHello {
                            listing,
                            opening: frame.to_vec(),
                        };
                        None
                    }
                    Purpose::Directory | Purpose::Request => Some(PublicLink::new(purpose, None)),
                };
                Ok(PublicAuthStep { send: None, link })
            }
            ServerState::WaitHello { listing, opening } => {
                let theirs = read(frame, decode_hello)?;
                let mine = hello(me);
                self.state = ServerState::WaitProof {
                    listing,
                    peer: theirs.identity,
                    proof: Proof::new(self.onion, [&opening, frame, &mine]),
                };
                Ok(PublicAuthStep {
                    send: Some(mine),
                    link: None,
                })
            }
            ServerState::WaitProof {
                listing,
                peer,
                proof,
            } => {
                proof.check(&peer, frame, CLIENT)?;
                if peer == me.public() || !access(&listing, &peer) {
                    return Err(CloseReason::Refused);
                }
                Ok(PublicAuthStep {
                    send: Some(proof.sign(me, SERVER)),
                    link: Some(PublicLink::new(Purpose::Room(listing), Some(peer))),
                })
            }
            ServerState::Closed => Err(CloseReason::Protocol),
        }
    }
}
