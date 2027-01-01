//! Akiba's contact exchange and conversations.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod catch_up;
pub mod contacts;
pub mod directory;
pub mod events;
pub mod framing;
pub mod handshake;
pub mod invites;
mod link;
pub mod mesh;
pub mod outbox;
pub mod phrase;
pub mod public_link;
pub mod public_room;
pub mod requests;
pub mod room_link;
pub mod room_session;
pub mod rooms;
pub mod runtime;
pub mod session;
mod settings;
pub mod spam;

pub use settings::Connection;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0u8; N]);
    // As for every key: without system randomness nothing can be done.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut *bytes).expect("system randomness unavailable");
    bytes
}

pub(crate) fn expand<const N: usize>(hkdf: &Hkdf<Sha256>, info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    // HKDF-SHA256 gives up to 255 * 32 bytes; this crate asks for 32 at most.
    #[allow(clippy::expect_used)]
    hkdf.expand(info, &mut *out)
        .expect("valid HKDF output length");
    out
}
