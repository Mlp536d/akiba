//! Types and binary format of the Akiba protocol (no I/O).

pub mod chain;
pub mod deletion;
pub mod identity;
pub mod message;
pub mod phrase;
pub mod room;
pub mod room_link;
pub mod session;
pub mod wire;

use std::ops::RangeInclusive;

/// Protocol version written in every network message.
pub const PROTOCOL_VERSION: u16 = 2;

/// Versions of signed messages this build reads: those of version 1 stay readable, in
/// the journal and from contacts. A version is read first, before the rest.
pub const SUPPORTED_VERSIONS: RangeInclusive<u16> = 1..=2;

/// Versions of session and phrase frames: both sides must have version 2, which
/// answers pings.
pub const SESSION_VERSIONS: RangeInclusive<u16> = 2..=2;
