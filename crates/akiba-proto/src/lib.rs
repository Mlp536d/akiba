//! Types and binary format of the Akiba protocol (no I/O).

pub mod chain;
pub mod deletion;
pub mod identity;
pub mod listing;
pub mod message;
pub mod phrase;
pub mod pow;
pub mod presence;
pub mod public;
pub mod request;
pub mod room;
pub mod room_link;
pub mod session;
pub mod wire;

use std::ops::RangeInclusive;

/// Protocol version written in every network message.
pub const PROTOCOL_VERSION: u16 = 4;

/// Versions of signed messages this build reads: those of version 1 stay readable, in
/// the journal and from contacts. A version is read first, before the rest. Before
/// version 4, a message has no lifetime and lives 12 h.
pub const SUPPORTED_VERSIONS: RangeInclusive<u16> = 1..=4;

/// Versions of session, phrase and room link frames: both sides must have
/// version 4, whose messages carry their signed lifetime. No transition: those
/// close to each other update together (plan 5, decision 7).
pub const SESSION_VERSIONS: RangeInclusive<u16> = 4..=4;
