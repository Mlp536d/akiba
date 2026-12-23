//! Types and binary format of the Akiba protocol (no I/O).

pub mod identity;
pub mod message;
pub mod phrase;
pub mod session;
pub mod wire;

use std::ops::RangeInclusive;

/// Protocol version written in every network message.
pub const PROTOCOL_VERSION: u16 = 1;

/// Versions this build reads. A version is read first, before the rest of a message.
pub const SUPPORTED_VERSIONS: RangeInclusive<u16> = 1..=1;
