//! Types and binary format of the Akiba protocol (no I/O).

pub mod identity;
pub mod message;
pub mod wire;

/// Protocol version carried by every network message.
pub const PROTOCOL_VERSION: u16 = 1;
