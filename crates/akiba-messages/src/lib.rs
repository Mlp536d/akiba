//! Message storage layers: clock, in-memory ephemeral store, encrypted permanent log,
//! digests of both.

pub mod clock;
pub mod digest;
pub mod ephemeral;
pub mod permanent;
pub mod seen;
