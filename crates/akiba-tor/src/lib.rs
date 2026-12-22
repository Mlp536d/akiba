//! Akiba's only network crate. Everything that reaches the network goes through
//! [`Transport`]: onion services and connections over Tor (arti) in the app, an
//! in-memory network ([`mem`]) in tests.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod keys;
pub mod mem;
mod retry;
mod transport;

pub use keys::{
    AddressError, ClientAuthPublic, ClientAuthSecret, IsolationToken, OnionAddress, OnionIdentity,
};
pub use retry::{RetryPolicy, connect_with_retry};
pub use transport::{ConnectError, OnionService, Transport, TransportError};
