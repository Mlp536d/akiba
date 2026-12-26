//! Akiba's only network crate. Everything that reaches the network goes through
//! [`Transport`]: onion services and connections over Tor (arti) in the app, an
//! in-memory network ([`mem`]) in tests.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod arti;
mod authz;
pub mod bridges;
mod keys;
mod lyrebird;
pub mod mem;
pub mod problems;
mod reach;
mod retry;
mod transport;

pub use arti::{ArtiService, ArtiStream, ArtiTransport};
pub use authz::{AuthorizedClients, AuthzError, ClientLabel, MAX_AUTHORIZED_CLIENTS};
pub use bridges::{BridgeConfig, BridgeError, BridgeKind};
pub use keys::{
    AddressError, ClientAuthPublic, ClientAuthSecret, IsolationToken, OnionAddress, OnionIdentity,
};
pub use reach::{Reachability, ReachabilityProbe, probe_once};
pub use retry::{RetryPolicy, connect_with_retry};
pub use transport::{BootstrapProgress, ConnectError, OnionService, Transport, TransportError};
