//! The transport boundary: the only way the rest of Akiba reaches the network.

use std::future::Future;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::bridges::{BridgeConfig, BridgeError};
use crate::keys::{
    ClientAuthPublic, ClientAuthSecret, IsolationToken, OnionAddress, OnionIdentity,
};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    #[error("connection timed out")]
    Timeout,
    /// The service is restricted and this client has no authorized key for it.
    #[error("client authorization required")]
    AuthRequired,
    #[error("onion service not found")]
    NotFound,
    #[error("connection failed: {0}")]
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("Tor bootstrap failed: {0}")]
    Bootstrap(String),
    #[error("onion service launch failed: {0}")]
    Launch(String),
    #[error("transport configuration failed: {0}")]
    Config(String),
    #[error(transparent)]
    Bridge(#[from] BridgeError),
}

/// How far the connection to the Tor network has come.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapProgress {
    /// 100 once connected.
    pub percent: u8,
    /// Why it does not advance, when known.
    pub blocked: Option<String>,
}

pub trait Transport: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    type Service: OnionService<Stream = Self::Stream>;

    /// The current progress, then every change.
    fn progress(&self) -> watch::Receiver<BootstrapProgress>;

    /// One connection attempt in the isolation group `isolation`, cut at `timeout`.
    fn connect_once(
        &self,
        to: &OnionAddress,
        isolation: IsolationToken,
        timeout: Duration,
    ) -> impl Future<Output = Result<Self::Stream, ConnectError>> + Send;

    /// Launches the onion service of `id`; `None` accepts any client, `Some`
    /// only the listed keys.
    fn launch(
        &self,
        id: &OnionIdentity,
        authorized: Option<&[ClientAuthPublic]>,
    ) -> Result<Self::Service, TransportError>;

    /// The key this client presents to the restricted service `to` (`None` removes it).
    fn set_client_key(
        &self,
        to: &OnionAddress,
        key: Option<&ClientAuthSecret>,
    ) -> Result<(), TransportError>;

    /// Reaches Tor through these bridges from now on; `None` goes back to a direct
    /// connection. Nothing changes on error.
    fn set_bridges(&self, bridges: Option<&BridgeConfig>) -> Result<(), TransportError>;
}

/// A running onion service; dropping it stops it.
pub trait OnionService: Send + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn address(&self) -> OnionAddress;

    /// Replaces the authorized client keys of the running service. One launched
    /// restricted stays so, one launched open too: the other is an error.
    fn set_authorized(&self, keys: Option<&[ClientAuthPublic]>) -> Result<(), TransportError>;

    /// The next incoming stream; `None` once the service has stopped. Must be
    /// cancel-safe: dropping the future before it completes loses no stream.
    fn accept(&mut self) -> impl Future<Output = Option<Self::Stream>> + Send;
}
