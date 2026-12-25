//! An in-memory network for tests: onion services, client authorization and
//! failure modes per address (down, hanging), without Tor.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::DuplexStream;
use tokio::sync::{mpsc, watch};

use crate::bridges::{BridgeConfig, BridgeError};
use crate::keys::{
    ClientAuthPublic, ClientAuthSecret, IsolationToken, OnionAddress, OnionIdentity,
};
use crate::transport::{BootstrapProgress, ConnectError, OnionService, Transport, TransportError};

/// Buffer of each in-memory stream.
const STREAM_BUFFER: usize = 64 * 1024;

struct Entry {
    id: u64,
    /// The node that launched it.
    owner: u64,
    incoming: mpsc::UnboundedSender<DuplexStream>,
    authorized: Option<Vec<ClientAuthPublic>>,
}

#[derive(Default)]
struct Net {
    services: HashMap<OnionAddress, Entry>,
    down: HashSet<OnionAddress>,
    hanging: HashSet<OnionAddress>,
    attempts: HashMap<OnionAddress, Vec<IsolationToken>>,
    authorized_sizes: HashMap<OnionAddress, Vec<Option<usize>>>,
    /// Pairs of nodes that cannot reach each other's services, lower first.
    apart: HashSet<(u64, u64)>,
    next_id: u64,
    next_node: u64,
}

impl Net {
    fn record_size(&mut self, address: &OnionAddress, keys: Option<&[ClientAuthPublic]>) {
        self.authorized_sizes
            .entry(*address)
            .or_default()
            .push(keys.map(<[_]>::len));
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Default)]
pub struct MemNetwork {
    net: Arc<Mutex<Net>>,
}

impl MemNetwork {
    pub fn new() -> MemNetwork {
        MemNetwork::default()
    }

    /// A new node on the network, with its own client keys; its clones share them.
    pub fn transport(&self) -> MemTransport {
        let node = {
            let mut net = lock(&self.net);
            net.next_node += 1;
            net.next_node
        };
        MemTransport {
            net: self.net.clone(),
            node,
            keys: Arc::default(),
            progress: Arc::new(watch::Sender::new(BootstrapProgress {
                percent: 100,
                blocked: None,
            })),
            bridges: Arc::default(),
        }
    }

    /// While down, connections to `address` fail at once (`NotFound`).
    pub fn set_down(&self, address: &OnionAddress, down: bool) {
        let mut net = lock(&self.net);
        if down {
            net.down.insert(*address);
        } else {
            net.down.remove(address);
        }
    }

    /// While apart, neither node reaches a service the other launched
    /// (`NotFound`). Connections already made stay.
    pub fn set_apart(&self, a: &MemTransport, b: &MemTransport, apart: bool) {
        let pair = (a.node.min(b.node), a.node.max(b.node));
        let mut net = lock(&self.net);
        if apart {
            net.apart.insert(pair);
        } else {
            net.apart.remove(&pair);
        }
    }

    /// While hanging, connections to `address` never complete (cut by their timeout).
    pub fn set_hanging(&self, address: &OnionAddress, hanging: bool) {
        let mut net = lock(&self.net);
        if hanging {
            net.hanging.insert(*address);
        } else {
            net.hanging.remove(address);
        }
    }

    /// The isolation tokens of every attempt made to `address`, in order.
    pub fn attempts(&self, address: &OnionAddress) -> Vec<IsolationToken> {
        lock(&self.net)
            .attempts
            .get(address)
            .cloned()
            .unwrap_or_default()
    }

    /// Number of keys in every list given for `address` (`None`: unrestricted),
    /// at launch then on each change.
    pub fn authorized_sizes(&self, address: &OnionAddress) -> Vec<Option<usize>> {
        lock(&self.net)
            .authorized_sizes
            .get(address)
            .cloned()
            .unwrap_or_default()
    }
}

#[derive(Clone)]
pub struct MemTransport {
    net: Arc<Mutex<Net>>,
    node: u64,
    /// Public part of the key this node presents to each restricted service.
    keys: Arc<Mutex<HashMap<OnionAddress, ClientAuthPublic>>>,
    progress: Arc<watch::Sender<BootstrapProgress>>,
    bridges: Arc<Mutex<Bridges>>,
}

#[derive(Default)]
struct Bridges {
    current: Option<BridgeConfig>,
    refused: bool,
}

enum Attempt {
    Done(Result<DuplexStream, ConnectError>),
    Hang,
}

impl MemTransport {
    /// Connected from the start, unless told otherwise here.
    pub fn set_progress(&self, percent: u8, blocked: Option<&str>) {
        self.progress.send_replace(BootstrapProgress {
            percent,
            blocked: blocked.map(str::to_owned),
        });
    }

    /// The public part of the key this node presents to the service at `to`.
    pub fn client_key(&self, to: &OnionAddress) -> Option<ClientAuthPublic> {
        lock(&self.keys).get(to).copied()
    }

    /// The last bridges given and accepted.
    pub fn bridges(&self) -> Option<BridgeConfig> {
        lock(&self.bridges).current.clone()
    }

    /// While refused, bridges fail as they do without lyrebird.
    pub fn refuse_bridges(&self, refused: bool) {
        lock(&self.bridges).refused = refused;
    }

    fn attempt(&self, to: &OnionAddress, isolation: IsolationToken) -> Attempt {
        let mut net = lock(&self.net);
        net.attempts.entry(*to).or_default().push(isolation);
        if net.down.contains(to) {
            return Attempt::Done(Err(ConnectError::NotFound));
        }
        if net.hanging.contains(to) {
            return Attempt::Hang;
        }
        let Some(entry) = net.services.get(to) else {
            return Attempt::Done(Err(ConnectError::NotFound));
        };
        let pair = (self.node.min(entry.owner), self.node.max(entry.owner));
        if net.apart.contains(&pair) {
            return Attempt::Done(Err(ConnectError::NotFound));
        }
        if let Some(authorized) = &entry.authorized {
            let key = lock(&self.keys).get(to).copied();
            if !key.is_some_and(|key| authorized.contains(&key)) {
                return Attempt::Done(Err(ConnectError::AuthRequired));
            }
        }
        let (client, server) = tokio::io::duplex(STREAM_BUFFER);
        Attempt::Done(
            entry
                .incoming
                .send(server)
                .map(|()| client)
                .map_err(|_| ConnectError::NotFound),
        )
    }
}

impl Transport for MemTransport {
    type Stream = DuplexStream;
    type Service = MemService;

    fn progress(&self) -> watch::Receiver<BootstrapProgress> {
        self.progress.subscribe()
    }

    fn connect_once(
        &self,
        to: &OnionAddress,
        isolation: IsolationToken,
        timeout: Duration,
    ) -> impl Future<Output = Result<DuplexStream, ConnectError>> + Send {
        let attempt = self.attempt(to, isolation);
        async move {
            let outcome = async {
                match attempt {
                    Attempt::Done(result) => result,
                    Attempt::Hang => std::future::pending().await,
                }
            };
            tokio::time::timeout(timeout, outcome)
                .await
                .unwrap_or(Err(ConnectError::Timeout))
        }
    }

    fn launch(
        &self,
        id: &OnionIdentity,
        authorized: Option<&[ClientAuthPublic]>,
    ) -> Result<MemService, TransportError> {
        let address = id.address();
        let mut net = lock(&self.net);
        if net.services.contains_key(&address) {
            return Err(TransportError::Launch("already running".into()));
        }
        net.record_size(&address, authorized);
        net.next_id += 1;
        let id = net.next_id;
        let (incoming, receiver) = mpsc::unbounded_channel();
        net.services.insert(
            address,
            Entry {
                id,
                owner: self.node,
                incoming,
                authorized: authorized.map(<[_]>::to_vec),
            },
        );
        Ok(MemService {
            net: self.net.clone(),
            address,
            id,
            receiver,
        })
    }

    fn set_client_key(
        &self,
        to: &OnionAddress,
        key: Option<&ClientAuthSecret>,
    ) -> Result<(), TransportError> {
        let mut keys = lock(&self.keys);
        match key {
            Some(key) => keys.insert(*to, key.public()),
            None => keys.remove(to),
        };
        Ok(())
    }

    fn set_bridges(&self, bridges: Option<&BridgeConfig>) -> Result<(), TransportError> {
        let mut state = lock(&self.bridges);
        if state.refused && bridges.is_some() {
            return Err(BridgeError::LyrebirdMissing("lyrebird".into()).into());
        }
        state.current = bridges.cloned();
        Ok(())
    }
}

pub struct MemService {
    net: Arc<Mutex<Net>>,
    address: OnionAddress,
    id: u64,
    receiver: mpsc::UnboundedReceiver<DuplexStream>,
}

impl OnionService for MemService {
    type Stream = DuplexStream;

    fn address(&self) -> OnionAddress {
        self.address
    }

    fn set_authorized(&self, keys: Option<&[ClientAuthPublic]>) -> Result<(), TransportError> {
        let mut net = lock(&self.net);
        net.record_size(&self.address, keys);
        let entry = net
            .services
            .get_mut(&self.address)
            .filter(|entry| entry.id == self.id)
            .ok_or_else(|| TransportError::Launch("service stopped".into()))?;
        if keys.is_some() != entry.authorized.is_some() {
            return Err(TransportError::Config(
                "a service stays open or restricted".into(),
            ));
        }
        entry.authorized = keys.map(<[_]>::to_vec);
        Ok(())
    }

    fn accept(&mut self) -> impl Future<Output = Option<DuplexStream>> + Send {
        self.receiver.recv()
    }
}

impl Drop for MemService {
    fn drop(&mut self) {
        let mut net = lock(&self.net);
        if net
            .services
            .get(&self.address)
            .is_some_and(|entry| entry.id == self.id)
        {
            net.services.remove(&self.address);
        }
    }
}
