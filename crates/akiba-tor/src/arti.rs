//! [`Transport`] over the Tor network, with arti embedded in the process.
//!
//! arti keeps its keys in memory only: the durable ones live in the encrypted
//! store and are given to it at each start. On disk it keeps its guards and the
//! network directory, nothing about the services or who they talk to.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::{Pin, pin};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use arti_client::config::onion_service::{OnionServiceConfig, OnionServiceConfigBuilder};
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, Reconfigure, TorClientConfig, TorClientConfigBuilder};
use arti_client::isolation::IsolationHelper;
use arti_client::status::{BlockageKind, BootstrapStatus};
use arti_client::{DataStream, ErrorKind, HasKind, KeystoreSelector, StreamPrefs, TorClient};
use futures::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_guardmgr::VanguardMode;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncSecretKey};
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::{HsNickname, RendRequest, RunningOnionService, StreamRequest};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::curve25519;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::tokio::TokioRustlsRuntime;

use crate::authz::MAX_AUTHORIZED_CLIENTS;
use crate::bridges::{BridgeConfig, BridgeError, lyrebird_path};
use crate::keys::{
    ClientAuthPublic, ClientAuthSecret, IsolationToken, OnionAddress, OnionIdentity,
};
use crate::lyrebird::{Failure, Launcher, Lyrebird, Timing};
use crate::transport::{BootstrapProgress, ConnectError, OnionService, Transport, TransportError};

/// Virtual port of every Akiba service.
const PORT: u16 = 80;
/// How long to wait for an earlier arti to let go of the directory: the most it allows.
const LOCK_TIMEOUT: Duration = arti_client::MAX_LOCAL_RESOURCE_TIMEOUT;
/// The least time, in ms, arti gives a circuit to be built. It learns this delay
/// from the circuits that succeed: after a hundred quick ones (181 ms measured)
/// it gave up on nearly all those of onion services, for minutes.
const MIN_CIRCUIT_TIMEOUT_MS: i32 = 1500;
const BOOTSTRAP_PAUSE: Duration = Duration::from_secs(15);
/// From a caller's introduction to its stream.
const OPENING: Duration = Duration::from_secs(60);
/// Circuits of callers, per service: every contact, and as many attempts again.
const MAX_CIRCUITS: usize = 512;
/// Streams accepted and not taken yet.
const QUEUE: usize = 16;
/// Leaves the time for the last bytes to go once a stream is dropped.
const LINGER: Duration = Duration::from_secs(10);
/// When the authorized keys are published again after a change: see [`Access`].
/// - arti waits up to 60 s between two uploads: past twice that, this one leaves at
///   once, and an earlier upload that ends has nothing left to undo;
/// - it gives an upload 5 min at most: past that, none is left from before the change.
const AGAIN: [Duration; 2] = [Duration::from_secs(125), Duration::from_secs(310)];

type Client = TorClient<TokioRustlsRuntime>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clones share the same Tor client. It stops with the last clone and the last
/// of its services.
#[derive(Clone)]
pub struct ArtiTransport(Arc<Inner>);

struct Inner {
    client: Arc<Client>,
    /// The configuration without bridges, and the program that reaches them.
    direct: TorClientConfigBuilder,
    launcher: Launcher,
    /// Running while bridges are used.
    lyrebird: Mutex<Option<Lyrebird>>,
    pt: watch::Sender<Pt>,
    progress: watch::Receiver<BootstrapProgress>,
    /// Services running now.
    running: Mutex<HashSet<OnionAddress>>,
    next_name: AtomicU64,
    /// Aborted when dropped.
    _tasks: JoinSet<()>,
}

impl ArtiTransport {
    /// Starts Tor with its files in `dir/tor`, and returns before it is
    /// connected: see [`Transport::progress`]. With `bridges`, no relay is ever
    /// reached directly. Must be called inside a Tokio runtime, with no other
    /// transport on the same directory.
    pub async fn start(
        dir: &Path,
        bridges: Option<&BridgeConfig>,
    ) -> Result<ArtiTransport, TransportError> {
        let launcher = Launcher {
            program: lyrebird_path(),
            // Where arti had it keep its files.
            state: dir
                .join("tor")
                .join("state")
                .join("pt_state")
                .join("lyrebird"),
            timing: Timing::DEFAULT,
        };
        if bridges.is_some() {
            check_lyrebird(&launcher.program)?;
        }
        ArtiTransport::start_with(client_config(dir)?, bridges, launcher).await
    }

    async fn start_with(
        direct: TorClientConfigBuilder,
        bridges: Option<&BridgeConfig>,
        launcher: Launcher,
    ) -> Result<ArtiTransport, TransportError> {
        // Fails when a provider is already chosen for the process: the first one stays.
        // Deprecated by rustls for having no post-quantum key exchange: here TLS
        // only covers the link to the first relay, messages have MLS's (X-Wing).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (pt, pt_seen) = watch::channel(Pt::default());
        let (config, lyrebird) = with_bridges(&direct, bridges, &launcher, on_stop(&pt, 0))?;
        let runtime = TokioRustlsRuntime::current()
            .map_err(|_| TransportError::Config("no Tokio runtime".into()))?;
        let client = TorClient::with_runtime(runtime)
            .config(config)
            .local_resource_timeout(LOCK_TIMEOUT)
            .create_unbootstrapped_async()
            .await
            .map_err(|e| TransportError::Config(e.kind().to_string()))?;
        let (report, progress) = watch::channel(BootstrapProgress::default());
        let mut tasks = JoinSet::new();
        tasks.spawn(bootstrap(client.clone(), report, pt_seen));
        Ok(ArtiTransport(Arc::new(Inner {
            client,
            direct,
            launcher,
            lyrebird: Mutex::new(lyrebird),
            pt,
            progress,
            running: Mutex::default(),
            next_name: AtomicU64::new(1),
            _tasks: tasks,
        })))
    }

    /// Launches a restricted service without the cap, to see what arti does of
    /// a descriptor too large. For tests.
    #[doc(hidden)]
    pub fn launch_beyond_cap(
        &self,
        id: &OnionIdentity,
        authorized: &[ClientAuthPublic],
    ) -> Result<ArtiService, TransportError> {
        self.launch_capped(id, Some(authorized), usize::MAX)
    }

    fn launch_capped(
        &self,
        id: &OnionIdentity,
        authorized: Option<&[ClientAuthPublic]>,
        cap: usize,
    ) -> Result<ArtiService, TransportError> {
        // Never the address: arti names a directory and its logs after it.
        let name = format!("s{}", self.0.next_name.fetch_add(1, Ordering::Relaxed));
        let config = service_config(&name, authorized, cap, 0)?;
        let place = Place::take(&self.0, id.address())?;
        let launched = self
            .0
            .client
            .launch_onion_service_with_hsid(config, id.keypair())
            .map_err(|e| TransportError::Launch(e.kind().to_string()))?;
        let Some((service, requests)) = launched else {
            return Err(TransportError::Launch("service disabled".into()));
        };
        let (streams, accepted) = mpsc::channel(QUEUE);
        tokio::spawn(answer(requests, streams));
        let (changed, changes) = watch::channel(());
        let access = Arc::new(Access {
            service,
            name,
            given: Mutex::new(Given {
                keys: authorized.map(<[_]>::to_vec),
                round: 0,
            }),
            changed,
        });
        // Weak: the service stops as soon as it is dropped.
        let weak = Arc::downgrade(&access);
        tokio::spawn(after_each_change(changes, move || {
            if let Some(access) = weak.upgrade() {
                access.publish_again();
            }
        }));
        Ok(ArtiService {
            access,
            accepted,
            restricted: authorized.is_some(),
            place,
        })
    }
}

/// The directories, created and cleaned, and arti's configuration.
fn client_config(dir: &Path) -> Result<TorClientConfigBuilder, TransportError> {
    let failed = |_: io::Error| TransportError::Config("cannot prepare the Tor directory".into());
    let tor = dir.join("tor");
    let (state, cache) = (tor.join("state"), tor.join("cache"));
    for dir in [&tor, &state, &cache] {
        private_dir(dir).map_err(failed)?;
    }
    // What arti kept about earlier services: useless without their keys, and a
    // trace of temporary ones.
    match fs::remove_dir_all(state.join("hss")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
        _ => {}
    }
    let mut config = TorClientConfigBuilder::from_directories(&state, &cache);
    config
        .storage()
        .keystore()
        .primary()
        .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
    config
        .vanguards()
        .mode(ExplicitOrAuto::Explicit(VanguardMode::Lite));
    config.address_filter().allow_onion_addrs(true);
    config
        .override_net_params()
        .insert("cbtmintimeout".into(), MIN_CIRCUIT_TIMEOUT_MS);
    Ok(config)
}

/// arti would only wait, stuck at 0 %.
fn check_lyrebird(path: &Path) -> Result<(), BridgeError> {
    // Relative: looked for in the current directory, where anyone may have put it.
    if path.is_absolute() && path.is_file() {
        return Ok(());
    }
    Err(BridgeError::LyrebirdMissing(path.to_owned()))
}

/// What became of the lyrebird of the bridges chosen last, the `round`-th choice.
#[derive(Clone, Copy, Debug, Default)]
struct Pt {
    round: u64,
    stopped: Option<Failure>,
}

/// Notes in `pt` that lyrebird was given up, unless other bridges were chosen since.
fn on_stop(pt: &watch::Sender<Pt>, round: u64) -> impl FnOnce(Failure) + Send + 'static {
    let pt = pt.clone();
    move |failure| {
        pt.send_if_modified(|pt| {
            let current = pt.round == round;
            if current {
                pt.stopped = Some(failure);
            }
            current
        });
    }
}

/// With bridges, lyrebird is launched here, not by arti: see [`crate::lyrebird`].
fn with_bridges(
    direct: &TorClientConfigBuilder,
    bridges: Option<&BridgeConfig>,
    launcher: &Launcher,
    on_stop: impl FnOnce(Failure) + Send + 'static,
) -> Result<(TorClientConfig, Option<Lyrebird>), TransportError> {
    let refused = || TransportError::Config("arti refused its configuration".into());
    let mut config = direct.clone();
    let mut lyrebird = None;
    if let Some(bridges) = bridges {
        check_lyrebird(&launcher.program)?;
        let name = bridges.kind().name().parse().map_err(|_| refused())?;
        private_dir(&launcher.state)
            .map_err(|_| TransportError::Config("cannot prepare the Tor directory".into()))?;
        let launched = Lyrebird::start(launcher.clone(), bridges.kind(), on_stop)
            .map_err(|_| TransportError::Config("cannot launch lyrebird".into()))?;
        let mut transport = TransportConfigBuilder::default();
        transport.protocols(vec![name]).proxy_addr(launched.relay());
        let section = config.bridges();
        // Explicit: arti then refuses an empty list instead of connecting directly.
        section.enabled(BoolOrAuto::Explicit(true));
        section.bridges().extend(bridges.parsed());
        section.transports().push(transport);
        lyrebird = Some(launched);
    }
    Ok((config.build().map_err(|_| refused())?, lyrebird))
}

/// Readable by its owner only (Unix), created or reset: arti refuses a directory
/// that others can read, as one restored from a backup can be.
fn private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// The keys' names, kept inside arti, alternate with `round`: the same keys given
/// again make another configuration, without which arti publishes nothing.
fn service_config(
    name: &str,
    authorized: Option<&[ClientAuthPublic]>,
    cap: usize,
    round: u32,
) -> Result<OnionServiceConfig, TransportError> {
    let bad = || TransportError::Config("arti refused the service's configuration".into());
    let mut config = OnionServiceConfigBuilder::default();
    config.nickname(HsNickname::new(name.to_owned()).map_err(|_| bad())?);
    // Akiba opens one stream per circuit; past it the circuit is closed.
    config.max_concurrent_streams_per_circuit(1);
    // arti itself refuses an empty list.
    if let Some(keys) = authorized {
        if keys.len() > cap {
            return Err(TransportError::Config("too many authorized clients".into()));
        }
        let restricted = config.restricted_discovery();
        restricted.enabled(true);
        let mark = if round.is_multiple_of(2) { 'c' } else { 'd' };
        for (i, key) in keys.iter().enumerate() {
            let client = HsClientNickname::from_str(&format!("{mark}{i:03}")).map_err(|_| bad())?;
            let key = HsClientDescEncKey::from(curve25519::PublicKey::from(key.to_bytes()));
            restricted.static_keys().access().push((client, key));
        }
    }
    config.build().map_err(|_| bad())
}

/// Connects to Tor, as many times as needed, and reports every change, lyrebird's included.
async fn bootstrap(
    client: Arc<Client>,
    report: watch::Sender<BootstrapProgress>,
    mut pt: watch::Receiver<Pt>,
) {
    let mut changes = client.bootstrap_events();
    let connect = async {
        while let Err(e) = client.bootstrap().await {
            let kind = e.kind();
            tracing::warn!("Tor bootstrap failed: {kind}");
            report.send_modify(|p| p.blocked = Some(kind.to_string()));
            tokio::time::sleep(BOOTSTRAP_PAUSE).await;
        }
    };
    let follow = async {
        let mut arti = BootstrapProgress::default();
        loop {
            tokio::select! {
                status = changes.next() => match status {
                    Some(status) => arti = progress(&status),
                    None => return,
                },
                changed = pt.changed() => if changed.is_err() {
                    return;
                },
            }
            let stopped = pt.borrow().stopped;
            report.send_replace(with_lyrebird(arti.clone(), stopped));
        }
    };
    tokio::join!(connect, follow);
}

fn progress(status: &BootstrapStatus) -> BootstrapProgress {
    if status.ready_for_traffic() {
        return BootstrapProgress {
            percent: 100,
            blocked: None,
        };
    }
    let blocked = status
        .blocked()
        // Before arti is asked to connect.
        .filter(|b| !matches!(b.kind(), BlockageKind::Disabled));
    BootstrapProgress {
        // From 0 to 1; 100 only means connected.
        percent: ((status.as_frac() * 100.0) as u8).min(99),
        blocked: blocked.map(|b| b.message().to_string()),
    }
}

/// A lyrebird given up blocks everything: arti may not see it at once.
fn with_lyrebird(mut progress: BootstrapProgress, stopped: Option<Failure>) -> BootstrapProgress {
    if let Some(failure) = stopped {
        progress.percent = progress.percent.min(99);
        progress.blocked = Some(format!("lyrebird {}", failure.as_str()));
    }
    progress
}

/// Only the kind of the error: arti's texts may hold more than we want to show.
fn connect_error(kind: ErrorKind) -> ConnectError {
    match kind {
        ErrorKind::OnionServiceNotFound => ConnectError::NotFound,
        ErrorKind::OnionServiceMissingClientAuth | ErrorKind::OnionServiceWrongClientAuth => {
            ConnectError::AuthRequired
        }
        ErrorKind::TorNetworkTimeout | ErrorKind::RemoteNetworkTimeout => ConnectError::Timeout,
        other => ConnectError::Other(other.to_string()),
    }
}

/// Our token as arti sees it: a circuit is shared only by streams of the same one.
#[derive(Clone, Copy, Debug)]
struct Group(IsolationToken);

impl IsolationHelper for Group {
    fn compatible_same_type(&self, other: &Group) -> bool {
        self.0 == other.0
    }

    fn join_same_type(&self, other: &Group) -> Option<Group> {
        self.compatible_same_type(other).then_some(*self)
    }
}

impl Transport for ArtiTransport {
    type Stream = ArtiStream;
    type Service = ArtiService;

    fn progress(&self) -> watch::Receiver<BootstrapProgress> {
        self.0.progress.clone()
    }

    fn connect_once(
        &self,
        to: &OnionAddress,
        isolation: IsolationToken,
        timeout: Duration,
    ) -> impl Future<Output = Result<ArtiStream, ConnectError>> + Send {
        let client = self.0.client.clone();
        let host = to.to_string();
        let mut prefs = StreamPrefs::new();
        prefs
            .connect_to_onion_services(BoolOrAuto::Explicit(true))
            .set_isolation(Group(isolation));
        async move {
            let attempt = client.connect_with_prefs((host.as_str(), PORT), &prefs);
            match tokio::time::timeout(timeout, attempt).await {
                Ok(Ok(stream)) => Ok(ArtiStream {
                    stream,
                    _open: None,
                }),
                Ok(Err(e)) => Err(connect_error(e.kind())),
                Err(_) => Err(ConnectError::Timeout),
            }
        }
    }

    fn launch(
        &self,
        id: &OnionIdentity,
        authorized: Option<&[ClientAuthPublic]>,
    ) -> Result<ArtiService, TransportError> {
        self.launch_capped(id, authorized, MAX_AUTHORIZED_CLIENTS)
    }

    fn set_client_key(
        &self,
        to: &OnionAddress,
        key: Option<&ClientAuthSecret>,
    ) -> Result<(), TransportError> {
        let failed = |e: arti_client::Error| TransportError::Config(e.kind().to_string());
        let (client, hs_id) = (&self.0.client, to.hs_id());
        if let Some(key) = key {
            let current = client.get_service_discovery_key(hs_id).map_err(failed)?;
            // Replacing a key leaves a moment without one.
            if current.is_some_and(|k| k.to_bytes() == key.public().to_bytes()) {
                return Ok(());
            }
        }
        client
            .remove_service_discovery_key(KeystoreSelector::Primary, hs_id)
            .map_err(failed)?;
        if let Some(key) = key {
            let secret = HsClientDescEncSecretKey::from(key.secret().clone());
            client
                .insert_service_discovery_key(KeystoreSelector::Primary, hs_id, secret)
                .map_err(failed)?;
        }
        Ok(())
    }

    fn set_bridges(&self, bridges: Option<&BridgeConfig>) -> Result<(), TransportError> {
        let inner = &self.0;
        let mut running = lock(&inner.lyrebird);
        // From now on, the lyrebird of the bridges chosen before is no longer seen.
        let round = inner.pt.borrow().round + 1;
        let before = inner.pt.send_replace(Pt {
            round,
            stopped: None,
        });
        let configured = with_bridges(
            &inner.direct,
            bridges,
            &inner.launcher,
            on_stop(&inner.pt, round),
        )
        .and_then(|(config, lyrebird)| {
            inner
                .client
                .reconfigure(&config, Reconfigure::AllOrNothing)
                .map_err(|e| TransportError::Config(e.kind().to_string()))?;
            Ok(lyrebird)
        });
        match configured {
            Ok(lyrebird) => {
                // The one before stops here.
                *running = lyrebird;
                Ok(())
            }
            Err(e) => {
                inner.pt.send_replace(before);
                Err(e)
            }
        }
    }
}

/// The address of a running service, given back when it stops.
struct Place {
    inner: Arc<Inner>,
    address: OnionAddress,
}

impl Place {
    fn take(inner: &Arc<Inner>, address: OnionAddress) -> Result<Place, TransportError> {
        if !lock(&inner.running).insert(address) {
            return Err(TransportError::Launch("already running".into()));
        }
        Ok(Place {
            inner: inner.clone(),
            address,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.inner.running).remove(&self.address);
    }
}

/// Who may call a service, as last given to arti.
struct Given {
    /// `None`: everyone.
    keys: Option<Vec<ClientAuthPublic>>,
    /// Counts what was given: see [`service_config`].
    round: u32,
}

/// Gives arti the authorized keys, and again after each change.
///
/// arti 0.49 can lose a change: when an earlier upload ends after it, the
/// directories pass for up to date, and the new keys leave one or two hours
/// later (tor-hsservice, publish/reactor.rs, their TODO #1098).
struct Access {
    service: Arc<RunningOnionService>,
    name: String,
    given: Mutex<Given>,
    /// Told of each change; closed with the service.
    changed: watch::Sender<()>,
}

impl Access {
    fn set(&self, keys: &[ClientAuthPublic]) -> Result<(), TransportError> {
        let mut given = lock(&self.given);
        if given.keys.as_deref() == Some(keys) {
            return Ok(());
        }
        self.give(&mut given, Some(keys.to_vec()))?;
        self.changed.send_replace(());
        Ok(())
    }

    /// The current keys, read under the lock: a change made meanwhile is never undone.
    fn publish_again(&self) {
        let mut given = lock(&self.given);
        let keys = given.keys.clone();
        if self.give(&mut given, keys).is_err() {
            tracing::warn!("authorized keys not published again");
        }
    }

    fn give(
        &self,
        given: &mut Given,
        keys: Option<Vec<ClientAuthPublic>>,
    ) -> Result<(), TransportError> {
        let round = given.round.wrapping_add(1);
        let config = service_config(&self.name, keys.as_deref(), MAX_AUTHORIZED_CLIENTS, round)?;
        self.service
            .reconfigure(config, Reconfigure::AllOrNothing)
            .map_err(|_| TransportError::Config("arti refused the new keys".into()))?;
        *given = Given { keys, round };
        Ok(())
    }
}

/// Calls `again` at each delay of [`AGAIN`] after the last change, until the
/// sender is dropped.
async fn after_each_change(mut changes: watch::Receiver<()>, mut again: impl FnMut()) {
    let mut last = Instant::now();
    let mut left = [].iter();
    let mut next: Option<&Duration> = None;
    loop {
        let wait = async {
            match next {
                Some(delay) => tokio::time::sleep_until(last + *delay).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            change = changes.changed() => {
                if change.is_err() {
                    return;
                }
                last = Instant::now();
                left = AGAIN.iter();
            }
            () = wait => again(),
        }
        next = left.next();
    }
}

/// Connections already accepted go on after it is dropped.
pub struct ArtiService {
    access: Arc<Access>,
    accepted: mpsc::Receiver<ArtiStream>,
    restricted: bool,
    place: Place,
}

impl OnionService for ArtiService {
    type Stream = ArtiStream;

    fn address(&self) -> OnionAddress {
        self.place.address
    }

    fn set_authorized(&self, keys: Option<&[ClientAuthPublic]>) -> Result<(), TransportError> {
        if keys.is_some() != self.restricted {
            return Err(TransportError::Config(
                "a service stays open or restricted".into(),
            ));
        }
        keys.map_or(Ok(()), |keys| self.access.set(keys))
    }

    fn accept(&mut self) -> impl Future<Output = Option<ArtiStream>> + Send {
        self.accepted.recv()
    }
}

/// Answers the callers of a service until it is dropped or arti stops it.
async fn answer(
    requests: impl futures::Stream<Item = RendRequest> + Send,
    streams: mpsc::Sender<ArtiStream>,
) {
    let circuits = Arc::new(Semaphore::new(MAX_CIRCUITS));
    let mut requests = pin!(requests);
    loop {
        let request = tokio::select! {
            () = streams.closed() => return,
            request = requests.next() => request,
        };
        let Some(request) = request else { return };
        // Too many circuits: the caller gets no answer.
        if let Ok(place) = circuits.clone().try_acquire_owned() {
            tokio::spawn(serve_circuit(request, streams.clone(), place));
        }
    }
}

/// One circuit gives one stream in its whole life: a contact removed since it
/// was opened gets nothing more from it.
async fn serve_circuit(
    request: RendRequest,
    streams: mpsc::Sender<ArtiStream>,
    _place: OwnedSemaphorePermit,
) {
    let opening = async {
        let mut requests = request.accept().await.ok()?;
        let first = requests.next().await?;
        if !is_akiba(&first) {
            let _ = first.shutdown_circuit();
            return None;
        }
        let stream = first.accept(Connected::new_empty()).await.ok()?;
        Some((requests, stream))
    };
    let opened = tokio::select! {
        () = streams.closed() => return,
        opened = tokio::time::timeout(OPENING, opening) => opened,
    };
    let Ok(Some((mut requests, stream))) = opened else {
        return;
    };
    let (open, dropped) = oneshot::channel();
    let stream = ArtiStream {
        stream,
        _open: Some(open),
    };
    if streams.send(stream).await.is_err() {
        return;
    }
    // The service ends without waiting for this circuit.
    drop(streams);
    tokio::select! {
        another = requests.next() => if let Some(another) = another {
            let _ = another.shutdown_circuit();
        },
        _ = dropped => tokio::time::sleep(LINGER).await,
    }
}

fn is_akiba(request: &StreamRequest) -> bool {
    matches!(request.request(), IncomingStreamRequest::Begin(begin) if begin.port().get() == PORT)
}

/// A connection over Tor.
pub struct ArtiStream {
    stream: DataStream,
    /// Tells its circuit's task that it is dropped (on the service's side).
    _open: Option<oneshot::Sender<()>>,
}

impl fmt::Debug for ArtiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArtiStream(..)")
    }
}

impl AsyncRead for ArtiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.stream), cx, buf)
    }
}

impl AsyncWrite for ArtiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridges::BridgeKind;
    use crate::lyrebird::fake::{self, Then};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A transport that knows no Tor relay: it never touches the network.
    async fn offline(dir: &Path) -> ArtiTransport {
        let transport =
            ArtiTransport::start_with(offline_config(dir), None, launcher(lyrebird_path()));
        transport.await.unwrap()
    }

    fn offline_config(dir: &Path) -> TorClientConfigBuilder {
        let mut config = client_config(dir).unwrap();
        config.tor_network().set_fallback_caches(Vec::new());
        config
    }

    /// lyrebird as it is launched in the app, with its files next to it.
    fn launcher(program: PathBuf) -> Launcher {
        Launcher {
            state: program.with_file_name("state"),
            program,
            timing: Timing::DEFAULT,
        }
    }

    /// A program that speaks as lyrebird does, and sends the traffic for the
    /// bridges to `proxy`.
    fn fake_lyrebird(dir: &Path, kind: BridgeKind, proxy: SocketAddr) -> PathBuf {
        fake::lyrebird(dir, &fake::nominal(kind.name(), proxy), Then::Wait)
    }

    fn bridges(kind: BridgeKind) -> BridgeConfig {
        // Not the same relay for all: arti waits before it tries again one that failed.
        let relay = kind.name().len();
        let line = format!("{} 192.0.2.{relay}:443 {relay:040X}", kind.name());
        BridgeConfig::pasted(kind, &line).unwrap()
    }

    /// Whether arti sends something to the proxy, in SOCKS 5.
    async fn asked(proxy: &TcpListener, within: Duration) -> bool {
        let first = async {
            let (mut stream, _) = proxy.accept().await.unwrap();
            stream.read_u8().await.unwrap()
        };
        tokio::time::timeout(within, first)
            .await
            .is_ok_and(|version| version == 5)
    }

    fn keys(n: usize) -> Vec<ClientAuthPublic> {
        (0..n)
            .map(|_| ClientAuthSecret::generate().public())
            .collect()
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            found.push(path.clone());
            if path.is_dir() {
                found.extend(files(&path));
            }
        }
        found
    }

    fn contains(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn keys_never_reach_the_disk() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let (id, peer) = (OnionIdentity::generate(), OnionIdentity::generate());
        let (theirs, ours) = (ClientAuthSecret::generate(), ClientAuthSecret::generate());
        let service = transport.launch(&id, Some(&[theirs.public()])).unwrap();
        service
            .set_authorized(Some(&[theirs.public(), ours.public()]))
            .unwrap();
        transport
            .set_client_key(&peer.address(), Some(&ours))
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let expanded = tor_llcrypto::pk::ed25519::ExpandedKeypair::from(
            &tor_llcrypto::pk::ed25519::Keypair::from_bytes(&id.seed()),
        );
        let addresses = [id.address(), peer.address()].map(|a| a.to_string()[..56].to_owned());
        let secrets: [&[u8]; 7] = [
            &*id.seed(),
            &expanded.to_secret_key_bytes()[..32],
            &theirs.public().to_bytes(),
            &ours.public().to_bytes(),
            &*ours.to_bytes(),
            addresses[0].as_bytes(),
            addresses[1].as_bytes(),
        ];
        let found = files(dir.path());
        // The service did write its state: the test looks at something.
        assert!(found.iter().any(|p| p.ends_with("hss/s1")), "{found:?}");
        for path in found {
            let name = path.to_string_lossy().into_owned();
            assert!(!name.contains("keystore"), "{name}");
            // The lock files cannot be read while arti holds them.
            let Ok(content) = fs::read(&path) else {
                continue;
            };
            for secret in secrets {
                assert!(!contains(&content, secret), "{name}");
                assert!(!contains(name.as_bytes(), secret), "{name}");
            }
        }
    }

    #[tokio::test]
    async fn traces_of_earlier_services_are_erased() {
        let dir = TempDir::new().unwrap();
        let old = dir.path().join("tor/state/hss/s7/bad_hsdescs");
        // On Unix, with the usual rights: others can read these directories.
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("current"), "a refused descriptor").unwrap();
        let transport = offline(dir.path()).await;
        assert!(!old.exists());
        drop(transport);
    }

    #[tokio::test]
    async fn tor_can_start_again_at_once() {
        let dir = TempDir::new().unwrap();
        let id = OnionIdentity::generate();
        for start in 0..5 {
            let config = offline_config(dir.path());
            let transport =
                ArtiTransport::start_with(config, None, launcher(lyrebird_path())).await;
            let transport = transport.unwrap_or_else(|e| panic!("start {start}: {e}"));
            let service = transport.launch(&id, Some(&keys(1)));
            assert!(service.is_ok(), "start {start}: {:?}", service.err());
        }
    }

    #[tokio::test]
    async fn a_service_never_has_more_than_150_keys() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let id = OnionIdentity::generate();
        let refused = transport.launch(&id, Some(&keys(151)));
        assert!(matches!(refused, Err(TransportError::Config(_))));
        let service = transport.launch(&id, Some(&keys(150))).unwrap();
        service.set_authorized(Some(&keys(150))).unwrap();
        for bad in [151, 0] {
            let refused = service.set_authorized(Some(&keys(bad)));
            assert!(matches!(refused, Err(TransportError::Config(_))));
        }
    }

    /// arti ignores a configuration equal to the last one.
    #[test]
    fn publishing_the_same_keys_again_gives_arti_something_new() {
        let keys = keys(3);
        let config = |round| service_config("s1", Some(&keys), 3, round).unwrap();
        assert_eq!(config(1), config(1));
        for round in 0..4 {
            assert_ne!(config(round), config(round + 1), "{round}");
        }
    }

    #[tokio::test]
    async fn keys_are_published_again_and_never_the_earlier_ones() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let (first, second) = (keys(2), keys(1));
        let id = OnionIdentity::generate();
        let service = transport.launch(&id, Some(&first)).unwrap();
        let access = || {
            let given = lock(&service.access.given);
            (given.keys.clone().unwrap(), given.round)
        };
        let changes = service.access.changed.subscribe();
        assert_eq!(access(), (first.clone(), 0));
        // Nothing to say again when nothing changed.
        service.set_authorized(Some(&first)).unwrap();
        assert_eq!(access(), (first, 0));
        assert!(!changes.has_changed().unwrap());

        service.set_authorized(Some(&second)).unwrap();
        assert_eq!(access(), (second.clone(), 1));
        assert!(changes.has_changed().unwrap());
        service.access.publish_again();
        assert_eq!(access(), (second.clone(), 2));
        // Refused keys change nothing.
        assert!(service.set_authorized(Some(&keys(151))).is_err());
        assert_eq!(access(), (second, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn each_change_is_published_again_once_earlier_uploads_are_over() {
        let (change, changes) = watch::channel(());
        let (done, mut again) = mpsc::unbounded_channel();
        let start = tokio::time::Instant::now();
        let task = tokio::spawn(after_each_change(changes, move || {
            done.send(start.elapsed().as_secs()).unwrap();
        }));
        let at = |n| tokio::time::sleep_until(start + Duration::from_secs(n));
        at(1000).await;
        assert!(again.try_recv().is_err(), "nothing changed yet");
        change.send_replace(());
        at(1200).await;
        // A second change starts the wait again.
        change.send_replace(());
        at(5000).await;
        let mut seen = Vec::new();
        while let Ok(time) = again.try_recv() {
            seen.push(time);
        }
        assert_eq!(seen, [1125, 1325, 1510]);
        // It ends with the service.
        drop(change);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_restricted_service_never_opens_to_everyone() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let id = OnionIdentity::generate();
        let service = transport.launch(&id, Some(&keys(1))).unwrap();
        let opened = service.set_authorized(None);
        assert!(matches!(opened, Err(TransportError::Config(_))));
    }

    #[tokio::test]
    async fn a_service_runs_once_and_can_start_again() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let id = OnionIdentity::generate();
        let service = transport.launch(&id, None).unwrap();
        assert_eq!(service.address(), id.address());
        let twice = transport.launch(&id, None);
        assert!(matches!(twice, Err(TransportError::Launch(_))));
        drop(service);
        assert!(transport.launch(&id, None).is_ok());
    }

    #[tokio::test]
    async fn a_client_key_can_be_given_again_replaced_and_removed() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        let to = OnionIdentity::generate().address();
        let installed = || {
            let key = transport.0.client.get_service_discovery_key(to.hs_id());
            key.unwrap().map(|k| k.to_bytes())
        };
        transport.set_client_key(&to, None).unwrap();
        let (first, second) = (ClientAuthSecret::generate(), ClientAuthSecret::generate());
        for key in [&first, &first, &second] {
            transport.set_client_key(&to, Some(key)).unwrap();
            assert_eq!(installed(), Some(key.public().to_bytes()));
        }
        transport.set_client_key(&to, None).unwrap();
        assert_eq!(installed(), None);
    }

    #[tokio::test]
    async fn offline_is_not_connected() {
        let dir = TempDir::new().unwrap();
        let transport = offline(dir.path()).await;
        assert!(transport.progress().borrow().percent < 100);
        let to = OnionIdentity::generate().address();
        let attempt =
            transport.connect_once(&to, IsolationToken::fresh(), Duration::from_millis(200));
        assert!(attempt.await.is_err());
    }

    #[tokio::test]
    async fn bridges_are_reached_through_lyrebird_from_the_start() {
        for kind in BridgeKind::ALL {
            let (dir, bin) = (TempDir::new().unwrap(), TempDir::new().unwrap());
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let lyrebird = fake_lyrebird(bin.path(), kind, proxy.local_addr().unwrap());
            let config = offline_config(dir.path());
            let bridges = bridges(kind);
            let transport = ArtiTransport::start_with(config, Some(&bridges), launcher(lyrebird));
            let _transport = transport.await.unwrap();
            assert!(asked(&proxy, Duration::from_secs(30)).await, "{kind:?}");
        }
    }

    #[tokio::test]
    async fn bridges_can_be_chosen_changed_and_left_while_running() {
        let (dir, bin) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let lyrebird = fake_lyrebird(bin.path(), BridgeKind::Obfs4, address);
        let config = offline_config(dir.path());
        let transport = ArtiTransport::start_with(config, None, launcher(lyrebird.clone()));
        let transport = transport.await.unwrap();
        // Its services go on.
        let id = OnionIdentity::generate();
        let service = transport.launch(&id, Some(&keys(1))).unwrap();
        assert!(!asked(&proxy, Duration::from_secs(2)).await);

        transport
            .set_bridges(Some(&bridges(BridgeKind::Obfs4)))
            .unwrap();
        assert!(asked(&proxy, Duration::from_secs(10)).await);

        // Another kind, for which the program is launched again.
        fs::remove_file(&lyrebird).unwrap();
        fake_lyrebird(bin.path(), BridgeKind::Snowflake, address);
        transport
            .set_bridges(Some(&bridges(BridgeKind::Snowflake)))
            .unwrap();
        assert!(asked(&proxy, Duration::from_secs(30)).await);

        transport.set_bridges(None).unwrap();
        service.set_authorized(Some(&keys(2))).unwrap();
    }

    #[tokio::test]
    async fn with_bridges_no_relay_is_reached_directly() {
        let bin = TempDir::new().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let lyrebird = fake_lyrebird(bin.path(), BridgeKind::Obfs4, address);
        let obfs4 = bridges(BridgeKind::Obfs4);
        for bridges in [None, Some(&obfs4)] {
            let dir = TempDir::new().unwrap();
            // The only relay arti knows, a new one each time: arti may have knocked
            // more than once at the first.
            let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut known = arti_client::config::dir::FallbackDirBuilder::default();
            known
                .rsa_identity([7; 20].into())
                .ed_identity([7; 32].into())
                .orports()
                .push(relay.local_addr().unwrap());
            let mut config = client_config(dir.path()).unwrap();
            config.tor_network().set_fallback_caches(vec![known]);
            let transport = ArtiTransport::start_with(config, bridges, launcher(lyrebird.clone()));
            let _transport = transport.await.unwrap();
            let direct = tokio::time::timeout(Duration::from_secs(5), relay.accept());
            assert_eq!(direct.await.is_ok(), bridges.is_none(), "{bridges:?}");
            if bridges.is_some() {
                assert!(asked(&proxy, Duration::from_secs(10)).await);
            }
        }
    }

    #[tokio::test]
    async fn the_arguments_of_a_bridge_reach_lyrebird_in_socks5() {
        // As arti tells a transport it does not manage: Snowflake needs them.
        let (dir, bin) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kind = BridgeKind::Snowflake;
        let lyrebird = fake_lyrebird(bin.path(), kind, proxy.local_addr().unwrap());
        let line = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
            url=https://broker.example/ ice=stun:stun.example:3478";
        let bridges = BridgeConfig::pasted(kind, line).unwrap();
        let config = offline_config(dir.path());
        let transport = ArtiTransport::start_with(config, Some(&bridges), launcher(lyrebird));
        let _transport = transport.await.unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(30), proxy.accept());
        let (mut stream, _) = accepted.await.unwrap().unwrap();
        // Greeting: version 5, then the methods offered, among them 2, a user
        // name and a password.
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 5);
        let mut methods = vec![0; usize::from(greeting[1])];
        stream.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&2), "{methods:?}");
        tokio::io::AsyncWriteExt::write_all(&mut stream, &[5, 2])
            .await
            .unwrap();
        let mut asked = vec![0; 512];
        let n = stream.read(&mut asked).await.unwrap();
        let asked = &asked[..n];
        assert_eq!(asked[0], 1, "username and password, version 1");
        assert!(contains(asked, b"url=https://broker.example/"));
        assert!(contains(asked, b"ice=stun:stun.example:3478"));
    }

    #[tokio::test]
    async fn a_lyrebird_given_up_is_shown_until_bridges_are_chosen_again() {
        let (dir, bin) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lines = fake::nominal("obfs4", proxy.local_addr().unwrap());
        let ending = fake::lyrebird(bin.path(), &lines, Then::Exit);
        let quick = Launcher {
            timing: Timing {
                pause: Duration::from_millis(10),
                ..Timing::DEFAULT
            },
            ..launcher(ending)
        };
        let config = offline_config(dir.path());
        let obfs4 = bridges(BridgeKind::Obfs4);
        let transport = ArtiTransport::start_with(config, Some(&obfs4), quick);
        let transport = transport.await.unwrap();
        let mut progress = transport.progress();
        let shown = |p: &BootstrapProgress| p.blocked.as_deref() == Some("lyrebird ended");
        let given_up = tokio::time::timeout(Duration::from_secs(60), progress.wait_for(shown));
        assert!(given_up.await.unwrap().unwrap().percent < 100);

        transport.set_bridges(None).unwrap();
        let gone = progress.wait_for(|p| !shown(p));
        tokio::time::timeout(Duration::from_secs(10), gone)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn without_lyrebird_nothing_changes() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("lyrebird");
        let config = offline_config(dir.path());
        let transport = ArtiTransport::start_with(config, None, launcher(missing.clone())).await;
        let refused = transport
            .unwrap()
            .set_bridges(Some(&bridges(BridgeKind::Obfs4)));
        let expected = TransportError::Bridge(BridgeError::LyrebirdMissing(missing));
        assert_eq!(refused, Err(expected));
        // Never one found in the current directory.
        let relative = check_lyrebird(Path::new("Cargo.toml"));
        assert!(matches!(relative, Err(BridgeError::LyrebirdMissing(_))));
        assert!(Path::new("Cargo.toml").is_file());
    }

    #[test]
    fn circuits_are_shared_within_a_group_only() {
        let (a, b) = (
            Group(IsolationToken::fresh()),
            Group(IsolationToken::fresh()),
        );
        assert!(a.compatible_same_type(&a) && a.join_same_type(&a).is_some());
        assert!(!a.compatible_same_type(&b) && a.join_same_type(&b).is_none());
    }

    #[test]
    fn arti_errors_become_ours() {
        use ErrorKind as K;
        for kind in [
            K::OnionServiceMissingClientAuth,
            K::OnionServiceWrongClientAuth,
        ] {
            assert_eq!(connect_error(kind), ConnectError::AuthRequired);
        }
        assert_eq!(
            connect_error(K::OnionServiceNotFound),
            ConnectError::NotFound
        );
        assert_eq!(connect_error(K::TorNetworkTimeout), ConnectError::Timeout);
        assert!(matches!(
            connect_error(K::TorAccessFailed),
            ConnectError::Other(_)
        ));
    }
}
