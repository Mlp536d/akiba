//! From the start to the end of the application, beside the interface thread: opens
//! the profile, then starts Tor, then the core.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use akiba_core::Connection;
use akiba_core::events::{Command, UserError};
use akiba_core::runtime::{OpenProfile, Runtime, RuntimeHandle};
use akiba_messages::clock::SystemClock;
use akiba_proto::identity::Nick;
use akiba_tor::{ArtiTransport, BridgeConfig, Transport, TransportError};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::Screen;
use crate::bridge::Update;

/// For the core to say goodbye and close the profile.
const CLOSING: Duration = Duration::from_secs(8);

/// What the person asks for.
pub enum Request {
    Create {
        nick: Nick,
        password: Zeroizing<String>,
    },
    Unlock(Zeroizing<String>),
    /// How to reach Tor: the first answer, another try, or a change once connected.
    Connect(Connection),
    /// For the core, once it runs.
    Core(Command),
}

/// Without the passwords.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Create { nick, .. } => write!(f, "Create({nick}, ..)"),
            Request::Unlock(_) => f.write_str("Unlock(..)"),
            Request::Connect(connection) => write!(f, "Connect({connection:?})"),
            Request::Core(command) => write!(f, "Core({command:?})"),
        }
    }
}

/// How Tor is started: for real, or in memory in tests.
pub trait StartTor: Send + Sync {
    type Transport: Transport;

    fn start(
        &self,
        dir: &Path,
        bridges: Option<&BridgeConfig>,
    ) -> impl Future<Output = Result<Self::Transport, TransportError>> + Send;
}

pub struct Arti;

impl StartTor for Arti {
    type Transport = ArtiTransport;

    async fn start(
        &self,
        dir: &Path,
        bridges: Option<&BridgeConfig>,
    ) -> Result<ArtiTransport, TransportError> {
        ArtiTransport::start(dir, bridges).await
    }
}

type Requests = mpsc::UnboundedReceiver<Request>;

/// Ends once `requests` closes: the profile is then closed. Must run within a Tokio
/// runtime.
pub async fn run(
    dir: PathBuf,
    tor: impl StartTor,
    mut requests: Requests,
    show: impl Fn(Update) + Send + Sync,
) {
    let Some(profile) = open_profile(&dir, &mut requests, &show).await else {
        return;
    };
    let Some(connection) = ask_connection(&profile, &mut requests, &show).await else {
        return;
    };
    show(Update::Ask(Screen::Tor));
    let started = start_tor(&dir, &profile, connection, &tor, &mut requests, &show);
    let Some(transport) = started.await else {
        return;
    };
    match profile.start(transport, SystemClock::new()) {
        Ok(core) => follow(core, requests, show).await,
        Err(e) => show(Update::Stopped(Some(e))),
    }
}

/// Argon2id takes a while, on purpose.
async fn slowly<R: Send + 'static>(
    work: impl FnOnce() -> Result<R, UserError> + Send + 'static,
) -> Result<R, UserError> {
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or(Err(UserError::Internal))
}

/// Asks until a profile is open.
async fn open_profile(
    dir: &Path,
    requests: &mut Requests,
    show: &impl Fn(Update),
) -> Option<OpenProfile> {
    let mut asked = None;
    let mut error = None;
    loop {
        let screen = match Runtime::profile_exists(dir) {
            Ok(false) => Screen::Create,
            Ok(true) => Screen::Unlock,
            Err(e) => {
                error.get_or_insert(e);
                Screen::Unlock
            }
        };
        if asked != Some(screen) {
            asked = Some(screen);
            show(Update::Ask(screen));
        }
        if let Some(e) = error.take() {
            show(Update::Failed(e));
        }
        let dir = dir.to_owned();
        let opened = match requests.recv().await? {
            Request::Create { nick, password } => {
                slowly(move || {
                    Runtime::create_profile(&dir, nick, &password)?;
                    Runtime::open(&dir, &password)
                })
                .await
            }
            Request::Unlock(password) => slowly(move || Runtime::open(&dir, &password)).await,
            Request::Connect(_) | Request::Core(_) => continue,
        };
        match opened {
            Ok(profile) => return Some(profile),
            Err(e) => error = Some(e),
        }
    }
}

/// Asked once, at the first start of a profile, before anything reaches the network:
/// even a first try of a direct connection can show that Tor is used.
async fn ask_connection(
    profile: &OpenProfile,
    requests: &mut Requests,
    show: &impl Fn(Update),
) -> Option<Result<Connection, UserError>> {
    match profile.connection() {
        Ok(Some(connection)) => return Some(Ok(connection)),
        // Unreadable: the Tor screen says so, and asks.
        Err(e) => return Some(Err(e)),
        Ok(None) => {}
    }
    show(Update::Ask(Screen::Connection));
    loop {
        if let Request::Connect(chosen) = requests.recv().await? {
            match profile.set_connection(&chosen) {
                Ok(()) => return Some(Ok(chosen)),
                Err(e) => show(Update::Failed(e)),
            }
        }
    }
}

/// With the choice of the profile. If that fails, only the person decides of another
/// way, a direct connection above all.
async fn start_tor<S: StartTor>(
    dir: &Path,
    profile: &OpenProfile,
    mut connection: Result<Connection, UserError>,
    tor: &S,
    requests: &mut Requests,
    show: &impl Fn(Update),
) -> Option<S::Transport> {
    loop {
        let started = match &connection {
            Ok(chosen) => tor.start(dir, chosen.bridges()).await.map_err(Into::into),
            Err(e) => Err(e.clone()),
        };
        match started {
            Ok(transport) => return Some(transport),
            Err(e) => show(Update::TorFailed(e)),
        }
        connection = loop {
            if let Request::Connect(chosen) = requests.recv().await? {
                break profile.set_connection(&chosen).map(|()| chosen);
            }
        };
    }
}

async fn follow(mut core: RuntimeHandle, mut requests: Requests, show: impl Fn(Update)) {
    loop {
        tokio::select! {
            event = core.events.recv() => match event {
                Some(event) => show(Update::Event(event)),
                None => return show(Update::Stopped(None)),
            },
            request = requests.recv() => {
                let command = match request {
                    Some(Request::Connect(connection)) => {
                        Command::UseBridges(connection.bridges().cloned())
                    }
                    // The profile is open already.
                    Some(Request::Core(command)) => command,
                    Some(Request::Create { .. } | Request::Unlock(_)) => continue,
                    None => break,
                };
                // Closed: the end of the events says so too.
                let _ = core.commands.send(command).await;
            }
        }
    }
    let _ = core.commands.send(Command::Quit).await;
    let closed = async { while core.events.recv().await.is_some() {} };
    let _ = tokio::time::timeout(CLOSING, closed).await;
}
