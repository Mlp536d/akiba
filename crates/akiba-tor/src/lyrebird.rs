//! lyrebird, launched by Akiba rather than by arti: arti 0.49 starts the program
//! of a managed transport without `CREATE_NO_WINDOW`, and Windows then opens a
//! console for it, which stops the bridges when closed.
//!
//! Here Akiba speaks the client side of Tor's pt-spec to lyrebird, and arti sees a
//! transport it does not manage: a relay on the loopback whose address stays the
//! same when lyrebird is launched again. The bridges' arguments (`cert=`, `url=`,
//! ...) still go to lyrebird from arti, in the SOCKS 5 handshake that the relay
//! passes on untouched.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::bridges::BridgeKind;

/// Longest line read from lyrebird, end of line included.
const MAX_LINE: usize = 1024;
/// Lines read up to `CMETHODS DONE`, logs and status included.
const MAX_LINES: usize = 64;
/// Launches again in a row before giving up.
const RELAUNCHES: u32 = 4;
/// A run this long counts as a success: the next end starts the count over.
const STEADY: Duration = Duration::from_secs(60);
/// Connections from arti relayed at once.
const MAX_RELAYED: usize = 64;
/// After a failed `accept`, such as when no file handle is left.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Windows: the program gets no console, rather than a new one.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The program and its place on disk.
#[derive(Clone, Debug)]
pub(crate) struct Launcher {
    pub(crate) program: PathBuf,
    /// `TOR_PT_STATE_LOCATION`: where arti had it lyrebird keep its files.
    pub(crate) state: PathBuf,
    pub(crate) timing: Timing,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    /// From the launch to `CMETHODS DONE`.
    pub(crate) handshake: Duration,
    /// Before the first launch again, doubled for each next one.
    pub(crate) pause: Duration,
    /// How long a connection from arti waits for lyrebird to be ready.
    pub(crate) wait: Duration,
}

impl Timing {
    pub(crate) const DEFAULT: Timing = Timing {
        handshake: Duration::from_secs(30),
        pause: Duration::from_secs(1),
        wait: Duration::from_secs(60),
    };
}

/// Why lyrebird is not, or no longer, ready. Never its own words: they may hold
/// a bridge's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Spawn,
    /// `VERSION-ERROR`, or another version than 1.
    Version,
    /// `ENV-ERROR`.
    Env,
    /// `CMETHOD-ERROR` for our transport, or no SOCKS 5 method for it.
    Method,
    /// Not what pt-spec allows.
    Protocol,
    LineTooLong,
    /// Its proxy is not on the loopback.
    NotLocal,
    Timeout,
    /// It closed its output before `CMETHODS DONE`.
    Closed,
    /// It ended after it was ready.
    Exited,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Failure::Spawn => "could not be launched",
            Failure::Version => "speaks another version",
            Failure::Env => "refused its environment",
            Failure::Method => "refused the transport",
            Failure::Protocol => "broke the protocol",
            Failure::LineTooLong => "wrote a line too long",
            Failure::NotLocal => "gave an address outside this computer",
            Failure::Timeout => "did not answer in time",
            Failure::Closed => "closed its output",
            Failure::Exited => "ended",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Starting,
    Ready {
        socks: SocketAddr,
        pid: Option<u32>,
    },
    /// Given up: only a new [`Lyrebird`] tries again.
    Stopped(Failure),
}

/// lyrebird for one kind of bridge, launched again when it ends (at most
/// [`RELAUNCHES`] times in a row). Dropping it stops it.
pub(crate) struct Lyrebird {
    relay: SocketAddr,
    #[cfg(test)]
    state: watch::Receiver<State>,
    /// Aborted when dropped, which kills the program.
    _tasks: JoinSet<()>,
}

impl Lyrebird {
    /// `on_stop` is called once lyrebird is given up. Must be called within a
    /// Tokio runtime.
    pub(crate) fn start(
        launcher: Launcher,
        kind: BridgeKind,
        on_stop: impl FnOnce(Failure) + Send + 'static,
    ) -> io::Result<Lyrebird> {
        tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let relay = listener.local_addr()?;
        let wait = launcher.timing.wait;
        let (report, state) = watch::channel(State::Starting);
        let mut tasks = JoinSet::new();
        tasks.spawn(supervise(launcher, kind, report, on_stop));
        tasks.spawn(relay_all(listener, state.clone(), wait));
        Ok(Lyrebird {
            relay,
            #[cfg(test)]
            state,
            _tasks: tasks,
        })
    }

    /// Where arti reaches lyrebird.
    pub(crate) fn relay(&self) -> SocketAddr {
        self.relay
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> watch::Receiver<State> {
        self.state.clone()
    }
}

/// Up to `CMETHODS DONE`: the SOCKS 5 address of `kind`.
async fn handshake<R: AsyncBufRead + Unpin>(
    out: &mut R,
    kind: BridgeKind,
) -> Result<SocketAddr, Failure> {
    let mut version = false;
    let mut socks = None;
    for _ in 0..MAX_LINES {
        let line = read_line(out).await?;
        let mut words = line.split(' ');
        let keyword = words.next().unwrap_or_default();
        match (keyword, version) {
            ("VERSION-ERROR", _) => return Err(Failure::Version),
            ("ENV-ERROR", _) => return Err(Failure::Env),
            ("VERSION", false) => {
                if words.next() != Some("1") || words.next().is_some() {
                    return Err(Failure::Protocol);
                }
                version = true;
            }
            ("CMETHOD", true) if words.next() == Some(kind.name()) => {
                if words.next() != Some("socks5") {
                    return Err(Failure::Method);
                }
                // Options may follow (`ARGS:`): none is needed.
                let address = words.next().and_then(|a| a.parse::<SocketAddr>().ok());
                let address = address.filter(|a| a.port() != 0).ok_or(Failure::Protocol)?;
                if !address.ip().is_loopback() {
                    return Err(Failure::NotLocal);
                }
                socks = Some(address);
            }
            ("CMETHOD-ERROR", true) if words.next() == Some(kind.name()) => {
                return Err(Failure::Method);
            }
            ("CMETHODS", true) => {
                if words.next() != Some("DONE") || words.next().is_some() {
                    return Err(Failure::Protocol);
                }
                return socks.ok_or(Failure::Method);
            }
            // Another transport's.
            ("CMETHOD" | "CMETHOD-ERROR", true) => {}
            ("VERSION" | "CMETHOD" | "CMETHOD-ERROR" | "CMETHODS", _) => {
                return Err(Failure::Protocol);
            }
            // LOG, STATUS and what later versions may add.
            _ => {}
        }
    }
    Err(Failure::Protocol)
}

/// One line, without its end, never longer than [`MAX_LINE`].
async fn read_line<R: AsyncBufRead + Unpin>(out: &mut R) -> Result<String, Failure> {
    let mut line = Vec::new();
    let limit = MAX_LINE as u64;
    let read = (&mut *out).take(limit).read_until(b'\n', &mut line).await;
    let read = read.map_err(|_| Failure::Closed)?;
    if line.last() != Some(&b'\n') {
        return Err(if read == MAX_LINE {
            Failure::LineTooLong
        } else {
            Failure::Closed
        });
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| Failure::Protocol)
}

/// Launches lyrebird as long as it ends, until it is given up.
async fn supervise(
    launcher: Launcher,
    kind: BridgeKind,
    report: watch::Sender<State>,
    on_stop: impl FnOnce(Failure),
) {
    let mut relaunches = 0;
    loop {
        let launched = Instant::now();
        let ended = run(&launcher, kind, &report).await;
        if launched.elapsed() >= STEADY {
            relaunches = 0;
        }
        if relaunches == RELAUNCHES {
            tracing::warn!("lyrebird {}: given up", ended.as_str());
            report.send_replace(State::Stopped(ended));
            on_stop(ended);
            return;
        }
        tracing::info!("lyrebird {}: launched again", ended.as_str());
        report.send_replace(State::Starting);
        tokio::time::sleep(launcher.timing.pause * 2u32.pow(relaunches)).await;
        relaunches += 1;
    }
}

/// One launch, to its end. lyrebird is killed when this returns, if it still runs.
async fn run(launcher: &Launcher, kind: BridgeKind, report: &watch::Sender<State>) -> Failure {
    let Ok(mut child) = command(launcher, kind).spawn() else {
        return Failure::Spawn;
    };
    // Kept open to the end: lyrebird stops once it closes, and tokio's `wait`
    // would close it.
    let _stdin = child.stdin.take();
    let Some(stdout) = child.stdout.take() else {
        return Failure::Spawn;
    };
    let mut stdout = BufReader::new(stdout);
    let said = tokio::time::timeout(launcher.timing.handshake, handshake(&mut stdout, kind));
    let socks = match said.await {
        Ok(Ok(socks)) => socks,
        Ok(Err(failure)) => return failure,
        Err(_) => return Failure::Timeout,
    };
    report.send_replace(State::Ready {
        socks,
        pid: child.id(),
    });
    // Read to its end, unseen: a full pipe would stop lyrebird.
    let mut sink = tokio::io::sink();
    let drain = tokio::io::copy(&mut stdout, &mut sink);
    let _ = tokio::join!(drain, child.wait());
    Failure::Exited
}

fn command(launcher: &Launcher, kind: BridgeKind) -> Command {
    let mut command = Command::new(&launcher.program);
    // Ours only, never one inherited.
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("TOR_PT_") {
            command.env_remove(name);
        }
    }
    command
        .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", kind.name())
        .env("TOR_PT_STATE_LOCATION", &launcher.state)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // What it writes there may hold the bridges' addresses.
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

/// Passes arti's connections on to lyrebird, as they are.
async fn relay_all(listener: TcpListener, state: watch::Receiver<State>, wait: Duration) {
    let mut relayed = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) if relayed.len() < MAX_RELAYED => {
                    relayed.spawn(relay(stream, state.clone(), wait));
                }
                Ok(_) => {}
                Err(_) => tokio::time::sleep(ACCEPT_PAUSE).await,
            },
            Some(_) = relayed.join_next(), if !relayed.is_empty() => {}
        }
    }
}

async fn relay(mut from: TcpStream, mut state: watch::Receiver<State>, wait: Duration) {
    let settled = state.wait_for(|s| !matches!(s, State::Starting));
    let socks = match tokio::time::timeout(wait, settled).await {
        Ok(Ok(state)) => match *state {
            State::Ready { socks, .. } => socks,
            _ => return,
        },
        _ => return,
    };
    let Ok(mut to) = TcpStream::connect(socks).await else {
        return;
    };
    // Each write goes at once, as lyrebird (Go) does: Tor's cells are small.
    let _ = from.set_nodelay(true);
    let _ = to.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
}

#[cfg(test)]
pub(crate) mod fake {
    //! A program that speaks to Akiba as lyrebird does.

    use std::fs;
    use std::path::{Path, PathBuf};

    /// What it does once it has said its lines.
    #[derive(Clone, Copy)]
    pub(crate) enum Then {
        /// Until its standard input closes.
        Wait,
        Exit,
    }

    /// Says `lines`, after noting in `dir` each launch and what it was given.
    pub(crate) fn lyrebird(dir: &Path, lines: &[String], then: Then) -> PathBuf {
        let launches = dir.join("launches.txt");
        #[cfg(windows)]
        {
            let path = dir.join("lyrebird.cmd");
            let note = format!(
                ">>\"{}\" echo %TOR_PT_MANAGED_TRANSPORT_VER%;%TOR_PT_CLIENT_TRANSPORTS%;\
                 %TOR_PT_EXIT_ON_STDIN_CLOSE%;%TOR_PT_STATE_LOCATION%",
                launches.display()
            );
            let says: Vec<String> = lines.iter().map(|line| format!("echo {line}")).collect();
            let then = match then {
                Then::Wait => ":wait\r\nset /p line=\r\nif not errorlevel 1 goto wait\r\n",
                Then::Exit => "exit /b 0\r\n",
            };
            let script = format!("@echo off\r\n{note}\r\n{}\r\n{then}", says.join("\r\n"));
            fs::write(&path, script).unwrap();
            path
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join("lyrebird");
            let note = format!(
                "printf '%s;%s;%s;%s\\n' \"$TOR_PT_MANAGED_TRANSPORT_VER\" \
                 \"$TOR_PT_CLIENT_TRANSPORTS\" \"$TOR_PT_EXIT_ON_STDIN_CLOSE\" \
                 \"$TOR_PT_STATE_LOCATION\" >> '{}'",
                launches.display()
            );
            let says: Vec<String> = lines.iter().map(|line| format!("echo '{line}'")).collect();
            let then = match then {
                Then::Wait => "cat >/dev/null\n",
                Then::Exit => "exit 0\n",
            };
            let script = format!("#!/bin/sh\n{note}\n{}\n{then}", says.join("\n"));
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }

    /// One line per launch: the version, the transports, the exit on stdin
    /// close, the state's place.
    pub(crate) fn launches(dir: &Path) -> Vec<String> {
        match fs::read_to_string(dir.join("launches.txt")) {
            Ok(text) => text.lines().map(|l| l.trim().to_owned()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The lines of a lyrebird that works, with its proxy at `proxy`.
    pub(crate) fn nominal(kind: &str, proxy: std::net::SocketAddr) -> Vec<String> {
        vec![
            "VERSION 1".to_owned(),
            format!("CMETHOD {kind} socks5 {proxy}"),
            "CMETHODS DONE".to_owned(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Then, launches, lyrebird, nominal};
    use super::*;
    use std::path::Path;
    use tempfile::TempDir;
    use tokio::io::AsyncWriteExt;

    const QUICK: Timing = Timing {
        handshake: Duration::from_secs(20),
        pause: Duration::from_millis(10),
        wait: Duration::from_secs(20),
    };

    async fn said(text: &str, kind: BridgeKind) -> Result<SocketAddr, Failure> {
        handshake(&mut text.as_bytes(), kind).await
    }

    #[tokio::test]
    async fn the_address_of_our_transport_is_read() {
        let text = "VERSION 1\r\nLOG SEVERITY=notice MESSAGE=\"hello\"\n\
            CMETHOD snowflake socks5 127.0.0.1:2000\n\
            CMETHOD obfs4 socks5 127.0.0.1:1000 ARGS:x=y\n\
            CMETHODS DONE\n";
        let expected = "127.0.0.1:1000".parse().unwrap();
        assert_eq!(said(text, BridgeKind::Obfs4).await, Ok(expected));
        let v6 = "VERSION 1\nCMETHOD obfs4 socks5 [::1]:1000\nCMETHODS DONE\n";
        assert_eq!(said(v6, BridgeKind::Obfs4).await.unwrap().port(), 1000);
    }

    #[tokio::test]
    async fn what_pt_spec_does_not_allow_is_refused() {
        use Failure as F;
        let long = format!("VERSION 1\nLOG {}\n", "a".repeat(MAX_LINE));
        let chatty = format!("VERSION 1\n{}", "STATUS x\n".repeat(MAX_LINES));
        let cases = [
            ("VERSION-ERROR no-version\n", F::Version),
            ("VERSION 2\n", F::Protocol),
            ("VERSION 1 2\n", F::Protocol),
            ("VERSION 1\nVERSION 1\n", F::Protocol),
            ("ENV-ERROR No TOR_PT_STATE_LOCATION\n", F::Env),
            ("VERSION 1\nENV-ERROR x\n", F::Env),
            ("CMETHOD obfs4 socks5 127.0.0.1:1000\n", F::Protocol),
            ("CMETHODS DONE\n", F::Protocol),
            ("VERSION 1\nCMETHOD-ERROR obfs4 no\n", F::Method),
            (
                "VERSION 1\nCMETHOD obfs4 socks4 127.0.0.1:1000\n",
                F::Method,
            ),
            ("VERSION 1\nCMETHOD obfs4 socks5 nowhere\n", F::Protocol),
            ("VERSION 1\nCMETHOD obfs4 socks5 127.0.0.1:0\n", F::Protocol),
            (
                "VERSION 1\nCMETHOD obfs4 socks5 192.0.2.1:1000\n",
                F::NotLocal,
            ),
            (
                "VERSION 1\nCMETHOD obfs4 socks5 0.0.0.0:1000\n",
                F::NotLocal,
            ),
            ("VERSION 1\nCMETHODS DONE\n", F::Method),
            (
                "VERSION 1\nCMETHOD snowflake socks5 127.0.0.1:1\nCMETHODS DONE\n",
                F::Method,
            ),
            ("VERSION 1\nCMETHODS NOT-DONE\n", F::Protocol),
            (
                "VERSION 1\nCMETHOD obfs4 socks5 127.0.0.1:1000\n",
                F::Closed,
            ),
            ("VERSION 1\nCMETHODS DONE", F::Closed),
            ("", F::Closed),
            ("VERSION \u{fffd}\n", F::Protocol),
            (long.as_str(), F::LineTooLong),
            (chatty.as_str(), F::Protocol),
        ];
        for (text, expected) in cases {
            assert_eq!(
                said(text, BridgeKind::Obfs4).await,
                Err(expected),
                "{text:?}"
            );
        }
        // Not valid UTF-8.
        let bytes: &[u8] = b"VERSION \xff\n";
        let read = handshake(&mut &bytes[..], BridgeKind::Obfs4).await;
        assert_eq!(read, Err(F::Protocol));
    }

    fn launcher(bin: &Path, program: PathBuf, timing: Timing) -> Launcher {
        Launcher {
            program,
            state: bin.join("state"),
            timing,
        }
    }

    async fn settled(lyrebird: &Lyrebird) -> State {
        let mut state = lyrebird.state();
        let settled = state.wait_for(|s| !matches!(s, State::Starting));
        let settled = tokio::time::timeout(Duration::from_secs(60), settled).await;
        *settled.unwrap().unwrap()
    }

    #[tokio::test]
    async fn lyrebird_gets_the_pt_environment_and_arti_reaches_it_through_the_relay() {
        let bin = TempDir::new().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lines = nominal("snowflake", proxy.local_addr().unwrap());
        let program = lyrebird(bin.path(), &lines, Then::Wait);
        let launcher = launcher(bin.path(), program, QUICK);
        let state = launcher.state.display().to_string();
        let lyrebird = Lyrebird::start(launcher, BridgeKind::Snowflake, |_| {}).unwrap();
        assert!(lyrebird.relay().ip().is_loopback());
        let State::Ready { socks, .. } = settled(&lyrebird).await else {
            panic!("not ready")
        };
        assert_eq!(socks, proxy.local_addr().unwrap());
        assert_eq!(launches(bin.path()), [format!("1;snowflake;1;{state}")]);

        let mut arti = TcpStream::connect(lyrebird.relay()).await.unwrap();
        arti.write_all(b"\x05 and the rest").await.unwrap();
        let (mut stream, _) = proxy.accept().await.unwrap();
        let mut got = [0; 14];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"\x05 and the rest");
        stream.write_all(b"back").await.unwrap();
        let mut back = [0; 4];
        arti.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
    }

    #[tokio::test]
    async fn a_lyrebird_that_ends_is_launched_again_a_few_times_then_given_up() {
        let bin = TempDir::new().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lines = nominal("obfs4", proxy.local_addr().unwrap());
        let program = lyrebird(bin.path(), &lines, Then::Exit);
        let (told, stopped) = tokio::sync::oneshot::channel();
        let on_stop = move |failure| told.send(failure).unwrap();
        let launcher = launcher(bin.path(), program, QUICK);
        let lyrebird = Lyrebird::start(launcher, BridgeKind::Obfs4, on_stop).unwrap();
        let mut state = lyrebird.state();
        let given_up = state.wait_for(|s| matches!(s, State::Stopped(_)));
        let given_up = tokio::time::timeout(Duration::from_secs(60), given_up).await;
        assert_eq!(*given_up.unwrap().unwrap(), State::Stopped(Failure::Exited));
        assert_eq!(stopped.await, Ok(Failure::Exited));
        assert_eq!(launches(bin.path()).len(), 1 + RELAUNCHES as usize);
        // arti's connections are then closed at once.
        let mut arti = TcpStream::connect(lyrebird.relay()).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), arti.read_u8());
        assert!(read.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_silent_lyrebird_is_given_up_after_the_delay() {
        let bin = TempDir::new().unwrap();
        let program = lyrebird(bin.path(), &[], Then::Wait);
        let timing = Timing {
            handshake: Duration::from_millis(300),
            ..QUICK
        };
        let lyrebird = Lyrebird::start(
            launcher(bin.path(), program, timing),
            BridgeKind::Obfs4,
            |_| {},
        );
        let lyrebird = lyrebird.unwrap();
        assert_eq!(settled(&lyrebird).await, State::Stopped(Failure::Timeout));
    }

    #[tokio::test]
    async fn a_missing_program_is_given_up() {
        let bin = TempDir::new().unwrap();
        let program = bin.path().join("missing");
        let lyrebird = Lyrebird::start(
            launcher(bin.path(), program, QUICK),
            BridgeKind::Obfs4,
            |_| {},
        );
        assert_eq!(
            settled(&lyrebird.unwrap()).await,
            State::Stopped(Failure::Spawn)
        );
    }

    #[tokio::test]
    async fn lyrebird_stops_with_its_handle() {
        let bin = TempDir::new().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lines = nominal("obfs4", proxy.local_addr().unwrap());
        let program = lyrebird(bin.path(), &lines, Then::Wait);
        let lyrebird = Lyrebird::start(
            launcher(bin.path(), program, QUICK),
            BridgeKind::Obfs4,
            |_| {},
        );
        let lyrebird = lyrebird.unwrap();
        let State::Ready { pid: Some(pid), .. } = settled(&lyrebird).await else {
            panic!("not ready")
        };
        assert!(alive(pid));
        let relay = lyrebird.relay();
        drop(lyrebird);
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive(pid) {
            assert!(Instant::now() < deadline, "lyrebird still runs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Nor does the relay.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(relay).await.is_err());
    }

    /// Whether the process `pid` runs (a zombie does not).
    fn alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let filter = format!("PID eq {pid}");
            let out = std::process::Command::new("tasklist")
                .args(["/FI", &filter, "/NH", "/FO", "CSV"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
        }
        #[cfg(unix)]
        {
            let out = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let stat = String::from_utf8_lossy(&out.stdout);
            let stat = stat.trim();
            !stat.is_empty() && !stat.starts_with('Z')
        }
    }
}
