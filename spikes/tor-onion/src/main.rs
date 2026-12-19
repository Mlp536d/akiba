//! Throwaway spike for Akiba plan 0, task 1 (ADR 0002 and 0011).
//!
//! Questions this program answers, with arti embedded in-process:
//! - can we host an onion service reliably, and how fast is it;
//! - how many "restricted discovery" client keys does a descriptor accept;
//! - can arti bootstrap through bridges (obfs4, Snowflake) driven by lyrebird.
//!
//! Never imported by `crates/`. Output lines starting with `EVENT` or `RESULT`
//! are meant to be parsed by the orchestration subcommands and by the report.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{DataReader, DataStream, DataWriter, StreamPrefs, TorClient};
use clap::{Args, Parser, Subcommand, ValueEnum};
use futures::StreamExt;
use futures::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use safelog::DisplayRedacted;
use tokio::io::AsyncBufReadExt as _;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_guardmgr::VanguardMode;
use tor_hscrypto::pk::{
    HsClientDescEncKey, HsClientDescEncKeypair, HsClientDescEncSecretKey, HsId,
};
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::{HsNickname, handle_rend_requests};
use tor_keymgr::KeystoreSelector;
use tor_llcrypto::pk::curve25519;
use tor_llcrypto::rng::CautiousRng;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

type Client = TorClient<PreferredRuntime>;

/// Longest line the echo protocol accepts, in bytes.
const MAX_LINE: u64 = 64 * 1024;
/// Largest transfer the bulk protocol accepts, in bytes.
const MAX_BULK: usize = 64 * 1024 * 1024;

/// Public obfs4 bridges built into Tor Browser (bridges_list.obfs4.txt),
/// copied on 2026-12-19. They must be refreshed from the official list before
/// any real use.
const OBFS4_BRIDGES: &[&str] = &[
    "obfs4 192.95.36.142:443 CDF2E852BF539B82BD10E27E9115A31734E378C2 cert=qUVQ0srL1JI/vO6V6m/24anYXiJD3QP2HgzUKQtQ7GRqqUvs7P+tG43RtAqdhLOALP7DJQ iat-mode=1",
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 85.31.186.98:443 011F2599C0E9B27EE74B353155E244813763C3E5 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=0",
    "obfs4 85.31.186.26:443 91A6354697E6B02A386312F68D82CF86824D3606 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=0",
    "obfs4 193.11.166.194:27015 2D82C2E354D531A68469ADF7F878FA6060C6BACA cert=4TLQPJrTSaDffMK7Nbao6LC7G9OW/NHkUwIdjLSS3KYf0Nv4/nQiiI8dY2TcsQx01NniOg iat-mode=0",
];

/// Public Snowflake bridges built into Tor Browser (bridges_list.snowflake.txt),
/// copied on 2026-12-19. Snowflake reaches a broker through a CDN and STUN
/// servers outside Tor, by design (conception, section 6.2).
const SNOWFLAKE_BRIDGES: &[&str] = &[
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.net:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478,stun:stun.sonetel.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.voys.nl:3478 utls-imitate=hellorandomizedalpn",
];

#[derive(Parser, Debug)]
#[command(name = "spike-tor", about = "arti onion hosting spike (Akiba plan 0)")]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Debug, Clone)]
struct Global {
    /// Directory holding this instance's arti state and cache (keep it git-ignored).
    #[arg(long, global = true, default_value = "run/default")]
    data_dir: PathBuf,
    /// Bootstrap through bridges instead of directly.
    #[arg(long, global = true, value_enum, default_value_t = BridgeMode::None)]
    bridges: BridgeMode,
    /// Directory holding the lyrebird binary (default: next to this executable).
    #[arg(long, global = true)]
    pt_dir: Option<PathBuf>,
    /// Skip our own check for the lyrebird binary, to observe what arti does without it.
    #[arg(long, global = true)]
    no_pt_precheck: bool,
    /// Give up on bootstrap after this many seconds.
    #[arg(long, global = true, default_value_t = 300)]
    bootstrap_timeout: u64,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum BridgeMode {
    None,
    Obfs4,
    Snowflake,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Bootstrap arti, print the time it took, and exit.
    Bootstrap,
    /// Publish an onion service that echoes every line with its reception time.
    Host(HostArgs),
    /// Measure round trips to an echo service.
    Ping(PingArgs),
    /// Measure throughput to an echo service.
    Bulk(BulkArgs),
    /// Restart a host N times and measure how long until it is reachable again.
    Restarts(RestartArgs),
    /// Try restricted discovery with growing numbers of authorized clients.
    RdSweep(SweepArgs),
}

#[derive(Args, Debug)]
struct HostArgs {
    /// Enable restricted discovery with N generated client keys.
    #[arg(long)]
    restricted: Option<usize>,
    /// Virtual port of the service.
    #[arg(long, default_value_t = 80)]
    port: u16,
    /// Service nickname (a new nickname means a new onion address).
    #[arg(long, default_value = "spike")]
    nickname: String,
    /// Where to write the first client key (default: <data-dir>/client-key.txt).
    #[arg(long)]
    key_out: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
struct ConnectArgs {
    /// Onion address of the service (with or without ".onion").
    address: String,
    /// Virtual port of the service.
    #[arg(long, default_value_t = 80)]
    port: u16,
    /// Restricted discovery key file written by `host --restricted`.
    #[arg(long)]
    client_key: Option<PathBuf>,
    /// Timeout of one connection attempt, in seconds.
    #[arg(long, default_value_t = 120)]
    connect_timeout: u64,
    /// Keep retrying failed connections for this many seconds (0: single attempt).
    #[arg(long, default_value_t = 0)]
    retry_secs: u64,
}

#[derive(Args, Debug)]
struct PingArgs {
    #[command(flatten)]
    conn: ConnectArgs,
    /// Messages per connection.
    #[arg(long, default_value_t = 100)]
    count: usize,
    /// Size of each message in bytes, newline included.
    #[arg(long, default_value_t = 1024)]
    size: usize,
    /// Number of simultaneous connections, each on its own circuit.
    #[arg(long, default_value_t = 1)]
    parallel: usize,
    /// Keep all connections open this many seconds, then check each one still echoes.
    #[arg(long, default_value_t = 0)]
    hold_secs: u64,
}

#[derive(Args, Debug)]
struct BulkArgs {
    #[command(flatten)]
    conn: ConnectArgs,
    /// Bytes sent to the service, then received back.
    #[arg(long, default_value_t = 1_048_576)]
    bytes: usize,
}

#[derive(Args, Debug)]
struct RestartArgs {
    /// Number of host starts.
    #[arg(long, default_value_t = 10)]
    runs: usize,
    /// Data directory of the host instance.
    #[arg(long, default_value = "run/host")]
    host_dir: PathBuf,
    /// A run fails if the service is not reachable within this many seconds.
    #[arg(long, default_value_t = 120)]
    deadline_secs: u64,
    /// Use a new service identity on every run (measures first publication).
    #[arg(long)]
    fresh_identity: bool,
    /// Pause between runs, in seconds.
    #[arg(long, default_value_t = 5)]
    pause_secs: u64,
    /// Use an isolated client handle per run: no onion service state (descriptor,
    /// introduction points) carried over from the previous run.
    #[arg(long)]
    fresh_client: bool,
    /// Keep one client, but put every connection attempt in a new isolation
    /// group (`StreamPrefs::new_isolation_group()`).
    #[arg(long, conflicts_with = "fresh_client")]
    new_group: bool,
    /// Timeout of one connection attempt, in seconds.
    #[arg(long, default_value_t = 60)]
    attempt_timeout: u64,
}

#[derive(Args, Debug)]
struct SweepArgs {
    /// Numbers of authorized clients to try.
    #[arg(long, value_delimiter = ',', default_value = "50,100,200,400,800")]
    sizes: Vec<usize>,
    /// Data directory of the host instance.
    #[arg(long, default_value = "run/host")]
    host_dir: PathBuf,
    /// Data directory of the client that receives the key.
    #[arg(long, default_value = "run/client-key")]
    keyed_dir: PathBuf,
    /// Data directory of the client that never receives any key.
    #[arg(long, default_value = "run/client-nokey")]
    nokey_dir: PathBuf,
    /// How long to wait for the host to report a running or broken service, in seconds.
    #[arg(long, default_value_t = 240)]
    publish_wait_secs: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot build the tokio runtime")?;
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    let t0 = Instant::now();
    match cli.cmd {
        Cmd::Bootstrap => {
            let _client = start_client(&cli.global, t0).await?;
            Ok(())
        }
        Cmd::Host(args) => host(&cli.global, args, t0).await,
        Cmd::Ping(args) => ping(&cli.global, args, t0).await,
        Cmd::Bulk(args) => bulk(&cli.global, args, t0).await,
        Cmd::Restarts(args) => restarts(&cli.global, args, t0).await,
        Cmd::RdSweep(args) => rd_sweep(&cli.global, args, t0).await,
    }
}

// ---------------------------------------------------------------------------
// Common helpers
// ---------------------------------------------------------------------------

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

fn event(t0: Instant, what: &str) {
    println!("EVENT t_ms={} {what}", ms(t0.elapsed()));
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn lyrebird_path(global: &Global) -> Result<PathBuf> {
    let dir = match &global.pt_dir {
        Some(dir) => dir.clone(),
        None => std::env::current_exe()
            .context("cannot locate the current executable")?
            .parent()
            .ok_or_else(|| anyhow!("the executable has no parent directory"))?
            .to_path_buf(),
    };
    let name = if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    };
    Ok(dir.join(name))
}

fn build_config(global: &Global) -> Result<arti_client::TorClientConfig> {
    let state = global.data_dir.join("state");
    let cache = global.data_dir.join("cache");
    std::fs::create_dir_all(&state)
        .with_context(|| format!("cannot create {}", state.display()))?;
    std::fs::create_dir_all(&cache)
        .with_context(|| format!("cannot create {}", cache.display()))?;
    let mut builder = TorClientConfigBuilder::from_directories(&state, &cache);
    // Vanguards "lite" for users (ADR 0002). It is arti's default, set explicitly here.
    builder
        .vanguards()
        .mode(ExplicitOrAuto::Explicit(VanguardMode::Lite));
    builder.address_filter().allow_onion_addrs(true);

    if global.bridges != BridgeMode::None {
        let lyrebird = lyrebird_path(global)?;
        if !global.no_pt_precheck && !lyrebird.is_file() {
            bail!(
                "bridges need lyrebird, not found at {} (it must ship next to the executable)",
                lyrebird.display()
            );
        }
        let (lines, protocol) = match global.bridges {
            BridgeMode::Obfs4 => (OBFS4_BRIDGES, "obfs4"),
            BridgeMode::Snowflake => (SNOWFLAKE_BRIDGES, "snowflake"),
            BridgeMode::None => unreachable!("checked above"),
        };
        for line in lines {
            let bridge: BridgeConfigBuilder = line
                .parse()
                .with_context(|| format!("bad bridge line: {line}"))?;
            builder.bridges().bridges().push(bridge);
        }
        builder.bridges().enabled(BoolOrAuto::Explicit(true));
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(vec![protocol.parse().context("bad transport name")?])
            .path(CfgPath::new_literal(lyrebird))
            .run_on_startup(true);
        builder.bridges().transports().push(transport);
    }
    builder.build().context("invalid arti configuration")
}

async fn start_client(global: &Global, t0: Instant) -> Result<Arc<Client>> {
    let config = build_config(global)?;
    let client = TorClient::builder()
        .config(config)
        .create_unbootstrapped()
        .context("cannot create the arti client")?;
    event(t0, "client_created");
    let timeout = Duration::from_secs(global.bootstrap_timeout);
    match tokio::time::timeout(timeout, client.bootstrap()).await {
        Ok(result) => result.context("bootstrap failed")?,
        Err(_) => bail!(
            "bootstrap timed out after {} s, last status: {}",
            global.bootstrap_timeout,
            client.bootstrap_status()
        ),
    }
    event(t0, "bootstrapped");
    println!(
        "RESULT bootstrap_ms={} bridges={:?}",
        ms(t0.elapsed()),
        global.bridges
    );
    Ok(client)
}

fn parse_hsid(address: &str) -> Result<HsId> {
    let full = if address.ends_with(".onion") {
        address.to_string()
    } else {
        format!("{address}.onion")
    };
    HsId::from_str(&full).with_context(|| format!("not a v3 onion address: {address}"))
}

fn onion_host(address: &str) -> String {
    if address.ends_with(".onion") {
        address.to_string()
    } else {
        format!("{address}.onion")
    }
}

/// Percentile by nearest rank, on a sorted slice.
fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn summary(label: &str, values: &mut [Duration]) {
    values.sort();
    if values.is_empty() {
        println!("RESULT {label}_n=0");
        return;
    }
    println!(
        "RESULT {label}_n={} {label}_p50_ms={} {label}_p95_ms={} {label}_max_ms={} {label}_min_ms={}",
        values.len(),
        ms(percentile(values, 50.0)),
        ms(percentile(values, 95.0)),
        ms(*values.last().unwrap_or(&Duration::ZERO)),
        ms(values[0]),
    );
}

/// Read one line, refusing lines longer than `MAX_LINE`.
async fn read_line<R: futures::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = (&mut *reader)
        .take(MAX_LINE)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        bail!("line too long or truncated");
    }
    Ok(Some(buf))
}

// ---------------------------------------------------------------------------
// host
// ---------------------------------------------------------------------------

struct Counters {
    active: AtomicUsize,
    peak: AtomicUsize,
    total: AtomicUsize,
}

async fn host(global: &Global, args: HostArgs, t0: Instant) -> Result<()> {
    let client = start_client(global, t0).await?;

    let nickname = HsNickname::new(args.nickname.clone()).context("bad service nickname")?;
    let mut svc = OnionServiceConfigBuilder::default();
    svc.nickname(nickname);

    let mut first_secret: Option<HsClientDescEncSecretKey> = None;
    if let Some(n) = args.restricted {
        if n == 0 {
            bail!("--restricted needs at least one key");
        }
        let rd = svc.restricted_discovery();
        rd.enabled(true);
        let mut rng = CautiousRng;
        for i in 0..n {
            let keypair = HsClientDescEncKeypair::generate(&mut rng);
            let nick = HsClientNickname::from_str(&format!("client-{i:04}"))
                .map_err(|e| anyhow!("bad client nickname: {e}"))?;
            rd.static_keys()
                .access()
                .push((nick, HsClientDescEncKey::from(&keypair)));
            if i == 0 {
                let bytes = keypair.secret().as_ref().to_bytes();
                first_secret = Some(HsClientDescEncSecretKey::from(
                    curve25519::StaticSecret::from(bytes),
                ));
            }
        }
        event(t0, &format!("restricted_keys n={n}"));
    }
    let svc_config = svc.build().context("invalid onion service configuration")?;

    let launched = client
        .launch_onion_service(svc_config)
        .context("cannot launch the onion service")?;
    let Some((service, rend_requests)) = launched else {
        bail!("the onion service is disabled in its configuration");
    };
    event(t0, "launched");
    let hsid = service
        .onion_address()
        .ok_or_else(|| anyhow!("the service has no onion address"))?;
    let address = hsid.display_unredacted().to_string();
    event(t0, &format!("address={address}"));

    if let Some(secret) = first_secret {
        let path = args
            .key_out
            .clone()
            .unwrap_or_else(|| global.data_dir.join("client-key.txt"));
        let encoded = data_encoding::BASE32_NOPAD.encode(&secret.as_ref().to_bytes());
        let label = address.trim_end_matches(".onion");
        std::fs::write(&path, format!("{label}:descriptor:x25519:{encoded}\n"))
            .with_context(|| format!("cannot write {}", path.display()))?;
        event(t0, &format!("key_file={}", path.display()));
    }

    // Report every change of the service state, with its current problem.
    let mut status_events = service.status_events();
    tokio::spawn(async move {
        let mut last = String::new();
        while let Some(status) = status_events.next().await {
            let state = format!("{:?}", status.state());
            let problem = status
                .current_problem()
                .map(|p| format!("{p:?}"))
                .unwrap_or_default();
            let line = format!("state={state} problem={}", problem.replace('\n', " "));
            if line != last {
                event(t0, &line);
                last = line;
            }
        }
    });

    let counters = Arc::new(Counters {
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        total: AtomicUsize::new(0),
    });
    let port = args.port;
    let mut stream_requests = Box::pin(handle_rend_requests(rend_requests));
    while let Some(request) = stream_requests.next().await {
        let wanted = matches!(request.request(), IncomingStreamRequest::Begin(begin) if begin.port().get() == port);
        if !wanted {
            let _ = request.shutdown_circuit();
            continue;
        }
        let counters = Arc::clone(&counters);
        tokio::spawn(async move {
            let stream = match request.accept(Connected::new_empty()).await {
                Ok(stream) => stream,
                Err(e) => {
                    event(t0, &format!("accept_failed err={e}"));
                    return;
                }
            };
            let total = counters.total.fetch_add(1, Ordering::SeqCst) + 1;
            let active = counters.active.fetch_add(1, Ordering::SeqCst) + 1;
            let peak = counters
                .peak
                .fetch_max(active, Ordering::SeqCst)
                .max(active);
            if total == 1 {
                event(t0, "first_stream");
            }
            event(
                t0,
                &format!("conn_open active={active} peak={peak} total={total}"),
            );
            if let Err(e) = serve(stream).await {
                event(t0, &format!("conn_error err={e}"));
            }
            let active = counters.active.fetch_sub(1, Ordering::SeqCst) - 1;
            event(t0, &format!("conn_close active={active}"));
        });
    }
    event(t0, "rend_stream_ended");
    drop(service);
    Ok(())
}

/// Serve one connection: `ECHO` (one reply per line) or `BULK <n>` (throughput).
async fn serve(stream: DataStream) -> Result<()> {
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);
    let Some(header) = read_line(&mut reader).await? else {
        return Ok(());
    };
    let header = String::from_utf8_lossy(&header).trim().to_string();
    if header == "ECHO" {
        while let Some(line) = read_line(&mut reader).await? {
            let mut reply = format!("{} ", unix_ms()).into_bytes();
            reply.extend_from_slice(&line);
            writer.write_all(&reply).await?;
            writer.flush().await?;
        }
        Ok(())
    } else if let Some(n) = header.strip_prefix("BULK ") {
        let n: usize = n.parse().context("bad BULK size")?;
        if n > MAX_BULK {
            bail!("BULK size over the limit");
        }
        let mut remaining = n;
        let mut buf = vec![0u8; 16 * 1024];
        while remaining > 0 {
            let chunk = remaining.min(buf.len());
            reader.read_exact(&mut buf[..chunk]).await?;
            remaining -= chunk;
        }
        writer.write_all(b"OK\n").await?;
        writer.flush().await?;
        let pattern = vec![b'k'; 16 * 1024];
        let mut remaining = n;
        while remaining > 0 {
            let chunk = remaining.min(pattern.len());
            writer.write_all(&pattern[..chunk]).await?;
            remaining -= chunk;
        }
        writer.flush().await?;
        // Wait for the client to close.
        let mut sink = [0u8; 64];
        while reader.read(&mut sink).await? > 0 {}
        Ok(())
    } else {
        bail!("unknown request header")
    }
}

// ---------------------------------------------------------------------------
// Client side
// ---------------------------------------------------------------------------

/// Install (or remove) the restricted discovery key for `hsid` in the client keystore.
fn setup_client_key(client: &Client, hsid: HsId, key_file: Option<&Path>) -> Result<()> {
    // Start from a clean slate, so that "no key" really means no key.
    let _ = client
        .remove_service_discovery_key(KeystoreSelector::Primary, hsid)
        .context("cannot remove the previous discovery key")?;
    let Some(path) = key_file else {
        return Ok(());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let text = text.trim();
    let mut parts = text.splitn(4, ':');
    let (Some(label), Some("descriptor"), Some("x25519"), Some(encoded)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("key file must look like <address>:descriptor:x25519:<base32 secret>");
    };
    let expected = hsid.display_unredacted().to_string();
    if expected.trim_end_matches(".onion") != label {
        bail!("the key file is for another service");
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(encoded.to_uppercase().as_bytes())
        .context("bad base32 in the key file")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("the secret key must be 32 bytes"))?;
    let secret = HsClientDescEncSecretKey::from(curve25519::StaticSecret::from(bytes));
    client
        .insert_service_discovery_key(KeystoreSelector::Primary, hsid, secret)
        .context("cannot insert the discovery key")?;
    Ok(())
}

async fn connect_once(client: &Client, conn: &ConnectArgs, isolate: bool) -> Result<DataStream> {
    let mut prefs = StreamPrefs::new();
    if isolate {
        prefs.isolate_every_stream();
    }
    connect_with(client, conn, prefs).await
}

async fn connect_with(
    client: &Client,
    conn: &ConnectArgs,
    mut prefs: StreamPrefs,
) -> Result<DataStream> {
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    let host = onion_host(&conn.address);
    let attempt = client.connect_with_prefs((host.as_str(), conn.port), &prefs);
    match tokio::time::timeout(Duration::from_secs(conn.connect_timeout), attempt).await {
        Ok(result) => Ok(result?),
        Err(_) => bail!(
            "connection attempt timed out after {} s",
            conn.connect_timeout
        ),
    }
}

/// Connect, retrying for `retry_secs`. Returns the stream, the time it took and the attempts.
async fn connect_retry(
    client: &Client,
    conn: &ConnectArgs,
    isolate: bool,
) -> (Result<DataStream>, Duration, usize) {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(conn.retry_secs);
    let mut attempts = 0;
    loop {
        attempts += 1;
        match connect_once(client, conn, isolate).await {
            Ok(stream) => return (Ok(stream), start.elapsed(), attempts),
            Err(e) => {
                if Instant::now() >= deadline {
                    return (Err(e), start.elapsed(), attempts);
                }
                eprintln!("connect attempt {attempts} failed: {e:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

struct EchoSession {
    reader: BufReader<DataReader>,
    writer: DataWriter,
}

impl EchoSession {
    async fn start(stream: DataStream) -> Result<Self> {
        let (reader, mut writer) = stream.split();
        writer.write_all(b"ECHO\n").await?;
        writer.flush().await?;
        Ok(Self {
            reader: BufReader::new(reader),
            writer,
        })
    }

    /// Send one message of `size` bytes and wait for its echo.
    async fn round_trip(&mut self, size: usize, seq: usize) -> Result<Duration> {
        let mut msg = format!("{seq:08} ").into_bytes();
        msg.resize(size.max(10) - 1, b'x');
        msg.push(b'\n');
        let start = Instant::now();
        self.writer.write_all(&msg).await?;
        self.writer.flush().await?;
        let reply = read_line(&mut self.reader)
            .await?
            .ok_or_else(|| anyhow!("connection closed by the service"))?;
        let rtt = start.elapsed();
        if !reply.ends_with(&msg) {
            bail!("echo mismatch");
        }
        Ok(rtt)
    }
}

async fn ping(global: &Global, args: PingArgs, t0: Instant) -> Result<()> {
    let client = start_client(global, t0).await?;
    let hsid = parse_hsid(&args.conn.address)?;
    setup_client_key(&client, hsid, args.conn.client_key.as_deref())?;

    let parallel = args.parallel.max(1);
    let isolate = parallel > 1;
    let (connected_tx, mut connected_rx) = tokio::sync::mpsc::channel::<bool>(parallel);
    let (go_tx, go_rx) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::new();
    for _ in 0..parallel {
        let client = Arc::clone(&client);
        let conn = args.conn.clone();
        let connected_tx = connected_tx.clone();
        let mut go_rx = go_rx.clone();
        let (count, size, hold) = (args.count, args.size, args.hold_secs);
        tasks.push(tokio::spawn(async move {
            let (stream, connect_time, attempts) = connect_retry(&client, &conn, isolate).await;
            let stream = match stream {
                Ok(stream) => {
                    let _ = connected_tx.send(true).await;
                    stream
                }
                Err(e) => {
                    let _ = connected_tx.send(false).await;
                    return ConnOutcome::failed(format!("{e:#}"), connect_time, attempts);
                }
            };
            let _ = go_rx.wait_for(|go| *go).await;
            let mut outcome = ConnOutcome::connected(connect_time, attempts);
            let mut session = match EchoSession::start(stream).await {
                Ok(s) => s,
                Err(e) => {
                    outcome.error = Some(format!("{e:#}"));
                    return outcome;
                }
            };
            for seq in 0..count {
                match session.round_trip(size, seq).await {
                    Ok(rtt) => outcome.rtts.push(rtt),
                    Err(e) => {
                        outcome.error = Some(format!("{e:#}"));
                        return outcome;
                    }
                }
            }
            if hold > 0 {
                tokio::time::sleep(Duration::from_secs(hold)).await;
                match session.round_trip(size, count).await {
                    Ok(rtt) => {
                        outcome.rtts.push(rtt);
                        outcome.alive_after_hold = true;
                    }
                    Err(e) => outcome.error = Some(format!("after hold: {e:#}")),
                }
            }
            outcome
        }));
    }
    drop(connected_tx);

    let mut connected = 0;
    let mut failed = 0;
    while let Some(ok) = connected_rx.recv().await {
        if ok {
            connected += 1;
        } else {
            failed += 1;
        }
        if connected + failed == parallel {
            break;
        }
    }
    event(
        t0,
        &format!("all_connect_attempts_done connected={connected} failed={failed}"),
    );
    let _ = go_tx.send(true);

    let mut connect_times = Vec::new();
    let mut rtts = Vec::new();
    let mut errors = Vec::new();
    let mut complete = 0;
    let mut alive = 0;
    let mut attempts_total = 0;
    for task in tasks {
        let outcome = task.await.context("connection task panicked")?;
        attempts_total += outcome.attempts;
        if outcome.connected {
            connect_times.push(outcome.connect_time);
        }
        if outcome.connected && outcome.error.is_none() {
            complete += 1;
        }
        if outcome.alive_after_hold {
            alive += 1;
        }
        rtts.extend(outcome.rtts);
        if let Some(e) = outcome.error {
            errors.push(e);
        }
    }
    println!(
        "RESULT parallel={parallel} connected={connected} complete={complete} alive_after_hold={alive} hold_secs={} attempts={attempts_total} errors={}",
        args.hold_secs,
        errors.len()
    );
    summary("connect", &mut connect_times);
    summary("rtt", &mut rtts);
    errors.sort();
    errors.dedup();
    for e in errors.iter().take(10) {
        println!("ERROR {e}");
    }
    if complete == 0 {
        bail!("no connection completed");
    }
    Ok(())
}

struct ConnOutcome {
    connected: bool,
    connect_time: Duration,
    attempts: usize,
    rtts: Vec<Duration>,
    alive_after_hold: bool,
    error: Option<String>,
}

impl ConnOutcome {
    fn failed(error: String, connect_time: Duration, attempts: usize) -> Self {
        Self {
            connected: false,
            connect_time,
            attempts,
            rtts: Vec::new(),
            alive_after_hold: false,
            error: Some(error),
        }
    }

    fn connected(connect_time: Duration, attempts: usize) -> Self {
        Self {
            connected: true,
            connect_time,
            attempts,
            rtts: Vec::new(),
            alive_after_hold: false,
            error: None,
        }
    }
}

async fn bulk(global: &Global, args: BulkArgs, t0: Instant) -> Result<()> {
    if args.bytes > MAX_BULK {
        bail!("at most {MAX_BULK} bytes");
    }
    let client = start_client(global, t0).await?;
    let hsid = parse_hsid(&args.conn.address)?;
    setup_client_key(&client, hsid, args.conn.client_key.as_deref())?;
    let (stream, connect_time, _) = connect_retry(&client, &args.conn, false).await;
    let stream = stream?;
    println!("RESULT connect_ms={}", ms(connect_time));
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);

    let start = Instant::now();
    writer
        .write_all(format!("BULK {}\n", args.bytes).as_bytes())
        .await?;
    let chunk = vec![b'n'; 16 * 1024];
    let mut remaining = args.bytes;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        writer.write_all(&chunk[..n]).await?;
        remaining -= n;
    }
    writer.flush().await?;
    let ok = read_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("connection closed before OK"))?;
    if ok != b"OK\n" {
        bail!("unexpected reply to BULK");
    }
    let upload = start.elapsed();

    let start = Instant::now();
    let mut buf = vec![0u8; 16 * 1024];
    let mut remaining = args.bytes;
    while remaining > 0 {
        let n = remaining.min(buf.len());
        reader.read_exact(&mut buf[..n]).await?;
        remaining -= n;
    }
    let download = start.elapsed();
    writer.close().await?;

    let kib = args.bytes as f64 / 1024.0;
    println!(
        "RESULT bytes={} upload_ms={} upload_kib_s={:.1} download_ms={} download_kib_s={:.1}",
        args.bytes,
        ms(upload),
        kib / upload.as_secs_f64(),
        ms(download),
        kib / download.as_secs_f64()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Orchestration: restarts and restricted discovery sweep
// ---------------------------------------------------------------------------

/// A child `spike-tor` process whose `EVENT` lines are collected.
struct Child {
    child: tokio::process::Child,
    lines: tokio::sync::mpsc::UnboundedReceiver<(Instant, String)>,
    seen: Vec<(Instant, String)>,
}

impl Child {
    fn spawn(args: &[String], log: &Path) -> Result<Self> {
        let exe = std::env::current_exe().context("cannot locate the current executable")?;
        let log_file = std::fs::File::create(log)
            .with_context(|| format!("cannot create {}", log.display()))?;
        let mut child = tokio::process::Command::new(exe)
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(log_file)
            .kill_on_drop(true)
            .spawn()
            .context("cannot spawn a child spike-tor")?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx.send((Instant::now(), line)).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            lines: rx,
            seen: Vec::new(),
        })
    }

    /// Wait until a line containing `needle` arrives, or the deadline passes.
    async fn wait_for(&mut self, needles: &[&str], deadline: Instant) -> Option<String> {
        if let Some((_, line)) = self
            .seen
            .iter()
            .find(|(_, l)| needles.iter().any(|n| l.contains(n)))
        {
            return Some(line.clone());
        }
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            match tokio::time::timeout(deadline - now, self.lines.recv()).await {
                Ok(Some((at, line))) => {
                    self.seen.push((at, line.clone()));
                    if needles.iter().any(|n| line.contains(n)) {
                        return Some(line);
                    }
                }
                Ok(None) | Err(_) => return None,
            }
        }
    }

    fn drain(&mut self) {
        while let Ok(item) = self.lines.try_recv() {
            self.seen.push(item);
        }
    }

    /// The child's own `t_ms` for the first line containing `needle`.
    fn t_ms(&self, needle: &str) -> Option<u128> {
        self.seen
            .iter()
            .find(|(_, l)| l.contains(needle))
            .and_then(|(_, l)| field(l, "t_ms"))
            .and_then(|v| v.parse().ok())
    }

    async fn stop(mut self) -> Vec<(Instant, String)> {
        let _ = self.child.kill().await;
        self.drain();
        self.seen
    }
}

fn field(line: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|w| w.strip_prefix(prefix.as_str()).map(str::to_string))
}

fn global_args(global: &Global, data_dir: &Path) -> Vec<String> {
    let mut args = vec![
        "--data-dir".to_string(),
        data_dir.display().to_string(),
        "--bootstrap-timeout".to_string(),
        global.bootstrap_timeout.to_string(),
    ];
    if global.bridges != BridgeMode::None {
        args.push("--bridges".into());
        args.push(format!("{:?}", global.bridges).to_lowercase());
    }
    args
}

fn unique_suffix() -> String {
    format!("{:x}", unix_ms() % 0xff_ffff)
}

async fn restarts(global: &Global, args: RestartArgs, t0: Instant) -> Result<()> {
    let client = start_client(global, t0).await?;
    let logs = global.data_dir.join("logs");
    std::fs::create_dir_all(&logs)?;
    let deadline_len = Duration::from_secs(args.deadline_secs);
    let mut successes = 0;
    let mut reach_times = Vec::new();
    for run in 0..args.runs {
        let nickname = if args.fresh_identity {
            format!("fresh-{run}-{}", unique_suffix())
        } else {
            "spike".to_string()
        };
        let mut child_args = global_args(global, &args.host_dir);
        child_args.extend(["host".into(), "--nickname".into(), nickname]);
        let spawned = Instant::now();
        let deadline = spawned + deadline_len;
        let mut host = Child::spawn(&child_args, &logs.join(format!("restart-{run}.log")))?;
        let address = host
            .wait_for(&["address="], deadline)
            .await
            .and_then(|l| field(&l, "address"));
        let mut outcome = "no_address".to_string();
        let mut reach: Option<Duration> = None;
        let mut attempts = 0;
        if let Some(address) = address {
            let hsid = parse_hsid(&address)?;
            let run_client = if args.fresh_client {
                client.isolated_client()
            } else {
                Arc::clone(&client)
            };
            setup_client_key(&run_client, hsid, None)?;
            outcome = "timeout".into();
            while Instant::now() < deadline {
                attempts += 1;
                let remaining = deadline.saturating_duration_since(Instant::now());
                let conn = ConnectArgs {
                    address: address.clone(),
                    port: 80,
                    client_key: None,
                    connect_timeout: remaining.as_secs().clamp(1, args.attempt_timeout),
                    retry_secs: 0,
                };
                let mut prefs = StreamPrefs::new();
                if args.new_group {
                    prefs.new_isolation_group();
                }
                match connect_with(&run_client, &conn, prefs).await {
                    Ok(stream) => {
                        let ok = async {
                            let mut s = EchoSession::start(stream).await?;
                            s.round_trip(1024, 0).await
                        }
                        .await;
                        match ok {
                            Ok(_) => {
                                reach = Some(spawned.elapsed());
                                outcome = "ok".into();
                                break;
                            }
                            Err(e) => eprintln!("run {run}: echo failed: {e:#}"),
                        }
                    }
                    Err(e) => eprintln!("run {run}: attempt {attempts} failed: {e:#}"),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        host.drain();
        let boot = host.t_ms("bootstrapped");
        let launched = host.t_ms("launched");
        let running = host.t_ms("state=Running");
        let degraded = host.t_ms("state=DegradedReachable");
        let first = host.t_ms("first_stream");
        let within = reach.is_some_and(|r| r <= deadline_len);
        if within {
            successes += 1;
        }
        if let Some(r) = reach {
            reach_times.push(r);
        }
        println!(
            "RUN run={run} outcome={outcome} within_deadline={within} reach_ms={} attempts={attempts} host_bootstrap_ms={} host_launched_ms={} host_running_ms={} host_degraded_reachable_ms={} host_first_stream_ms={} publish_to_first_stream_ms={}",
            reach.map(|r| ms(r).to_string()).unwrap_or("-".into()),
            opt(boot),
            opt(launched),
            opt(running),
            opt(degraded),
            opt(first),
            match (launched, first) {
                (Some(l), Some(f)) => (f.saturating_sub(l)).to_string(),
                _ => "-".into(),
            }
        );
        host.stop().await;
        tokio::time::sleep(Duration::from_secs(args.pause_secs)).await;
    }
    println!(
        "RESULT runs={} reachable_within_{}s={successes}",
        args.runs, args.deadline_secs
    );
    summary("reach", &mut reach_times);
    Ok(())
}

fn opt(v: Option<u128>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
}

async fn run_child_to_end(
    args: &[String],
    log: &Path,
    limit: Duration,
) -> Result<(bool, Vec<String>)> {
    let mut child = Child::spawn(args, log)?;
    let status = tokio::time::timeout(limit, child.child.wait()).await;
    let ok = matches!(status, Ok(Ok(s)) if s.success());
    let seen = child.stop().await;
    Ok((ok, seen.into_iter().map(|(_, l)| l).collect()))
}

async fn rd_sweep(global: &Global, args: SweepArgs, t0: Instant) -> Result<()> {
    let logs = global.data_dir.join("logs");
    std::fs::create_dir_all(&logs)?;
    for n in &args.sizes {
        let n = *n;
        let nickname = format!("rd{n}-{}", unique_suffix());
        let key_file = logs.join(format!("client-key-{n}.txt"));
        let mut host_args = global_args(global, &args.host_dir);
        host_args.extend([
            "host".into(),
            "--nickname".into(),
            nickname,
            "--restricted".into(),
            n.to_string(),
            "--key-out".into(),
            key_file.display().to_string(),
        ]);
        let start = Instant::now();
        let deadline = start + Duration::from_secs(args.publish_wait_secs);
        let mut host = Child::spawn(&host_args, &logs.join(format!("rd-host-{n}.log")))?;
        let address = host
            .wait_for(&["address="], deadline)
            .await
            .and_then(|l| field(&l, "address"));
        let Some(address) = address else {
            println!("SWEEP n={n} outcome=no_address");
            host.stop().await;
            continue;
        };
        // Wait for the publisher to settle: running, or a problem reported.
        let state_line = host
            .wait_for(
                &[
                    "state=Running",
                    "state=Broken",
                    "state=DegradedUnreachable",
                    "HsDescTooLong",
                ],
                deadline,
            )
            .await
            .unwrap_or_else(|| "none".into());
        let state_at = ms(start.elapsed());
        event(t0, &format!("sweep n={n} host_state_line=[{state_line}]"));

        // 1. A client that never had a key must not reach the service.
        let mut nokey_args = global_args(global, &args.nokey_dir);
        nokey_args.extend([
            "ping".into(),
            address.clone(),
            "--count".into(),
            "3".into(),
            "--connect-timeout".into(),
            "90".into(),
        ]);
        let (nokey_ok, nokey_lines) = run_child_to_end(
            &nokey_args,
            &logs.join(format!("rd-nokey-{n}.log")),
            Duration::from_secs(400),
        )
        .await?;

        // 2. A client with the first key should reach it.
        let mut key_args = global_args(global, &args.keyed_dir);
        key_args.extend([
            "ping".into(),
            address.clone(),
            "--count".into(),
            "5".into(),
            "--client-key".into(),
            key_file.display().to_string(),
            "--connect-timeout".into(),
            "90".into(),
            "--retry-secs".into(),
            "180".into(),
        ]);
        let key_start = Instant::now();
        let (key_ok, key_lines) = run_child_to_end(
            &key_args,
            &logs.join(format!("rd-key-{n}.log")),
            Duration::from_secs(600),
        )
        .await?;
        let key_elapsed = ms(key_start.elapsed());

        let seen = host.stop().await;
        let states: Vec<String> = seen
            .iter()
            .filter(|(_, l)| l.contains("state="))
            .map(|(_, l)| l.clone())
            .collect();
        println!(
            "SWEEP n={n} state_wait_ms={state_at} nokey_reached={nokey_ok} key_reached={key_ok} key_elapsed_ms={key_elapsed}"
        );
        for l in key_lines
            .iter()
            .chain(nokey_lines.iter())
            .filter(|l| l.starts_with("RESULT") || l.starts_with("ERROR"))
        {
            println!("  child: {l}");
        }
        for l in states {
            println!("  host: {l}");
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Ok(())
}
