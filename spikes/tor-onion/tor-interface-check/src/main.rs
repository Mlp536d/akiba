//! Throwaway spike for Akiba plan 0, task 1, step 7: the same `host` and `ping`
//! as `spike-tor`, written against `tor-interface` (Blueprint for Free Speech)
//! in its in-process arti mode (`ArtiClientTorClient`). Never imported by `crates/`.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use tor_interface::arti_client_tor_client::ArtiClientTorClient;
use tor_interface::tor_crypto::{
    Ed25519PrivateKey, V3OnionServiceId, X25519PrivateKey, X25519PublicKey,
};
use tor_interface::tor_provider::{OnionAddr, OnionAddrV3, TargetAddr, TorEvent, TorProvider};

#[derive(Parser)]
struct Cli {
    /// Directory holding this instance's arti state and cache (keep it git-ignored).
    #[arg(long, global = true, default_value = "run/ti-default")]
    data_dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Publish an echo onion service.
    Host {
        /// Enable restricted discovery with N generated client keys.
        #[arg(long)]
        restricted: Option<usize>,
        /// Where to write the first client key.
        #[arg(long)]
        key_out: Option<PathBuf>,
    },
    /// Measure round trips to an echo service.
    Ping {
        /// Service id (56 characters, with or without ".onion").
        address: String,
        #[arg(long, default_value_t = 20)]
        count: usize,
        #[arg(long, default_value_t = 1024)]
        size: usize,
        /// Client key file written by `host --restricted`.
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Keep retrying failed connections for this many seconds.
        #[arg(long, default_value_t = 120)]
        retry_secs: u64,
    },
}

const PORT: u16 = 80;

fn event(t0: Instant, what: &str) {
    println!("EVENT t_ms={} {what}", t0.elapsed().as_millis());
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let t0 = Instant::now();
    std::fs::create_dir_all(&cli.data_dir)?;
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?,
    );
    let mut tor = ArtiClientTorClient::new(runtime, &cli.data_dir)
        .map_err(|e| anyhow!("cannot create the tor-interface arti client: {e}"))?;
    tor.bootstrap().map_err(|e| anyhow!("bootstrap: {e}"))?;
    wait_event(&mut tor, Duration::from_secs(300), |e| {
        matches!(e, TorEvent::BootstrapComplete)
    })?;
    event(t0, "bootstrapped");
    match cli.cmd {
        Cmd::Host {
            restricted,
            key_out,
        } => host(&mut tor, t0, restricted, key_out, &cli.data_dir),
        Cmd::Ping {
            address,
            count,
            size,
            client_key,
            retry_secs,
        } => ping(&mut tor, t0, &address, count, size, client_key, retry_secs),
    }
}

/// Poll `update()` until an event matches, returning it.
fn wait_event(
    tor: &mut ArtiClientTorClient,
    limit: Duration,
    mut want: impl FnMut(&TorEvent) -> bool,
) -> Result<TorEvent> {
    let start = Instant::now();
    while start.elapsed() < limit {
        for e in tor.update().map_err(|e| anyhow!("update: {e}"))? {
            if want(&e) {
                return Ok(e);
            }
        }
    }
    bail!("no matching event after {} s", limit.as_secs())
}

fn host(
    tor: &mut ArtiClientTorClient,
    t0: Instant,
    restricted: Option<usize>,
    key_out: Option<PathBuf>,
    data_dir: &std::path::Path,
) -> Result<()> {
    let identity = Ed25519PrivateKey::generate();
    let service_id = V3OnionServiceId::from_private_key(&identity);
    let mut first_secret = None;
    let mut publics = Vec::new();
    if let Some(n) = restricted {
        for i in 0..n {
            let secret = X25519PrivateKey::generate();
            publics.push(X25519PublicKey::from_private_key(&secret));
            if i == 0 {
                first_secret = Some(secret);
            }
        }
    }
    let authorized = if publics.is_empty() {
        None
    } else {
        Some(publics.as_slice())
    };
    let listener = tor
        .listener(&identity, PORT, authorized)
        .map_err(|e| anyhow!("listener: {e}"))?;
    event(t0, &format!("launched address={service_id}.onion"));
    if let Some(secret) = first_secret {
        let path = key_out.unwrap_or_else(|| data_dir.join("client-key.txt"));
        std::fs::write(&path, format!("{service_id}:{}\n", secret.to_base64()))?;
        event(t0, &format!("key_file={}", path.display()));
    }
    listener.set_nonblocking(true)?;
    let mut published = false;
    let mut total = 0usize;
    loop {
        for e in tor.update().map_err(|e| anyhow!("update: {e}"))? {
            if let TorEvent::OnionServicePublished { .. } = e {
                if !published {
                    published = true;
                    event(t0, "published");
                }
            }
        }
        while let Some(stream) = listener.accept()? {
            total += 1;
            if total == 1 {
                event(t0, "first_stream");
            }
            std::thread::spawn(move || {
                let _ = serve(stream);
            });
        }
    }
}

fn serve(stream: tor_interface::tor_provider::OnionStream) -> Result<()> {
    stream.set_nonblocking(false)?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 || line.trim() != "ECHO" {
        return Ok(());
    }
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis();
        writer.write_all(format!("{millis} {line}").as_bytes())?;
        writer.flush()?;
    }
}

fn ping(
    tor: &mut ArtiClientTorClient,
    t0: Instant,
    address: &str,
    count: usize,
    size: usize,
    client_key: Option<PathBuf>,
    retry_secs: u64,
) -> Result<()> {
    let service_id = V3OnionServiceId::from_string(address.trim_end_matches(".onion"))
        .map_err(|e| anyhow!("bad service id: {e}"))?;
    let _ = tor.remove_client_auth(&service_id);
    if let Some(path) = client_key {
        let text = std::fs::read_to_string(&path)?;
        let (id, secret) = text
            .trim()
            .split_once(':')
            .ok_or_else(|| anyhow!("key file must look like <service id>:<base64 secret>"))?;
        if id != service_id.to_string() {
            bail!("the key file is for another service");
        }
        let secret = X25519PrivateKey::from_base64(secret).map_err(|e| anyhow!("bad key: {e}"))?;
        tor.add_client_auth(&service_id, &secret)
            .map_err(|e| anyhow!("add_client_auth: {e}"))?;
    }
    let target = TargetAddr::OnionService(OnionAddr::V3(OnionAddrV3::new(service_id, PORT)));
    let start = Instant::now();
    let mut attempts = 0;
    let stream = loop {
        attempts += 1;
        match tor.connect(target.clone(), None) {
            Ok(stream) => break stream,
            Err(e) => {
                if start.elapsed() > Duration::from_secs(retry_secs) {
                    bail!("cannot connect after {attempts} attempts: {e}");
                }
                eprintln!("connect attempt {attempts} failed: {e}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    };
    println!(
        "RESULT connect_ms={} attempts={attempts}",
        start.elapsed().as_millis()
    );
    event(t0, "connected");
    // ArtiClientTorClient hands back a socket still in non-blocking mode
    // (tokio's into_std), which a blocking caller must undo.
    stream.set_nonblocking(false)?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    writer.write_all(b"ECHO\n")?;
    let mut rtts = Vec::new();
    let mut reply = String::new();
    for seq in 0..count {
        let mut msg = format!("{seq:08} ");
        while msg.len() < size.max(10) - 1 {
            msg.push('x');
        }
        msg.push('\n');
        let sent = Instant::now();
        writer.write_all(msg.as_bytes())?;
        writer.flush()?;
        reply.clear();
        reader.read_line(&mut reply).context("reading the echo")?;
        let rtt = sent.elapsed();
        if !reply.ends_with(&msg) {
            bail!("echo mismatch");
        }
        rtts.push(rtt);
    }
    rtts.sort();
    let pick = |p: f64| {
        let rank = ((p / 100.0) * rtts.len() as f64).ceil() as usize;
        rtts[rank.clamp(1, rtts.len()) - 1].as_millis()
    };
    println!(
        "RESULT rtt_n={} rtt_p50_ms={} rtt_p95_ms={} rtt_max_ms={}",
        rtts.len(),
        pick(50.0),
        pick(95.0),
        rtts.last().map(|d| d.as_millis()).unwrap_or(0)
    );
    Ok(())
}
