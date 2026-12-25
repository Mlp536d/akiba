//! The arti transport on the real Tor network:
//! `cargo test -p akiba-tor --test arti -- --ignored --test-threads 1 --nocapture`.
//! What needs no network is tested in `src/arti.rs`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use akiba_tor::problems::{self, TorProblems};
use akiba_tor::{
    ArtiService, ArtiStream, ArtiTransport, AuthorizedClients, ClientAuthPublic, ClientAuthSecret,
    ClientLabel, ConnectError, IsolationToken, MAX_AUTHORIZED_CLIENTS, OnionAddress, OnionIdentity,
    OnionService, Reachability, ReachabilityProbe, RetryPolicy, Transport, connect_with_retry,
    probe_once,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// By then a new list is published even if arti lost it: the last repeat comes
/// after 310 s, then its upload.
const PUBLISHED: Duration = Duration::from_secs(400);

/// A transport connected to Tor.
async fn connected(dir: &Path) -> ArtiTransport {
    let transport = ArtiTransport::start(dir, None).await.unwrap();
    let mut progress = transport.progress();
    let ready = progress.wait_for(|p| p.percent == 100);
    tokio::time::timeout(s(180), ready).await.unwrap().unwrap();
    transport
}

/// Answers each connection with what it receives, until the service is stopped.
fn echo(mut service: ArtiService) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(mut stream) = service.accept().await {
            tokio::spawn(async move {
                let mut line = [0; 5];
                while stream.read_exact(&mut line).await.is_ok() {
                    stream.write_all(&line).await.unwrap();
                    stream.flush().await.unwrap();
                }
            });
        }
    })
}

async fn talk(stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) {
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut back = [0; 5];
    let answer = tokio::time::timeout(s(30), stream.read_exact(&mut back));
    answer.await.unwrap().unwrap();
    assert_eq!(&back, b"hello");
}

/// Connects as the app does, then exchanges a line. Returns the time it took.
async fn reach(client: &ArtiTransport, to: &OnionAddress) -> Duration {
    let start = Instant::now();
    let mut stream = connect_with_retry(client, to, &RetryPolicy::PEER)
        .await
        .unwrap();
    let time = start.elapsed();
    talk(&mut stream).await;
    time
}

/// Tries until the key is accepted: a new list takes time to be published.
async fn reach_once_authorized(client: &ArtiTransport, to: &OnionAddress) -> Duration {
    let start = Instant::now();
    loop {
        match connect_with_retry(client, to, &RetryPolicy::PEER).await {
            Ok(mut stream) => {
                talk(&mut stream).await;
                return start.elapsed();
            }
            Err(e) => assert!(start.elapsed() < PUBLISHED, "never authorized: {e}"),
        }
        tokio::time::sleep(s(5)).await;
    }
}

/// What the service answers. A stalled relay says nothing about it: up to three tries.
async fn attempt(client: &ArtiTransport, to: &OnionAddress) -> Result<(), ConnectError> {
    let mut answer = Err(ConnectError::Timeout);
    for _ in 0..3 {
        let attempt = client.connect_once(to, IsolationToken::fresh(), s(60));
        answer = attempt.await.map(drop);
        if answer != Err(ConnectError::Timeout) {
            break;
        }
    }
    answer
}

/// `n` keys, the first one with its secret.
fn keys(n: usize) -> (ClientAuthSecret, Vec<ClientAuthPublic>) {
    let first = ClientAuthSecret::generate();
    let mut all = vec![first.public()];
    all.extend((1..n).map(|_| ClientAuthSecret::generate().public()));
    (first, all)
}

/// Reads arti's logs for the whole process, from now on and for the last caller
/// only: one test after the other.
fn watch_problems() -> TorProblems {
    static WATCH: OnceLock<Box<dyn Fn() -> TorProblems + Send + Sync>> = OnceLock::new();
    // A subscriber is installed once: its layer is replaced for each test.
    let watch = WATCH.get_or_init(|| {
        let (layer, handle) = reload::Layer::new(problems::layer().0);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::set_global_default(subscriber).unwrap();
        Box::new(move || {
            let (layer, problems) = problems::layer();
            handle.reload(layer).unwrap();
            problems
        })
    });
    watch()
}

#[test]
fn each_test_watches_the_problems_anew() {
    let refused = || tracing::warn!("Invalid HS descriptor. Rejected.");
    let first = watch_problems();
    refused();
    let second = watch_problems();
    refused();
    refused();
    assert_eq!((first.hsdir_rejects(), second.hsdir_rejects()), (1, 2));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn host_and_connect_roundtrip() {
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let id = OnionIdentity::generate();
    let service = host.launch(&id, None).unwrap();
    assert_eq!(service.address(), id.address());
    let _echo = echo(service);
    println!("reached in {:?}", reach(&client, &id.address()).await);
    // A large frame, in both directions.
    let mut stream = connect_with_retry(&client, &id.address(), &RetryPolicy::PEER)
        .await
        .unwrap();
    let sent: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let (mut read, mut write) = tokio::io::split(&mut stream);
    let mut back = vec![0; sent.len()];
    let (written, received) = tokio::join!(
        async {
            write.write_all(&sent).await?;
            write.flush().await
        },
        read.read_exact(&mut back)
    );
    written.unwrap();
    received.unwrap();
    assert!(back == sent);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn a_service_can_stop_and_start_again() {
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let id = OnionIdentity::generate();
    let running = echo(host.launch(&id, None).unwrap());
    let mut open = connect_with_retry(&client, &id.address(), &RetryPolicy::PEER)
        .await
        .unwrap();
    talk(&mut open).await;
    running.abort();
    let _ = running.await;
    // A connection already accepted outlives its service: the runtime spends a
    // phrase while the exchange goes on.
    talk(&mut open).await;
    let _echo = echo(host.launch(&id, None).unwrap());
    println!("reached again in {:?}", reach(&client, &id.address()).await);
}

/// A stream on a circuit of its own, and the token that shares this circuit.
/// Another circuit is tried when a relay stalls, as the app does.
async fn first_stream(client: &ArtiTransport, to: &OnionAddress) -> (IsolationToken, ArtiStream) {
    for _ in 0..3 {
        let token = IsolationToken::fresh();
        match client.connect_once(to, token, s(60)).await {
            Ok(mut stream) => {
                talk(&mut stream).await;
                return (token, stream);
            }
            Err(e) => println!("no first stream: {e}"),
        }
    }
    panic!("no circuit in three tries");
}

/// Two attempts with the same token share a circuit; the service closes it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn a_circuit_carries_one_stream() {
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let id = OnionIdentity::generate();
    let to = id.address();
    let _echo = echo(host.launch(&id, None).unwrap());
    reach(&client, &to).await;
    // With the first stream open, the second one ends both. A relay can stall
    // for longer than a test waits: up to three circuits.
    let mut ended = false;
    for _ in 0..3 {
        let (token, mut first) = first_stream(&client, &to).await;
        let second = client.connect_once(&to, token, s(20)).await;
        println!("second stream: {:?}", second.as_ref().err());
        let mut rest = [0; 1];
        let end = tokio::time::timeout(s(30), first.read(&mut rest)).await;
        ended = end.is_ok_and(|read| !matches!(read, Ok(1..)));
        if ended {
            break;
        }
        println!("circuit still open");
    }
    assert!(ended, "no circuit was closed");
    // The first one closed, the circuit is not given a second one either.
    let (token, first) = first_stream(&client, &to).await;
    drop(first);
    tokio::time::sleep(s(2)).await;
    let second = client.connect_once(&to, token, s(20)).await;
    println!("after the first: {:?}", second.as_ref().err());
    assert!(second.is_err());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn restricted_service_refuses_without_key_and_accepts_with_key() {
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let id = OnionIdentity::generate();
    let (key, keys) = keys(1);
    let _echo = echo(host.launch(&id, Some(&keys)).unwrap());
    client.set_client_key(&id.address(), Some(&key)).unwrap();
    println!("reached in {:?}", reach(&client, &id.address()).await);
    client.set_client_key(&id.address(), None).unwrap();
    let without = attempt(&client, &id.address()).await;
    assert_eq!(without, Err(ConnectError::AuthRequired));
    let wrong = ClientAuthSecret::generate();
    client.set_client_key(&id.address(), Some(&wrong)).unwrap();
    let with_another = attempt(&client, &id.address()).await;
    assert_eq!(with_another, Err(ConnectError::AuthRequired));
    // Published and reached, the service left nothing about itself on either disk.
    let address = id.address().to_string();
    let (seed, theirs, ours) = (id.seed(), key.public().to_bytes(), key.to_bytes());
    let traces: [&[u8]; 4] = [&address.as_bytes()[..56], &*seed, &theirs, &*ours];
    let mut read = 0;
    for path in [host_dir.path(), client_dir.path()].map(files).concat() {
        let mut found = path.to_string_lossy().into_owned().into_bytes();
        // The lock files cannot be read while arti holds them.
        if let Ok(content) = std::fs::read(&path) {
            read += 1;
            found.extend(content);
        }
        for trace in traces {
            let seen = found.windows(trace.len()).any(|w| w == trace);
            assert!(!seen, "{}", path.display());
        }
    }
    assert!(read > 4, "{read} files read");
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn authorized_keys_change_on_a_running_service() {
    let dirs: [_; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let (host, kenji, lina) = tokio::join!(
        connected(dirs[0].path()),
        connected(dirs[1].path()),
        connected(dirs[2].path())
    );
    let id = OnionIdentity::generate();
    let to = id.address();
    let (kenji_key, lina_key) = (ClientAuthSecret::generate(), ClientAuthSecret::generate());
    kenji.set_client_key(&to, Some(&kenji_key)).unwrap();
    lina.set_client_key(&to, Some(&lina_key)).unwrap();
    let mut service = host.launch(&id, Some(&[kenji_key.public()])).unwrap();
    let (change, mut changes) = tokio::sync::mpsc::unbounded_channel::<Vec<ClientAuthPublic>>();
    let _serving = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(keys) = changes.recv() => service.set_authorized(Some(&keys)).unwrap(),
                Some(mut stream) = service.accept() => {
                    tokio::spawn(async move {
                        let mut line = [0; 5];
                        while stream.read_exact(&mut line).await.is_ok() {
                            stream.write_all(&line).await.unwrap();
                            stream.flush().await.unwrap();
                        }
                    });
                }
            }
        }
    });
    println!("kenji in {:?}", reach(&kenji, &to).await);
    assert_eq!(attempt(&lina, &to).await, Err(ConnectError::AuthRequired));
    change
        .send(vec![kenji_key.public(), lina_key.public()])
        .unwrap();
    println!(
        "lina added in {:?}",
        reach_once_authorized(&lina, &to).await
    );
    // Removed, lina can no longer read the new descriptor. (The introduction
    // points she knows still answer for a while: the session refuses her.)
    change.send(vec![kenji_key.public()]).unwrap();
    let start = Instant::now();
    loop {
        let answer = attempt(&lina, &to).await;
        println!("lina after {:?}: {answer:?}", start.elapsed());
        if answer == Err(ConnectError::AuthRequired) {
            break;
        }
        assert!(start.elapsed() < PUBLISHED, "still authorized");
        tokio::time::sleep(s(5)).await;
    }
    println!("lina removed in {:?}", start.elapsed());
    println!("kenji still in {:?}", reach(&kenji, &to).await);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn ten_restarts_of_a_restricted_service_reconnect() {
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let client = connected(client_dir.path()).await;
    let id = OnionIdentity::generate();
    let (key, keys) = keys(1);
    client.set_client_key(&id.address(), Some(&key)).unwrap();
    let mut times = Vec::new();
    for run in 0..10 {
        let host = ArtiTransport::start(host_dir.path(), None).await.unwrap();
        let serving = echo(host.launch(&id, Some(&keys)).unwrap());
        let start = Instant::now();
        let stream = connect_with_retry(&client, &id.address(), &RetryPolicy::PEER).await;
        let time = start.elapsed();
        println!("restart {run}: {time:?} {:?}", stream.as_ref().err());
        if let Ok(mut stream) = stream {
            talk(&mut stream).await;
            times.push(time);
        }
        serving.abort();
        let _ = serving.await;
        drop(host);
        tokio::time::sleep(s(5)).await;
    }
    let good = times.iter().filter(|t| **t <= s(120)).count();
    assert!(good >= 9, "{good} of 10 within 120 s: {times:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn descriptor_with_150_keys_is_published() {
    let problems = watch_problems();
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let id = OnionIdentity::generate();
    let probe = ClientAuthSecret::generate();
    let mut clients = AuthorizedClients::new(probe.public());
    let last = ClientAuthSecret::generate();
    for i in 1..MAX_AUTHORIZED_CLIENTS {
        let key = if clients.remaining() == 1 {
            last.public()
        } else {
            ClientAuthSecret::generate().public()
        };
        let mut label = [0; 32];
        label[..8].copy_from_slice(&i.to_le_bytes());
        clients.add(ClientLabel(label), key).unwrap();
    }
    assert_eq!(clients.keys().len(), 150);
    let _echo = echo(host.launch(&id, Some(&clients.keys())).unwrap());
    client.set_client_key(&id.address(), Some(&last)).unwrap();
    println!("reached in {:?}", reach(&client, &id.address()).await);
    // Long enough for the descriptor with all the introduction points.
    tokio::time::sleep(s(90)).await;
    println!("reached in {:?}", reach(&client, &id.address()).await);
    client.set_client_key(&id.address(), None).unwrap();
    let without = attempt(&client, &id.address()).await;
    assert_eq!(without, Err(ConnectError::AuthRequired));
    println!("refused by directories: {}", problems.hsdir_rejects());
    assert!(!problems.descriptor_too_large());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn oversized_descriptor_is_reported() {
    let problems = watch_problems();
    let dir = tempfile::tempdir().unwrap();
    let host = connected(dir.path()).await;
    let _service = host
        .launch_beyond_cap(&OnionIdentity::generate(), &keys(375).1)
        .unwrap();
    let start = Instant::now();
    while !problems.descriptor_too_large() {
        assert!(start.elapsed() < s(180), "nothing reported");
        tokio::time::sleep(s(1)).await;
    }
    println!("reported in {:?}", start.elapsed());
}

/// Memory this process holds, in MiB.
fn memory_mib() -> u64 {
    let pid = std::process::id();
    let (program, args, unit) = if cfg!(windows) {
        let script = format!("(Get-Process -Id {pid}).WorkingSet64");
        (
            "powershell",
            vec!["-NoProfile".into(), "-Command".into(), script],
            1,
        )
    } else {
        let args = vec!["-o".into(), "rss=".into(), "-p".into(), pid.to_string()];
        ("ps", args, 1024)
    };
    let out = std::process::Command::new(program)
        .args(&args)
        .output()
        .unwrap();
    let held: u64 = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    held * unit / (1024 * 1024)
}

/// A contacts service and five rooms, each with all the keys a service takes
/// (plan 3: one private service per room).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn six_private_services_run_together() {
    let problems = watch_problems();
    let (host_dir, client_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (host, client) = tokio::join!(connected(host_dir.path()), connected(client_dir.path()));
    let before = memory_mib();
    println!("connected, {before} MiB");
    let start = Instant::now();
    let mut services = Vec::new();
    let mut reaching = tokio::task::JoinSet::new();
    for n in 0..6 {
        let id = OnionIdentity::generate();
        let (key, keys) = keys(MAX_AUTHORIZED_CLIENTS);
        let to = id.address();
        client.set_client_key(&to, Some(&key)).unwrap();
        services.push(echo(host.launch(&id, Some(&keys)).unwrap()));
        let client = client.clone();
        reaching.spawn(async move {
            loop {
                match connect_with_retry(&client, &to, &RetryPolicy::PEER).await {
                    Ok(mut stream) => {
                        talk(&mut stream).await;
                        println!("service {n} reached in {:?}", start.elapsed());
                        return start.elapsed();
                    }
                    Err(e) => println!("service {n}: {e}"),
                }
                assert!(start.elapsed() < s(300), "service {n} never reached");
                tokio::time::sleep(s(5)).await;
            }
        });
    }
    let times = reaching.join_all().await;
    println!("{} MiB once all are reached", memory_mib());
    // Long enough for the descriptors with all the introduction points.
    tokio::time::sleep(s(90)).await;
    let added = memory_mib().saturating_sub(before);
    println!("{added} MiB more for six services, after 90 s");
    println!("refused by directories: {}", problems.hsdir_rejects());
    assert!(!problems.descriptor_too_large());
    assert!(times.iter().all(|t| *t <= s(300)), "{times:?}");
    assert!(added <= 200, "{added} MiB");
}

/// The probe says the truth, whatever arti's own status says.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn reachable_is_reported_by_the_probe() {
    let dir = tempfile::tempdir().unwrap();
    let node = connected(dir.path()).await;
    let id = OnionIdentity::generate();
    let (key, keys) = keys(1);
    node.set_client_key(&id.address(), Some(&key)).unwrap();
    let _echo = echo(node.launch(&id, Some(&keys)).unwrap());
    let start = Instant::now();
    let mut probe = ReachabilityProbe::new();
    loop {
        let ok = probe_once(&node, &id.address()).await;
        let state = probe.on_result(ok, start.elapsed());
        if matches!(state, Reachability::Reachable { .. }) {
            break;
        }
        assert!(start.elapsed() < s(180), "never reachable");
        tokio::time::sleep(probe.next_delay()).await;
    }
    println!("reachable in {:?}", start.elapsed());
}
