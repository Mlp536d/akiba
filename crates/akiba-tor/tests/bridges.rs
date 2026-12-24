//! Bridges. The last tests need lyrebird next to this binary, and the network:
//! `cargo test -p akiba-tor --test bridges -- --ignored --test-threads 1 --nocapture`.
//! What arti does with them is tested in `src/arti.rs`.

use std::time::Duration;

use akiba_tor::{
    ArtiTransport, BridgeConfig, BridgeError, BridgeKind, Transport, TransportError, bridges,
};

// Documentation addresses and made-up fingerprints: these bridges do not exist.
const OBFS4: &str = "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 \
    cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";
const SNOWFLAKE: &str = "snowflake 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567 \
    fingerprint=0123456789ABCDEF0123456789ABCDEF01234567 url=https://broker.example/ \
    ice=stun:stun.example:3478";
const WEBTUNNEL: &str = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 \
    url=https://site.example/path";

fn line(kind: BridgeKind) -> &'static str {
    match kind {
        BridgeKind::Obfs4 => OBFS4,
        BridgeKind::Snowflake => SNOWFLAKE,
        BridgeKind::WebTunnel => WEBTUNNEL,
    }
}

#[tokio::test]
async fn missing_lyrebird_is_a_clear_error_not_a_stuck_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let bridges = BridgeConfig::pasted(BridgeKind::Obfs4, OBFS4).unwrap();
    let path = bridges::lyrebird_path();
    let exe = std::env::current_exe().unwrap();
    assert_eq!(path.parent(), exe.parent());
    if path.exists() {
        return; // Put there for the ignored tests.
    }
    let started = ArtiTransport::start(dir.path(), Some(&bridges)).await;
    assert_eq!(
        started.err(),
        Some(TransportError::Bridge(BridgeError::LyrebirdMissing(path)))
    );
    assert!(
        !dir.path().join("tor").exists(),
        "Tor must not have started"
    );
}

#[test]
fn builtin_lines_parse() {
    for kind in BridgeKind::ALL {
        let lines = bridges::builtin(kind);
        match BridgeConfig::builtin(kind) {
            Some(config) => assert_eq!(config.lines(), lines),
            None => assert!(lines.is_empty(), "{kind:?}: a line is refused"),
        }
    }
}

#[test]
fn obfs4_and_snowflake_bridges_come_with_the_app() {
    // Those of Tor Browser: 7 obfs4, 2 Snowflake. It has no WebTunnel bridge.
    let count = |kind| BridgeConfig::builtin(kind).map(|config| config.lines().len());
    assert_eq!(count(BridgeKind::Obfs4), Some(7));
    assert_eq!(count(BridgeKind::Snowflake), Some(2));
    assert_eq!(count(BridgeKind::WebTunnel), None);
}

#[test]
fn pasted_lines_are_validated() {
    for kind in BridgeKind::ALL {
        let config = BridgeConfig::pasted(kind, line(kind)).unwrap();
        assert_eq!(config.kind(), kind);
        assert_eq!(config.lines(), [line(kind)]);
    }
    let pasted = |text: &str| BridgeConfig::pasted(BridgeKind::Obfs4, text);
    // As copied from a web page or a torrc.
    let messy = format!("\r\n  {OBFS4}  \r\n\n\tBridge {OBFS4}\r\n");
    assert_eq!(pasted(&messy).unwrap().lines().len(), 2);
    for empty in ["", "  \r\n\t\n"] {
        assert_eq!(pasted(empty).err(), Some(BridgeError::Empty));
    }
    let bad = Some(BridgeError::BadLine { line: 2 });
    assert_eq!(pasted(&format!("{OBFS4}\nobfs4 nonsense")).err(), bad);
    // Line numbers are those the person sees.
    assert_eq!(pasted("\nobfs4 192.0.2.1:443").err(), bad);
}

#[test]
fn a_line_of_another_kind_is_refused() {
    // Otherwise the warning about traffic outside Tor would not be shown.
    for kind in BridgeKind::ALL {
        for other in BridgeKind::ALL.into_iter().filter(|other| *other != kind) {
            let refused = BridgeConfig::pasted(kind, line(other)).err();
            assert_eq!(refused, Some(BridgeError::BadLine { line: 1 }));
        }
        // Without a transport: a plain Tor relay, reached directly.
        let plain = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
        let refused = BridgeConfig::pasted(kind, plain).err();
        assert_eq!(refused, Some(BridgeError::BadLine { line: 1 }));
    }
}

#[test]
fn snowflake_and_webtunnel_are_flagged_as_leaving_tor() {
    assert!(!BridgeKind::Obfs4.leaves_tor());
    assert!(BridgeKind::Snowflake.leaves_tor());
    assert!(BridgeKind::WebTunnel.leaves_tor());
}

#[test]
fn kinds_have_a_stable_name() {
    let names = BridgeKind::ALL.map(|kind| kind.name());
    assert_eq!(names, ["obfs4", "snowflake", "webtunnel"]);
    for kind in BridgeKind::ALL {
        assert_eq!(BridgeKind::from_name(kind.name()), Some(kind));
    }
    assert_eq!(BridgeKind::from_name("obfs3"), None);
}

#[test]
fn debug_hides_the_lines() {
    // A private bridge must stay so.
    let config = BridgeConfig::pasted(BridgeKind::Obfs4, OBFS4).unwrap();
    let shown = format!("{config:?}");
    assert!(shown.contains("Obfs4"), "{shown}");
    assert!(!shown.contains("192.0.2.1"), "{shown}");
}

async fn bootstrap_through(kind: BridgeKind) {
    let dir = tempfile::tempdir().unwrap();
    let bridges = BridgeConfig::builtin(kind).expect("built-in lines");
    let transport = ArtiTransport::start(dir.path(), Some(&bridges))
        .await
        .unwrap();
    let mut progress = transport.progress();
    let ready = progress.wait_for(|p| p.percent == 100);
    let limit = Duration::from_secs(300);
    tokio::time::timeout(limit, ready).await.unwrap().unwrap();
}

#[tokio::test]
#[ignore = "needs lyrebird and the network"]
async fn bootstrap_through_obfs4() {
    bootstrap_through(BridgeKind::Obfs4).await;
}

#[tokio::test]
#[ignore = "needs lyrebird and the network"]
async fn bootstrap_through_snowflake() {
    bootstrap_through(BridgeKind::Snowflake).await;
}
