use std::time::Duration;

use akiba_tor::mem::MemNetwork;
use akiba_tor::{
    ClientAuthSecret, OnionIdentity, OnionService, Reachability, ReachabilityProbe, Transport,
    probe_once,
};
use tokio::io::AsyncReadExt;

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn probe_schedule() {
    let mut probe = ReachabilityProbe::new();
    assert_eq!(probe.next_delay(), s(15));
    assert_eq!(probe.on_result(false, s(0)), Reachability::Unknown);
    assert_eq!(probe.next_delay(), s(15));
    let up = Reachability::Reachable { since: s(15) };
    assert_eq!(probe.on_result(true, s(15)), up);
    assert_eq!(probe.next_delay(), s(300));
    assert_eq!(probe.on_result(true, s(315)), up);

    // A success in between starts the count again.
    assert_eq!(probe.on_result(false, s(600)), up);
    assert_eq!(probe.on_result(false, s(900)), up);
    assert_eq!(probe.next_delay(), s(300));
    assert_eq!(probe.on_result(true, s(1_200)), up);
    assert_eq!(probe.on_result(false, s(1_500)), up);
    assert_eq!(probe.on_result(false, s(1_800)), up);
    let down = Reachability::Unreachable { since: s(2_100) };
    assert_eq!(probe.on_result(false, s(2_100)), down);
    assert_eq!(probe.next_delay(), s(15));
    assert_eq!(probe.on_result(false, s(2_115)), down);
    assert_eq!(
        probe.on_result(true, s(2_130)),
        Reachability::Reachable { since: s(2_130) }
    );
    assert_eq!(probe.next_delay(), s(300));
}

#[tokio::test(start_paused = true)]
async fn reachability_comes_from_the_probe_only() {
    let net = MemNetwork::new();
    let id = OnionIdentity::generate();
    let own = id.address();
    let key = ClientAuthSecret::generate();
    let node = net.transport();
    node.set_client_key(&own, Some(&key)).unwrap();
    let mut service = node.launch(&id, Some(&[key.public()])).unwrap();

    let mut probe = ReachabilityProbe::new();
    assert!(matches!(
        probe.on_result(probe_once(&node, &own).await, s(1)),
        Reachability::Reachable { .. }
    ));
    // The probe's stream is closed at once, nothing was sent on it.
    let mut stream = service.accept().await.unwrap();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert!(got.is_empty());

    // The service still runs, but no longer answers.
    net.set_down(&own, true);
    for t in [2, 3] {
        assert!(matches!(
            probe.on_result(probe_once(&node, &own).await, s(t)),
            Reachability::Reachable { .. }
        ));
    }
    net.set_down(&own, false);
    net.set_hanging(&own, true);
    let start = tokio::time::Instant::now();
    assert_eq!(
        probe.on_result(probe_once(&node, &own).await, s(4)),
        Reachability::Unreachable { since: s(4) }
    );
    assert_eq!(start.elapsed(), s(20));
    let attempts = net.attempts(&own);
    assert_eq!(attempts.len(), 4);
    assert!((1..4).all(|i| !attempts[..i].contains(&attempts[i])));
}
