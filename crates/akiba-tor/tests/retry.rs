use std::collections::HashSet;
use std::time::Duration;

use akiba_tor::mem::MemNetwork;
use akiba_tor::{
    ConnectError, IsolationToken, OnionIdentity, OnionService, RetryPolicy, Transport,
    connect_with_retry,
};
use tokio::time::Instant;

#[test]
fn isolation_tokens_are_never_reused() {
    let tokens: HashSet<IsolationToken> = (0..1000).map(|_| IsolationToken::fresh()).collect();
    assert_eq!(tokens.len(), 1000);
}

#[test]
fn peer_policy_values() {
    let p = RetryPolicy::PEER;
    assert_eq!(p.attempt_timeout, Duration::from_secs(20));
    assert_eq!(p.first_pause, Duration::from_secs(2));
    assert_eq!(p.max_pause, Duration::from_secs(30));
    assert_eq!(p.deadline, Duration::from_secs(180));
}

#[tokio::test(start_paused = true)]
async fn every_attempt_uses_a_fresh_isolation_group() {
    let net = MemNetwork::new();
    let server = net.transport();
    let client = net.transport();
    let id = OnionIdentity::generate();
    let address = id.address();
    let mut service = server.launch(&id, None).unwrap();
    net.set_down(&address, true);
    let watcher = {
        let net = net.clone();
        tokio::spawn(async move {
            while net.attempts(&address).len() < 3 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            net.set_down(&address, false);
        })
    };
    let stream = connect_with_retry(&client, &address, &RetryPolicy::PEER).await;
    assert!(stream.is_ok());
    assert!(service.accept().await.is_some());
    watcher.await.unwrap();
    let attempts = net.attempts(&address);
    assert_eq!(attempts.len(), 4);
    assert_eq!(attempts.iter().collect::<HashSet<_>>().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn hanging_attempt_is_cut_at_20s() {
    let net = MemNetwork::new();
    let client = net.transport();
    let id = OnionIdentity::generate();
    let _service = net.transport().launch(&id, None).unwrap();
    net.set_hanging(&id.address(), true);
    let start = Instant::now();
    let result = client
        .connect_once(
            &id.address(),
            IsolationToken::fresh(),
            Duration::from_secs(20),
        )
        .await;
    assert!(matches!(result, Err(ConnectError::Timeout)));
    assert_eq!(start.elapsed(), Duration::from_secs(20));

    // Under the retry policy too: the second attempt starts at 20 s + 2 s.
    let watcher = {
        let net = net.clone();
        let address = id.address();
        tokio::spawn(async move {
            while net.attempts(&address).len() < 3 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            net.set_hanging(&address, false);
        })
    };
    let start = Instant::now();
    assert!(
        connect_with_retry(&client, &id.address(), &RetryPolicy::PEER)
            .await
            .is_ok()
    );
    watcher.await.unwrap();
    // Two cut attempts (20 s each) and a pause of 2 s before the second.
    assert!(
        start.elapsed() >= Duration::from_secs(42),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn retry_gives_up_at_the_deadline() {
    let net = MemNetwork::new();
    let client = net.transport();
    let id = OnionIdentity::generate();
    let _service = net.transport().launch(&id, None).unwrap();
    for (down, hanging) in [(true, false), (false, true)] {
        net.set_down(&id.address(), down);
        net.set_hanging(&id.address(), hanging);
        let start = Instant::now();
        let result = connect_with_retry(&client, &id.address(), &RetryPolicy::PEER).await;
        let elapsed = start.elapsed();
        assert!(result.is_err());
        assert!(elapsed <= Duration::from_secs(180), "{elapsed:?}");
        assert!(elapsed >= Duration::from_secs(150), "{elapsed:?}");
    }

    // No service at all: same, never forever.
    let nowhere = OnionIdentity::generate().address();
    let start = Instant::now();
    assert!(matches!(
        connect_with_retry(&client, &nowhere, &RetryPolicy::PEER).await,
        Err(ConnectError::NotFound)
    ));
    assert!(start.elapsed() <= Duration::from_secs(180));
}

#[tokio::test(start_paused = true)]
async fn missing_client_key_is_not_retried() {
    let net = MemNetwork::new();
    let client = net.transport();
    let id = OnionIdentity::generate();
    let allowed = akiba_tor::ClientAuthSecret::generate();
    let _service = net
        .transport()
        .launch(&id, Some(&[allowed.public()]))
        .unwrap();
    let start = Instant::now();
    assert!(matches!(
        connect_with_retry(&client, &id.address(), &RetryPolicy::PEER).await,
        Err(ConnectError::AuthRequired)
    ));
    assert_eq!(net.attempts(&id.address()).len(), 1);
    assert_eq!(start.elapsed(), Duration::ZERO);
}
