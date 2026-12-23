use std::time::Duration;

use akiba_tor::mem::MemNetwork;
use akiba_tor::{
    ClientAuthSecret, ConnectError, IsolationToken, OnionIdentity, OnionService, Transport,
    TransportError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T: Duration = Duration::from_secs(20);

#[tokio::test]
async fn restricted_service_refuses_unauthorized_clients() {
    let net = MemNetwork::new();
    let id = OnionIdentity::generate();
    let address = id.address();
    let kenji_key = ClientAuthSecret::generate();
    let lina_key = ClientAuthSecret::generate();
    let mut service = net
        .transport()
        .launch(&id, Some(&[kenji_key.public()]))
        .unwrap();
    assert_eq!(service.address(), address);

    let stranger = net.transport();
    assert!(matches!(
        stranger
            .connect_once(&address, IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::AuthRequired)
    ));
    let lina = net.transport();
    lina.set_client_key(&address, Some(&lina_key)).unwrap();
    assert!(matches!(
        lina.connect_once(&address, IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::AuthRequired)
    ));

    let kenji = net.transport();
    kenji.set_client_key(&address, Some(&kenji_key)).unwrap();
    let mut to_service = kenji
        .connect_once(&address, IsolationToken::fresh(), T)
        .await
        .unwrap();
    let mut from_kenji = service.accept().await.unwrap();
    to_service.write_all(b"hello").await.unwrap();
    let mut got = [0u8; 5];
    from_kenji.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");

    // A clone of a transport shares its keys; removing the key closes the door.
    let kenji_again = kenji.clone();
    assert!(
        kenji_again
            .connect_once(&address, IsolationToken::fresh(), T)
            .await
            .is_ok()
    );
    kenji.set_client_key(&address, None).unwrap();
    assert!(matches!(
        kenji_again
            .connect_once(&address, IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::AuthRequired)
    ));

    // Lina is added, kenji removed, on the running service.
    service.set_authorized(Some(&[lina_key.public()])).unwrap();
    assert!(
        lina.connect_once(&address, IsolationToken::fresh(), T)
            .await
            .is_ok()
    );
    kenji.set_client_key(&address, Some(&kenji_key)).unwrap();
    assert!(matches!(
        kenji
            .connect_once(&address, IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::AuthRequired)
    ));
    // A restricted service never opens to everyone.
    assert!(matches!(
        service.set_authorized(None),
        Err(TransportError::Config(_))
    ));
    assert!(matches!(
        stranger
            .connect_once(&address, IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::AuthRequired)
    ));
}

#[tokio::test]
async fn dropping_the_service_stops_it() {
    let net = MemNetwork::new();
    let id = OnionIdentity::generate();
    let client = net.transport();
    let service = net.transport().launch(&id, None).unwrap();
    assert!(
        client
            .connect_once(&id.address(), IsolationToken::fresh(), T)
            .await
            .is_ok()
    );
    drop(service);
    assert!(matches!(
        client
            .connect_once(&id.address(), IsolationToken::fresh(), T)
            .await,
        Err(ConnectError::NotFound)
    ));
    // Launched again, it answers again.
    let mut service = net.transport().launch(&id, None).unwrap();
    assert!(
        client
            .connect_once(&id.address(), IsolationToken::fresh(), T)
            .await
            .is_ok()
    );
    assert!(service.accept().await.is_some());
}

#[tokio::test]
async fn attempts_are_recorded_per_address() {
    let net = MemNetwork::new();
    let client = net.transport();
    let a = OnionIdentity::generate().address();
    let b = OnionIdentity::generate().address();
    let (t1, t2) = (IsolationToken::fresh(), IsolationToken::fresh());
    let _ = client.connect_once(&a, t1, T).await;
    let _ = client.connect_once(&b, t2, T).await;
    assert_eq!(net.attempts(&a), vec![t1]);
    assert_eq!(net.attempts(&b), vec![t2]);
}
