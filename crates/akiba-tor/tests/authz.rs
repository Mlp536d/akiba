use akiba_tor::mem::MemNetwork;
use akiba_tor::{
    AuthorizedClients, AuthzError, ClientAuthPublic, ClientAuthSecret, ClientLabel,
    MAX_AUTHORIZED_CLIENTS, OnionIdentity, OnionService, Transport,
};

fn label(n: u8) -> ClientLabel {
    ClientLabel([n; 32])
}

fn key(n: u8) -> ClientAuthPublic {
    ClientAuthPublic::from_bytes(&[n; 32])
}

#[test]
fn cap_counts_the_probe_key() {
    assert_eq!(MAX_AUTHORIZED_CLIENTS, 150);
    let probe = ClientAuthSecret::generate().public();
    let mut clients = AuthorizedClients::new(probe);
    assert_eq!((clients.len(), clients.remaining()), (1, 149));
    for n in 0..149 {
        clients.add(label(n), key(n)).unwrap();
    }
    assert_eq!((clients.len(), clients.remaining()), (150, 0));
    assert_eq!(
        clients.add(label(149), key(149)),
        Err(AuthzError::Full { max: 150 })
    );
    let keys = clients.keys();
    assert_eq!(keys.len(), 150);
    assert!(keys.contains(&probe));
    assert!(!keys.contains(&key(149)));

    // A known contact can change its key even when the list is full.
    clients.add(label(3), key(200)).unwrap();
    assert_eq!(clients.len(), 150);
    assert!(clients.keys().contains(&key(200)));
    assert!(!clients.keys().contains(&key(3)));

    // Removing one makes room for one.
    assert!(clients.remove(&label(0)));
    assert!(!clients.remove(&label(0)));
    assert!(!clients.keys().contains(&key(0)));
    clients.add(label(149), key(149)).unwrap();
    assert_eq!(clients.remaining(), 0);
}

#[tokio::test]
async fn full_list_never_reaches_the_transport() {
    let net = MemNetwork::new();
    let id = OnionIdentity::generate();
    let mut clients = AuthorizedClients::new(ClientAuthSecret::generate().public());
    let service = net.transport().launch(&id, Some(&clients.keys())).unwrap();
    for n in 0..=u8::MAX {
        let _ = clients.add(label(n), key(n));
        service.set_authorized(Some(&clients.keys())).unwrap();
    }
    let sizes = net.authorized_sizes(&id.address());
    assert_eq!(sizes.len(), 257);
    assert_eq!(sizes.first(), Some(&Some(1)));
    assert_eq!(sizes.iter().max(), Some(&Some(150)));
}
