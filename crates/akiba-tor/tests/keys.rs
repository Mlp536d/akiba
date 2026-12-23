use std::str::FromStr;

use akiba_tor::{ClientAuthSecret, OnionAddress, OnionIdentity};
use safelog::DisplayRedacted;
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_llcrypto::pk::ed25519::{ExpandedKeypair, Keypair};

#[test]
fn onion_address_matches_arti() {
    let seed = [7u8; 32];
    let ours = OnionIdentity::from_seed(&seed).address();
    let keypair = HsIdKeypair::from(ExpandedKeypair::from(&Keypair::from_bytes(&seed)));
    let arti: HsId = HsIdKey::from(&keypair).id();
    let full = arti.display_unredacted().to_string();
    assert_eq!(ours.to_string(), full);
    assert_eq!(full.len(), 56 + ".onion".len());
    assert_eq!(OnionAddress::parse(&full), Ok(ours));
    assert_eq!(HsId::from_str(&ours.to_string()).unwrap(), arti);
    assert_eq!(OnionAddress::from_bytes(&ours.to_bytes()), Ok(ours));
    assert_eq!(*OnionIdentity::from_seed(&seed).seed(), seed);

    let other = OnionIdentity::generate();
    assert_ne!(other.address(), ours);
    assert_eq!(
        OnionIdentity::from_seed(&other.seed()).address(),
        other.address()
    );
}

#[test]
fn onion_address_parsing_is_strict() {
    let full = OnionIdentity::from_seed(&[7; 32]).address().to_string();
    let bad = [
        full.to_uppercase(),
        full.trim_end_matches(".onion").to_owned(),
        format!("www.{full}"),
        format!(" {full}"),
        full.replacen('a', "b", 1),
        String::new(),
    ];
    for s in bad {
        assert!(OnionAddress::parse(&s).is_err(), "{s:?}");
    }
    // Not a point of the curve: refused as an address.
    let mut not_a_point = [0u8; 32];
    not_a_point[0] = 2;
    not_a_point[31] = 0x80;
    assert!(
        (0..=255u8).any(|b| {
            not_a_point[1] = b;
            OnionAddress::from_bytes(&not_a_point).is_err()
        }),
        "some 32-byte strings are not Ed25519 points"
    );
}

#[test]
fn client_auth_keys_roundtrip() {
    let secret = ClientAuthSecret::generate();
    let again = ClientAuthSecret::from_bytes(&secret.to_bytes());
    assert_eq!(again.public(), secret.public());
    assert_ne!(ClientAuthSecret::generate().public(), secret.public());
    assert_eq!(secret.public().to_bytes().len(), 32);
}

#[test]
fn debug_hides_secrets_and_full_addresses() {
    let identity = OnionIdentity::from_seed(&[7; 32]);
    let address = identity.address();
    let full = address.to_string();
    let secret = ClientAuthSecret::from_bytes(&[9; 32]);
    let shown = [
        format!("{identity:?}"),
        format!("{address:?}"),
        format!("{secret:?}"),
    ];
    let prefix = &full[..8];
    for text in &shown {
        assert!(!text.contains(prefix), "{text}");
        assert!(!text.contains(&full[..20]), "{text}");
        assert!(!text.contains("07070707"), "{text}");
        assert!(!text.contains("[7, 7"), "{text}");
        assert!(!text.contains("09090909"), "{text}");
        assert!(!text.contains("[9, 9"), "{text}");
    }
    // Only the last characters, as arti shows them.
    assert!(shown[1].contains(&full[full.len() - 9..]), "{}", shown[1]);
}
