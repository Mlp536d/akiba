use akiba_proto::identity::{Identity, IdentityError, Nick, PublicIdentity};
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn fingerprint_is_first_4_bytes_of_domain_separated_sha256() {
    let id = Identity::from_secret_bytes(&[7u8; 32]);
    let mut h = Sha256::new();
    h.update(b"akiba/fingerprint/v1");
    h.update(id.public().to_bytes());
    let expected = hex(&h.finalize()[..4]);
    assert_eq!(id.public().fingerprint().to_string(), expected);
    assert_eq!(expected.len(), 8);
}

#[test]
fn fingerprint_prefix_accepts_4_to_8_hex_chars() {
    let fp = Identity::from_secret_bytes(&[7u8; 32])
        .public()
        .fingerprint();
    let s = fp.to_string();
    assert!(fp.matches_prefix(&s[..4]).unwrap());
    assert!(fp.matches_prefix(&s).unwrap());
    assert!(fp.matches_prefix(&s.to_uppercase()).unwrap());
    assert!(fp.matches_prefix(&s[..3]).is_err());
    assert!(fp.matches_prefix(&format!("{s}0")).is_err());
    assert!(fp.matches_prefix("zzzz").is_err());
}

#[test]
fn signature_is_bound_to_domain_and_message() {
    let id = Identity::generate();
    let sig = id.sign(b"akiba/test", b"hello");
    let pk = id.public();
    assert!(pk.verify(b"akiba/test", b"hello", &sig).is_ok());
    assert!(matches!(
        pk.verify(b"akiba/other", b"hello", &sig),
        Err(IdentityError::BadSignature)
    ));
    assert!(matches!(
        pk.verify(b"akiba/test", b"hellO", &sig),
        Err(IdentityError::BadSignature)
    ));
}

#[test]
fn small_order_public_key_is_rejected() {
    let mut neutral = [0u8; 32];
    neutral[0] = 1;
    assert!(matches!(
        PublicIdentity::from_bytes(&neutral),
        Err(IdentityError::WeakKey)
    ));
}

#[test]
fn secret_bytes_roundtrip() {
    let id = Identity::generate();
    let again = Identity::from_secret_bytes(&id.secret_bytes());
    assert_eq!(id.public(), again.public());
}

#[test]
fn debug_never_prints_the_secret() {
    let id = Identity::from_secret_bytes(&[0xAB; 32]);
    let d = format!("{id:?}");
    assert!(!d.contains("abababab") && !d.contains("171, 171"));
    assert!(d.contains(&id.public().fingerprint().to_string()));
}

#[test]
fn nick_rules() {
    let longest = "a".repeat(24);
    for ok in [
        "kenji",
        "ñandú",
        "noor-x",
        "yuki_2",
        "大樹",
        longest.as_str(),
    ] {
        assert!(Nick::parse(ok).is_ok(), "{ok}");
    }
    let too_long = "a".repeat(25);
    for bad in [
        "",
        "a b",
        "kenji#a3f9",
        "@lina",
        "~sam",
        "tab\tx",
        too_long.as_str(),
    ] {
        assert!(Nick::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn sign_mls_refuses_non_mls_payloads() {
    let id = Identity::generate();
    let mut ours = vec![12u8];
    ours.extend_from_slice(b"akiba/msg/v1");
    ours.extend_from_slice(b"hello");
    assert!(matches!(
        id.sign_mls(&ours),
        Err(IdentityError::NotMlsPayload)
    ));
    assert!(matches!(
        id.sign_mls(&[]),
        Err(IdentityError::NotMlsPayload)
    ));
    // Label length outside 8..=63, or a label that is not MLS's.
    let mut long = vec![64u8];
    long.extend_from_slice(b"MLS 1.0 x");
    assert!(matches!(
        id.sign_mls(&long),
        Err(IdentityError::NotMlsPayload)
    ));
    let mut short = vec![7u8];
    short.extend_from_slice(b"MLS 1.0 ");
    assert!(matches!(
        id.sign_mls(&short),
        Err(IdentityError::NotMlsPayload)
    ));
    assert!(matches!(
        id.sign_mls(b"\x10MLS 1.1 KeyPackageTBS"),
        Err(IdentityError::NotMlsPayload)
    ));
}

#[test]
fn sign_mls_signs_the_raw_payload() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let id = Identity::generate();
    let mut payload = vec![19u8];
    payload.extend_from_slice(b"MLS 1.0 LeafNodeTBS");
    payload.extend_from_slice(&[3, 1, 2, 3]);
    let sig = id.sign_mls(&payload).unwrap();
    let key = VerifyingKey::from_bytes(&id.public().to_bytes()).unwrap();
    assert!(key.verify(&payload, &Signature::from_bytes(&sig)).is_ok());
}
