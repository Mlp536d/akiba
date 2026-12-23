use akiba_proto::identity::{Identity, IdentityError, Nick, NickError, PublicIdentity};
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
fn invisible_and_mixed_script_nicks_are_refused() {
    for bad in [
        // Hangul filler, a letter that shows nothing.
        "\u{3164}",
        "lina\u{3164}",
        // Latin with a Cyrillic "е".
        "k\u{0435}nji",
        // Latin with a Greek "ο".
        "n\u{03bf}or",
        // Not invisible, but discouraged in names.
        "\u{01c3}sam",
    ] {
        assert_eq!(Nick::parse(bad), Err(NickError::Misleading), "{bad:?}");
    }
    // The old rules still come first.
    assert_eq!(Nick::parse(""), Err(NickError::Empty));
    assert_eq!(Nick::parse("a b"), Err(NickError::ForbiddenChar(' ')));
    // A received nick is held to the same rules.
    let saved = Nick::from_saved("k\u{0435}nji").unwrap();
    let bytes = postcard::to_allocvec(&saved).unwrap();
    assert!(postcard::from_bytes::<Nick>(&bytes).is_err());
}

#[test]
fn accents_and_whole_other_alphabets_are_accepted() {
    for ok in [
        "zoé",
        "кира",
        "ゆき",
        "大樹",
        "ゆき2",
        "noor-x",
        "yuki_2",
        "αθηνα",
    ] {
        assert_eq!(Nick::parse(ok).map(|n| n.to_string()), Ok(ok.to_owned()));
    }
    // A decomposed accent is composed first.
    assert_eq!(Nick::parse("zoe\u{0301}").unwrap().as_str(), "zoé");
    let nfd_too_long = "e\u{0301}".repeat(24);
    assert_eq!(Nick::parse(&nfd_too_long).unwrap().as_str(), "é".repeat(24));
}

#[test]
fn look_alikes_of_another_alphabet_are_found() {
    let n = |s: &str| Nick::parse(s).unwrap();
    // Whole Cyrillic "сор".
    let cyrillic = n("\u{0441}\u{043e}\u{0440}");
    assert!(cyrillic.looks_like(&n("cop")));
    assert!(n("cop").looks_like(&cyrillic));
    assert!(n("Lina").looks_like(&n("lina")));
    assert!(n("rnoor").looks_like(&n("moor")));
    assert!(n("Il").looks_like(&n("ll")));
    assert!(n("kenji").looks_like(&n("kenji")));
    assert!(!n("lina").looks_like(&n("noor")));
    assert!(!n("lina").looks_like(&n("linas")));
}

#[test]
fn saved_nicks_keep_the_old_rules() {
    for old in ["k\u{0435}nji", "\u{3164}", "kenji"] {
        assert_eq!(Nick::from_saved(old).unwrap().as_str(), old);
    }
    assert_eq!(Nick::from_saved(""), Err(NickError::Empty));
    assert_eq!(Nick::from_saved("a b"), Err(NickError::ForbiddenChar(' ')));
    assert_eq!(Nick::from_saved(&"a".repeat(25)), Err(NickError::TooLong));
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
