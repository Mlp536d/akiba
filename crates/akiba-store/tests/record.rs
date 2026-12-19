use akiba_store::kdf::{KdfParams, StoreKeys, derive_master_key};
use akiba_store::record::{
    MAX_VALUE_BYTES, RecordError, Table, open, pad, record_key, seal, unpad,
};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
fn keys(pw: &str) -> StoreKeys {
    StoreKeys::from_master(&derive_master_key(pw.as_bytes(), &[3u8; 16], &FAST).unwrap())
}

#[test]
fn padding_uses_size_buckets() {
    for (len, total) in [
        (0, 256),
        (252, 256),
        (253, 1024),
        (1020, 1024),
        (1021, 4096),
        (65_532, 65_536),
        (65_533, 131_072),
    ] {
        assert_eq!(pad(&vec![1u8; len]).unwrap().len(), total, "len {len}");
    }
    assert_eq!(unpad(&pad(b"kenji").unwrap()).unwrap(), b"kenji");
}

#[test]
fn padding_is_checked_strictly() {
    let mut p = pad(b"abc").unwrap();
    *p.last_mut().unwrap() = 1;
    assert!(matches!(unpad(&p), Err(RecordError::BadPadding)));
    let mut p = pad(b"abc").unwrap();
    p[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(unpad(&p), Err(RecordError::BadPadding)));
    assert_eq!(MAX_VALUE_BYTES, 16 * 1024 * 1024);
    assert!(matches!(
        pad(&vec![0u8; MAX_VALUE_BYTES + 1]),
        Err(RecordError::TooLarge)
    ));
}

#[test]
fn sealing_twice_uses_fresh_nonces() {
    let k = keys("correct horse");
    let a = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    let b = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    assert_ne!(a[..24], b[..24]);
    assert_eq!(&*open(&k, Table::Contacts, b"kenji", &a).unwrap(), b"v");
}

#[test]
fn swapped_records_are_rejected() {
    let k = keys("correct horse");
    let s = seal(&k, Table::Contacts, b"kenji", b"v").unwrap();
    assert!(matches!(
        open(&k, Table::Contacts, b"lina", &s),
        Err(RecordError::Decrypt)
    ));
    assert!(matches!(
        open(&k, Table::Settings, b"kenji", &s),
        Err(RecordError::Decrypt)
    ));
}

#[test]
fn wrong_password_cannot_open() {
    let s = seal(&keys("correct horse"), Table::Contacts, b"kenji", b"v").unwrap();
    assert!(matches!(
        open(&keys("wrong horse"), Table::Contacts, b"kenji", &s),
        Err(RecordError::Decrypt)
    ));
}

#[test]
fn record_keys_are_opaque_and_distinct() {
    let k = keys("correct horse");
    let a = record_key(&k, Table::Contacts, b"kenji");
    assert_eq!(a, record_key(&k, Table::Contacts, b"kenji"));
    assert_ne!(a, record_key(&k, Table::Settings, b"kenji"));
    assert_ne!(a, record_key(&k, Table::Contacts, b"lina"));
    assert_ne!(a, record_key(&keys("other"), Table::Contacts, b"kenji"));
}

#[test]
fn secrets_are_not_in_debug_output() {
    let k = keys("correct horse");
    let d = format!("{k:?}");
    assert!(!d.chars().any(|c| c.is_ascii_digit()));
}

#[test]
#[ignore = "timing on the dev machine: cargo test --release -- --ignored"]
fn default_params_cost_on_this_machine() {
    let start = std::time::Instant::now();
    derive_master_key(b"correct horse", &[3u8; 16], &KdfParams::PROFILE_DEFAULT).unwrap();
    let elapsed = start.elapsed();
    println!("argon2id default: {elapsed:?}");
    assert!(elapsed < std::time::Duration::from_secs(3));
}
