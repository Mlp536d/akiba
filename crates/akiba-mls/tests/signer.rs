mod common;

use akiba_mls::{IdentitySigner, Provider};
use akiba_proto::identity::Identity;
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::Signer;
use openmls_traits::types::SignatureScheme;

fn sign_content(label: &str, content: &[u8]) -> Vec<u8> {
    let label = format!("MLS 1.0 {label}");
    let mut out = vec![label.len() as u8];
    out.extend_from_slice(label.as_bytes());
    out.push(content.len() as u8);
    out.extend_from_slice(content);
    out
}

#[test]
fn adapter_signature_verifies_with_libcrux() {
    let id = Identity::generate();
    let signer = IdentitySigner::new(&id);
    assert_eq!(signer.signature_scheme(), SignatureScheme::ED25519);
    let payload = sign_content("LeafNodeTBS", b"leaf");
    let sig = signer.sign(&payload).unwrap();
    let provider = Provider::new().unwrap();
    provider
        .crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &payload,
            &id.public().to_bytes(),
            &sig,
        )
        .unwrap();
    // Akiba's own signing domain is not MLS's: refused.
    assert!(signer.sign(b"\x0cakiba/msg/v1hello").is_err());
}

#[test]
fn adapter_debug_shows_fingerprint_only() {
    let id = Identity::generate();
    let shown = format!("{:?}", IdentitySigner::new(&id));
    assert!(shown.contains(&id.public().fingerprint().to_string()));
    let secret: String = id
        .secret_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!shown.contains(&secret));
    assert!(!shown.contains(&format!("{:?}", id.secret_bytes().as_slice())));
}

#[test]
fn two_member_group_works_with_the_adapter() {
    let (mut kenji, mut lina) = common::kenji_and_lina();
    let to_lina = kenji.send(b"hi lina");
    assert_eq!(lina.receive(&to_lina), b"hi lina");
    let to_kenji = lina.send(b"hi kenji");
    assert_eq!(kenji.receive(&to_kenji), b"hi kenji");
}
