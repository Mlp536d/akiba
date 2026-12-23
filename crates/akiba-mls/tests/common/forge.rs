//! KeyPackages a malicious invitee could send: valid signatures over keys
//! OpenMLS does not check (as in step 7 of the MLS spike).

use akiba_mls::IdentitySigner;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _, VLBytes};
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use openmls_traits::signatures::Signer;

use super::Member;

fn vl(bytes: &[u8]) -> Vec<u8> {
    VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .unwrap()
}

fn read_vl(r: &mut &[u8]) -> Vec<u8> {
    VLBytes::tls_deserialize(r).unwrap().as_slice().to_vec()
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = r.split_at(n);
    *r = tail;
    head
}

/// SignWithLabel (RFC 9420, section 5.1.2).
fn sign_with_label(signer: &IdentitySigner<'_>, label: &str, tbs: &[u8]) -> Vec<u8> {
    let mut content = vl(format!("MLS 1.0 {label}").as_bytes());
    content.extend(vl(tbs));
    signer.sign(&content).unwrap()
}

/// A KeyPackage of `member` with its init key and/or its leaf encryption key
/// replaced, both signatures redone with the member's own key.
fn reforged(member: &Member, init_key: Option<&[u8]>, leaf_key: Option<&[u8]>) -> KeyPackage {
    reforge(&member.key_package(), &member.identity, init_key, leaf_key)
}

/// `key_package` of `identity` with its init key and/or its leaf encryption key
/// replaced, both signatures redone with the identity's key.
pub fn reforge(
    key_package: &KeyPackage,
    identity: &akiba_proto::identity::Identity,
    init_key: Option<&[u8]>,
    leaf_key: Option<&[u8]>,
) -> KeyPackage {
    let bytes = key_package.tls_serialize_detached().unwrap();
    let mut r: &[u8] = &bytes;
    let head = take(&mut r, 4).to_vec(); // version, ciphersuite
    let original_init = read_vl(&mut r);
    let original_leaf_key = read_vl(&mut r);
    // Leaf node fields after the encryption key, up to its signature.
    let body_start = r;
    read_vl(&mut r); // signature key
    take(&mut r, 2); // credential type
    read_vl(&mut r); // basic identity
    for _ in 0..5 {
        read_vl(&mut r); // capabilities
    }
    assert_eq!(take(&mut r, 1), [1], "leaf node source: key_package");
    take(&mut r, 16); // lifetime
    read_vl(&mut r); // leaf extensions
    let body = &body_start[..body_start.len() - r.len()];
    read_vl(&mut r); // leaf signature
    let extensions_start = r;
    read_vl(&mut r); // key package extensions
    let extensions = &extensions_start[..extensions_start.len() - r.len()];
    read_vl(&mut r); // key package signature
    assert!(r.is_empty());

    let signer = IdentitySigner::new(identity);
    let mut leaf = vl(leaf_key.unwrap_or(&original_leaf_key));
    leaf.extend_from_slice(body);
    let leaf_signature = sign_with_label(&signer, "LeafNodeTBS", &leaf);
    leaf.extend(vl(&leaf_signature));

    let mut tbs = head;
    tbs.extend(vl(init_key.unwrap_or(&original_init)));
    tbs.extend(leaf);
    tbs.extend_from_slice(extensions);
    let signature = sign_with_label(&signer, "KeyPackageTBS", &tbs);
    tbs.extend(vl(&signature));
    KeyPackageIn::tls_deserialize_exact(tbs.as_slice())
        .unwrap()
        .validate(
            akiba_mls::Provider::new().unwrap().crypto(),
            ProtocolVersion::Mls10,
        )
        .expect("OpenMLS accepts the forged KeyPackage")
}

pub fn key_package_with_short_init_key(member: &Member) -> KeyPackage {
    reforged(member, Some(&[7u8; 32]), None)
}

pub fn key_package_with_short_leaf_key(member: &Member) -> KeyPackage {
    reforged(member, None, Some(&[9u8; 32]))
}
