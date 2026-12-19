//! Fixed vectors: changing any of these bytes is a protocol break.

use akiba_proto::identity::Identity;
use akiba_proto::message::{
    AuthoredMessage, Body, MessageError, MessageId, MessageMode, RoomId, SignedMessage, Timestamp,
};
use sha2::{Digest, Sha256};

const SECRET: [u8; 32] = [1u8; 32];
const SENT_AT: u64 = 1_800_000_000_000;

/// Ed25519 signature (RFC 8032, deterministic) of the vector below, frozen at first run.
const EXPECTED_SIGNATURE: &str = "ec48c05ecc5c2aedc787fe80b0c5c19db4e407f2ec37369a7c3f1373e20daa0f9cd4cda7dec90e819dd1346c4f1683a7f0ea0c6222103a6f238cb6d7f3ee3701";

fn vector_message() -> AuthoredMessage {
    AuthoredMessage {
        version: 1,
        room: RoomId([9u8; 32]),
        id: MessageId([3u8; 16]),
        author: Identity::from_secret_bytes(&SECRET).public(),
        sent_at: Timestamp(SENT_AT),
        mode: MessageMode::Ephemeral,
        body: Body::Text("hello".into()),
    }
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn signing_bytes_vector_is_stable() {
    let m = vector_message();

    let mut expected = vec![0x01];
    expected.extend([0x09; 32]);
    expected.extend([0x03; 16]);
    expected.extend(m.author.to_bytes());
    expected.extend(varint(SENT_AT));
    expected.push(0x00);
    // postcard(Body::Text("hello")) = variant 0, length 5, the UTF-8 bytes.
    let body: Vec<u8> = [&[0x00, 0x05][..], b"hello"].concat();
    expected.extend(Sha256::digest(&body));
    assert_eq!(hex(&m.signing_bytes()), hex(&expected));
    assert_eq!(
        m.content_hash(),
        <[u8; 32]>::from(Sha256::digest(&expected))
    );

    let signature = Identity::from_secret_bytes(&SECRET).sign(b"akiba/msg/v1", &expected);
    assert_eq!(hex(&signature), EXPECTED_SIGNATURE);

    // The signed bytes are `[len(domain)] || domain || signing_bytes`: checked with
    // ed25519-dalek directly, so the framing is pinned too.
    let framed = [&[12u8][..], b"akiba/msg/v1", &expected].concat();
    let key = ed25519_dalek::VerifyingKey::from_bytes(&m.author.to_bytes()).unwrap();
    key.verify_strict(&framed, &ed25519_dalek::Signature::from_bytes(&signature))
        .unwrap();

    let signed = SignedMessage {
        message: m,
        signature,
    };
    assert_eq!(signed.verify(), Ok(()));
}

#[test]
fn tampering_is_detected() {
    let identity = Identity::from_secret_bytes(&SECRET);
    let message = vector_message();
    let signature = identity.sign(b"akiba/msg/v1", &message.signing_bytes());
    let signed = SignedMessage { message, signature };
    assert_eq!(signed.verify(), Ok(()));

    let mut f = signed.clone();
    f.message.id = MessageId([4u8; 16]);
    assert_eq!(f.verify(), Err(MessageError::BadSignature));

    let mut f = signed.clone();
    f.message.body = Body::Action("hello".into());
    assert_eq!(f.verify(), Err(MessageError::BadSignature));

    for bit in 0..8 {
        let mut f = signed.clone();
        f.signature[0] ^= 1 << bit;
        assert_eq!(f.verify(), Err(MessageError::BadSignature), "bit {bit}");
    }

    let mut f = signed.clone();
    f.message.author = Identity::from_secret_bytes(&[2u8; 32]).public();
    assert_eq!(f.verify(), Err(MessageError::BadSignature));
}
