//! Fixed vectors: changing any of these bytes is a protocol break.

use akiba_proto::identity::Identity;
use akiba_proto::message::{
    AuthoredMessage, Body, Lifetime, MessageError, MessageId, MessageMode, RoomId, SignedMessage,
    Timestamp,
};
use akiba_proto::wire;
use sha2::{Digest, Sha256};

const SECRET: [u8; 32] = [1u8; 32];
const SENT_AT: u64 = 1_800_000_000_000;

/// Ed25519 signature (RFC 8032, deterministic) of the vector below, frozen at first run.
const EXPECTED_SIGNATURE: &str = "ec48c05ecc5c2aedc787fe80b0c5c19db4e407f2ec37369a7c3f1373e20daa0f9cd4cda7dec90e819dd1346c4f1683a7f0ea0c6222103a6f238cb6d7f3ee3701";

/// The same message in version 2, frozen at first run too.
const EXPECTED_SIGNATURE_V2: &str = "ad36032068c8303320a1986348844764d44a39832b7dc69526b596a804269cb021cf02435d7764b7153630c65fcafdfdf9a4f5b341d750b760c67b70891d8d0b";

/// And in version 4, with its lifetime, frozen at first run too.
const EXPECTED_SIGNATURE_V4: &str = "00d74850c348be1676bf0f36c38dab28314956ff459c69bad24d083df56b3faec6a0ebc6c9da7f382a3ee109f6f28009839c453691583ac5546699e861de7006";

/// And in version 3, frozen at first run too.
const EXPECTED_SIGNATURE_V3: &str = "e4a02342ab9431d80c9b1e6affe6295dbeff757d0ed2aeef78eb97ac06519e55955d3cb85112c317101de933f566ff6b4bc330bb3962b68293d9d7064efbb907";

fn vector_message() -> AuthoredMessage {
    vector_message_of(1)
}

fn vector_message_of(version: u16) -> AuthoredMessage {
    AuthoredMessage {
        version,
        room: RoomId([9u8; 32]),
        id: MessageId([3u8; 16]),
        author: Identity::from_secret_bytes(&SECRET).public(),
        sent_at: Timestamp(SENT_AT),
        mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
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

#[test]
fn version_1_messages_are_still_read_and_verified() {
    let signature: Vec<u8> = (0..64)
        .map(|i| u8::from_str_radix(&EXPECTED_SIGNATURE[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let signed = SignedMessage {
        message: vector_message(),
        signature: signature.try_into().unwrap(),
    };
    let read = wire::decode(&wire::encode(&signed)).unwrap();
    assert_eq!(read.message.version, 1);
    assert_eq!(read.verify(), Ok(()));
    assert_eq!(read, signed);
}

#[test]
fn version_2_vector_is_stable() {
    let m = vector_message_of(2);
    let mut expected = vec![0x02];
    expected.extend([0x09; 32]);
    expected.extend([0x03; 16]);
    expected.extend(m.author.to_bytes());
    expected.extend(varint(SENT_AT));
    expected.push(0x00);
    let body: Vec<u8> = [&[0x00, 0x05][..], b"hello"].concat();
    expected.extend(Sha256::digest(&body));
    assert_eq!(hex(&m.signing_bytes()), hex(&expected));
    let signature = Identity::from_secret_bytes(&SECRET).sign(b"akiba/msg/v1", &expected);
    assert_eq!(hex(&signature), EXPECTED_SIGNATURE_V2);
    let signed = SignedMessage {
        message: m,
        signature,
    };
    assert_eq!(signed.verify(), Ok(()));
}

/// The signing bytes of the vector message in `version`: only the first byte
/// changes with it.
fn expected_bytes(m: &AuthoredMessage, version: u8) -> Vec<u8> {
    let mut expected = vec![version];
    expected.extend([0x09; 32]);
    expected.extend([0x03; 16]);
    expected.extend(m.author.to_bytes());
    expected.extend(varint(SENT_AT));
    expected.push(0x00);
    let body: Vec<u8> = [&[0x00, 0x05][..], b"hello"].concat();
    expected.extend(Sha256::digest(&body));
    expected
}

fn unhex(s: &str) -> [u8; 64] {
    let bytes: Vec<u8> = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

#[test]
fn version_1_and_2_vectors_are_unchanged() {
    for (version, frozen) in [(1, EXPECTED_SIGNATURE), (2, EXPECTED_SIGNATURE_V2)] {
        let m = vector_message_of(version);
        let expected = expected_bytes(&m, version as u8);
        assert_eq!(hex(&m.signing_bytes()), hex(&expected), "v{version}");
        let signature = Identity::from_secret_bytes(&SECRET).sign(b"akiba/msg/v1", &expected);
        assert_eq!(hex(&signature), frozen, "v{version}");
        // Still read and verified with this build.
        let signed = SignedMessage {
            message: m,
            signature: unhex(frozen),
        };
        let read = wire::decode(&wire::encode(&signed)).unwrap();
        assert_eq!(read.verify(), Ok(()), "v{version}");
    }
}

#[test]
fn version_3_vector_is_stable() {
    let m = vector_message_of(3);
    let expected = expected_bytes(&m, 3);
    assert_eq!(hex(&m.signing_bytes()), hex(&expected));
    let signature = Identity::from_secret_bytes(&SECRET).sign(b"akiba/msg/v1", &expected);
    assert_eq!(hex(&signature), EXPECTED_SIGNATURE_V3);
    let signed = SignedMessage {
        message: m,
        signature,
    };
    assert_eq!(signed.verify(), Ok(()));
    assert_eq!(wire::decode(&wire::encode(&signed)).unwrap(), signed);
}

/// Version 4 signs the lifetime after the mode: `0x00` (ephemeral), then its
/// tag (H1 = 0 to H24 = 4). Permanent stays `0x01` alone.
#[test]
fn version_4_vector_is_stable() {
    let mut m = vector_message_of(4);
    let mut expected = vec![0x04];
    expected.extend([0x09; 32]);
    expected.extend([0x03; 16]);
    expected.extend(m.author.to_bytes());
    expected.extend(varint(SENT_AT));
    expected.extend([0x00, 0x03]);
    let body: Vec<u8> = [&[0x00, 0x05][..], b"hello"].concat();
    expected.extend(Sha256::digest(&body));
    assert_eq!(hex(&m.signing_bytes()), hex(&expected));
    let signature = Identity::from_secret_bytes(&SECRET).sign(b"akiba/msg/v1", &expected);
    assert_eq!(hex(&signature), EXPECTED_SIGNATURE_V4);
    let signed = SignedMessage {
        message: m.clone(),
        signature,
    };
    assert_eq!(signed.verify(), Ok(()));
    assert_eq!(wire::decode(&wire::encode(&signed)).unwrap(), signed);

    let at = expected.len() - 33;
    for (lifetime, tag) in [
        (Lifetime::H1, 0u8),
        (Lifetime::H4, 1),
        (Lifetime::H8, 2),
        (Lifetime::H12, 3),
        (Lifetime::H24, 4),
    ] {
        m.mode = MessageMode::Ephemeral(lifetime);
        assert_eq!(m.signing_bytes()[at], tag, "{lifetime:?}");
    }
    m.mode = MessageMode::Permanent;
    assert_eq!(m.signing_bytes()[at - 1..at + 1], [0x01, expected[at + 1]]);
}

/// The vector of version 3 still verifies with this build, and reads as 12 h.
#[test]
fn version_3_vector_reads_as_twelve_hours() {
    let signed = SignedMessage {
        message: vector_message_of(3),
        signature: unhex(EXPECTED_SIGNATURE_V3),
    };
    let read = wire::decode(&wire::encode(&signed)).unwrap();
    assert_eq!(read.message.mode, MessageMode::Ephemeral(Lifetime::H12));
    assert_eq!(read.verify(), Ok(()));
    assert_eq!(read.expires_at(), Some(Timestamp(SENT_AT + 12 * 3_600_000)));
}
