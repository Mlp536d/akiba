use akiba_proto::deletion::{DeletionError, MAX_DELETION_BYTES, SignedDeletion};
use akiba_proto::identity::Identity;
use akiba_proto::message::{MessageId, MessageKey, RoomId, Timestamp};
use akiba_proto::wire::WireError;
use proptest::prelude::*;

const ROOM: RoomId = RoomId([9u8; 32]);
const T: Timestamp = Timestamp(1_800_000_000_000);

fn kenji() -> Identity {
    Identity::from_secret_bytes(&[1u8; 32])
}

fn target() -> MessageKey {
    MessageKey {
        author: kenji().public(),
        id: MessageId([5u8; 16]),
    }
}

fn deletion() -> SignedDeletion {
    SignedDeletion::sign(&kenji(), ROOM, target(), T)
}

#[test]
fn a_signed_deletion_verifies_and_round_trips() {
    let d = deletion();
    assert_eq!(d.version, akiba_proto::PROTOCOL_VERSION);
    assert_eq!(d.by, kenji().public());
    assert_eq!(d.verify(), Ok(()));
    let bytes = d.encode();
    assert!(bytes.len() <= MAX_DELETION_BYTES);
    assert_eq!(SignedDeletion::decode(&bytes), Ok(d));
}

#[test]
fn a_tampered_deletion_is_refused() {
    let lina = Identity::from_secret_bytes(&[2u8; 32]).public();
    let changes: [fn(&mut SignedDeletion, akiba_proto::identity::PublicIdentity); 6] = [
        |d, _| d.room = RoomId([7u8; 32]),
        |d, _| d.target.id = MessageId([6u8; 16]),
        |d, other| d.target.author = other,
        |d, other| d.by = other,
        |d, _| d.at = Timestamp(d.at.0 + 1),
        |d, _| d.signature[0] ^= 1,
    ];
    for change in changes {
        let mut d = deletion();
        change(&mut d, lina);
        assert_eq!(d.verify(), Err(DeletionError::BadSignature));
    }
    let mut d = deletion();
    d.version = 1;
    assert_eq!(d.verify(), Err(DeletionError::UnsupportedVersion(1)));
}

#[test]
fn decode_is_strict() {
    let bytes = deletion().encode();
    assert_eq!(
        SignedDeletion::decode(&[bytes.as_slice(), &[0]].concat()),
        Err(WireError::TrailingBytes)
    );
    assert_eq!(
        SignedDeletion::decode(&bytes[..bytes.len() - 1]),
        Err(WireError::Malformed)
    );
    assert_eq!(
        SignedDeletion::decode(&vec![0u8; MAX_DELETION_BYTES + 1]),
        Err(WireError::TooLarge)
    );
    let mut old = bytes.clone();
    old[0] = 1;
    assert_eq!(
        SignedDeletion::decode(&old),
        Err(WireError::UnsupportedVersion(1))
    );
}

proptest! {
    #[test]
    fn deletion_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(d) = SignedDeletion::decode(&bytes) {
            let _ = d.verify();
            prop_assert_eq!(SignedDeletion::decode(&d.encode()), Ok(d));
        }
    }
}
