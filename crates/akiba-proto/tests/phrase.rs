use akiba_proto::identity::{Identity, Nick};
use akiba_proto::phrase::{
    AbortReason, ContactCard, MAX_CIPHERTEXT_BYTES, MAX_FRAME_BYTES, MAX_KEY_PACKAGE_BYTES,
    MAX_SEALED_BYTES, MAX_WELCOME_BYTES, PhraseFrame, PhraseMsg, decode_frame, decode_msg,
    encode_frame, encode_msg,
};
use akiba_proto::wire::WireError;
use proptest::prelude::*;

fn messages() -> Vec<PhraseMsg> {
    let nick = || Nick::parse("lina").unwrap();
    vec![
        PhraseMsg::Hello {
            commitment: [1; 32],
        },
        PhraseMsg::Offer {
            issuer: Identity::from_secret_bytes(&[2; 32]).public(),
            nick: nick(),
            nonce: [3; 32],
            room: None,
        },
        PhraseMsg::Offer {
            issuer: Identity::from_secret_bytes(&[2; 32]).public(),
            nick: nick(),
            nonce: [3; 32],
            room: Some(akiba_proto::phrase::PhraseRoom {
                id: akiba_proto::message::RoomId([8; 32]),
                name: akiba_proto::room::RoomName::parse("#den").unwrap(),
            }),
        },
        PhraseMsg::Reveal {
            nonce: [4; 32],
            key_package: vec![5; MAX_KEY_PACKAGE_BYTES],
            nick: nick(),
        },
        PhraseMsg::Welcome {
            welcome: vec![6; MAX_WELCOME_BYTES],
        },
        PhraseMsg::Sealed {
            mls: vec![7; MAX_SEALED_BYTES],
        },
        PhraseMsg::Confirmed,
        PhraseMsg::Abort {
            reason: AbortReason::CodeMismatch,
        },
    ]
}

#[test]
fn messages_roundtrip_and_fit_in_a_frame() {
    for msg in messages() {
        let bytes = encode_msg(&msg);
        assert!(bytes.len() <= 64 * 1024);
        assert!(decode_msg(&bytes).unwrap() == msg);
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode_msg(&longer).is_err());
        assert!(decode_msg(&bytes[..bytes.len() - 1]).is_err());
    }
}

#[test]
fn oversized_fields_are_refused() {
    for msg in [
        PhraseMsg::Reveal {
            nonce: [0; 32],
            key_package: vec![0; MAX_KEY_PACKAGE_BYTES + 1],
            nick: Nick::parse("lina").unwrap(),
        },
        PhraseMsg::Welcome {
            welcome: vec![0; MAX_WELCOME_BYTES + 1],
        },
        PhraseMsg::Sealed {
            mls: vec![0; MAX_SEALED_BYTES + 1],
        },
    ] {
        assert!(decode_msg(&encode_msg(&msg)) == Err(WireError::TooLarge));
    }
}

#[test]
fn received_nicks_follow_the_nick_rules() {
    let bytes = encode_msg(&PhraseMsg::Reveal {
        nonce: [0; 32],
        key_package: vec![],
        nick: Nick::parse("lina").unwrap(),
    });
    let at = bytes.windows(4).position(|w| w == b"lina").unwrap();
    for bad in [b"li a", b"li\na", b"l<b>"] {
        let mut forged = bytes.clone();
        forged[at..at + 4].copy_from_slice(bad);
        assert!(decode_msg(&forged) == Err(WireError::Malformed));
    }
}

#[test]
fn frames_roundtrip_and_check_the_version_first() {
    let frame = PhraseFrame {
        version: 3,
        seq: u32::MAX,
        nonce: [9; 24],
        ciphertext: vec![1; MAX_CIPHERTEXT_BYTES],
    };
    let bytes = encode_frame(&frame);
    assert!(bytes.len() <= MAX_FRAME_BYTES);
    assert!(decode_frame(&bytes).unwrap() == frame);
    assert!(decode_frame(&[bytes.as_slice(), &[0]].concat()) == Err(WireError::TrailingBytes));
    // Versions 2 and 4: refused before the body is read.
    assert!(decode_frame(&[2, 0xff]) == Err(WireError::UnsupportedVersion(2)));
    assert!(decode_frame(&[4, 0xff]) == Err(WireError::UnsupportedVersion(4)));
    assert!(decode_frame(&vec![1; MAX_FRAME_BYTES + 1]) == Err(WireError::TooLarge));
    let too_long = PhraseFrame {
        seq: 0,
        ciphertext: vec![1; MAX_CIPHERTEXT_BYTES + 1],
        ..frame
    };
    assert!(decode_frame(&encode_frame(&too_long)) == Err(WireError::TooLarge));
}

#[test]
fn contact_card_is_64_strict_bytes() {
    let card = ContactCard {
        onion: [1; 32],
        client_key: [2; 32],
    };
    let bytes = card.to_bytes();
    assert_eq!(bytes[..32], [1; 32]);
    assert_eq!(bytes[32..], [2; 32]);
    assert!(ContactCard::from_bytes(&bytes) == Some(card));
    assert!(ContactCard::from_bytes(&bytes[..63]).is_none());
    assert!(ContactCard::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_none());
}

#[test]
fn debug_shows_no_content() {
    for msg in messages() {
        let text = format!("{msg:?}");
        assert!(text.len() < 40 && !text.contains("lina"), "{text}");
    }
    let card = ContactCard {
        onion: [111; 32],
        client_key: [112; 32],
    };
    assert_eq!(format!("{card:?}"), "ContactCard(..)");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn phrase_frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..70_000)) {
        let _ = decode_frame(&bytes);
        let _ = decode_msg(&bytes);
    }

    #[test]
    fn changed_messages_never_panic(which in 0usize..7, at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut bytes = encode_msg(&messages()[which]);
        let at = at.index(bytes.len());
        bytes[at] = byte;
        let _ = decode_msg(&bytes);
    }
}
