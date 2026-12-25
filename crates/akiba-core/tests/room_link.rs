use akiba_core::framing::MAX_FRAME;
use akiba_core::room_link::{Access, RoomClientAuth, RoomLink, RoomServerAuth};
use akiba_core::session::CloseReason;
use akiba_mls::checks::Refusal;
use akiba_mls::{MlsError, XWING_PUBLIC_KEY_LEN, hpke};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::{MessageId, MessageKey};
use akiba_proto::room_link::{RoomBody, RoomOpening, decode_opening, encode_opening};
use akiba_tor::{OnionAddress, OnionIdentity};

fn onion() -> OnionAddress {
    OnionIdentity::generate().address()
}

fn member(_: &PublicIdentity) -> Access {
    Access::Member
}

fn refused(_: &PublicIdentity) -> Access {
    Access::Refused
}

/// Access must not be asked before the caller proved who it is.
fn never(_: &PublicIdentity) -> Access {
    panic!("access asked before a proof")
}

/// The four frames between `caller` and the service of `callee` at `at`:
/// hello, offer, the caller's proof, the callee's proof.
struct Handshake {
    frames: [Vec<u8>; 4],
    client: RoomLink,
    server: RoomLink,
}

fn connect_as(caller: &Identity, callee: &Identity, at: OnionAddress, access: Access) -> Handshake {
    let (mut client, hello) = RoomClientAuth::new(caller, callee.public(), at).unwrap();
    let mut server = RoomServerAuth::new(at);
    let step = server.on_frame(callee, &hello, never).unwrap();
    assert!(step.link.is_none());
    let offer = step.send.unwrap();
    let step = client.on_frame(caller, &offer).unwrap();
    assert!(step.link.is_none());
    let proof = step.send.unwrap();
    let step = server.on_frame(callee, &proof, |_| access).unwrap();
    let answer = step.send.unwrap();
    let server_link = step.link.unwrap();
    let step = client.on_frame(caller, &answer).unwrap();
    assert!(step.send.is_none());
    Handshake {
        frames: [hello, offer, proof, answer],
        client: step.link.unwrap(),
        server: server_link,
    }
}

fn connect(caller: &Identity, callee: &Identity) -> Handshake {
    connect_as(caller, callee, onion(), Access::Member)
}

fn carry(from: &mut RoomLink, to: &mut RoomLink, body: &RoomBody) -> Option<RoomBody> {
    let mut got = None;
    for frame in from.seal(body).unwrap() {
        assert!(frame.len() <= MAX_FRAME);
        assert!(got.is_none());
        got = to.open(&frame).unwrap();
    }
    got
}

#[test]
fn two_members_authenticate_and_share_keys() {
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let mut a = connect(&kenji, &lina);
    assert_eq!(a.client.peer, lina.public());
    assert_eq!(a.server.peer, kenji.public());
    assert_eq!(a.server.access, Access::Member);

    let body = RoomBody::Live {
        key: MessageKey {
            author: kenji.public(),
            id: MessageId([1; 16]),
        },
        bytes: b"see you at the tea house".to_vec(),
    };
    let frames = a.client.seal(&body).unwrap();
    assert!(!frames[0].windows(9).any(|w| w == b"tea house"));
    assert!(a.server.open(&frames[0]).unwrap() == Some(body.clone()));
    assert!(carry(&mut a.server, &mut a.client, &RoomBody::Ping) == Some(RoomBody::Ping));

    // Every connection has its own key.
    let mut b = connect(&kenji, &lina);
    let frame = a.client.seal(&body).unwrap();
    assert!(b.server.open(&frame[0]).is_err());

    // A departed member is let in, and the caller is told.
    let c = connect_as(&kenji, &lina, onion(), Access::Departed { epoch: 4 });
    assert_eq!(c.server.access, Access::Departed { epoch: 4 });
}

#[test]
fn a_large_body_crosses_the_link_in_parts() {
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let mut a = connect(&kenji, &lina);
    let body = RoomBody::GroupInfo((0..400_000u32).map(|i| i as u8).collect());
    assert!(a.client.seal(&body).unwrap().len() > 1);
    let mut b = connect(&kenji, &lina);
    assert!(carry(&mut b.client, &mut b.server, &body) == Some(body));
    // Over the bound, nothing is sealed and the link goes on.
    assert!(
        b.client
            .seal(&RoomBody::GroupInfo(vec![0; 600_000]))
            .is_err()
    );
    assert!(carry(&mut b.client, &mut b.server, &RoomBody::Ping) == Some(RoomBody::Ping));
}

#[test]
fn a_link_secret_is_never_derived_from_a_short_kem_key() {
    for len in [0, 32, XWING_PUBLIC_KEY_LEN - 1, XWING_PUBLIC_KEY_LEN + 1] {
        assert!(matches!(
            hpke::seal_secret(&vec![7; len]),
            Err(MlsError::Refused(Refusal::ShortHpkeKey { len: l })) if l == len
        ));
    }
    // A server offers nothing to such a key.
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let hello = encode_opening(&RoomOpening::Hello {
        nonce: [1; 32],
        identity: kenji.public(),
        kem: vec![7; 32],
    });
    let mut server = RoomServerAuth::new(onion());
    assert_eq!(
        server.on_frame(&lina, &hello, never).err(),
        Some(CloseReason::Protocol)
    );

    // Only the key that was asked for opens the secret.
    let (secret_key, public) = hpke::ephemeral().unwrap();
    assert_eq!(public.len(), XWING_PUBLIC_KEY_LEN);
    let (secret, sealed) = hpke::seal_secret(&public).unwrap();
    assert!(*secret != [0; 32]);
    assert_eq!(*hpke::open_secret(secret_key, &sealed).unwrap(), *secret);
    let (other, _) = hpke::ephemeral().unwrap();
    assert!(hpke::open_secret(other, &sealed).is_err());
    let (secret_key, public) = hpke::ephemeral().unwrap();
    let (_, sealed) = hpke::seal_secret(&public).unwrap();
    assert!(hpke::open_secret(secret_key, &sealed[..sealed.len() - 1]).is_err());
}

/// Whether a handshake where one side receives a changed hello or offer ever
/// gives a link.
fn goes_through(
    kenji: &Identity,
    lina: &Identity,
    change_hello: Option<(usize, u8)>,
    change_offer: Option<(usize, u8)>,
) -> bool {
    let at = onion();
    let (mut client, mut hello) = RoomClientAuth::new(kenji, lina.public(), at).unwrap();
    let mut server = RoomServerAuth::new(at);
    if let Some((i, bit)) = change_hello {
        hello[i] ^= bit;
    }
    let Ok(step) = server.on_frame(lina, &hello, member) else {
        return false;
    };
    let mut offer = step.send.unwrap();
    if let Some((i, bit)) = change_offer {
        offer[i] ^= bit;
    }
    let Ok(step) = client.on_frame(kenji, &offer) else {
        return false;
    };
    match server.on_frame(lina, &step.send.unwrap(), member) {
        Ok(step) => client.on_frame(kenji, &step.send.unwrap()).is_ok(),
        Err(_) => false,
    }
}

#[test]
fn a_changed_hello_or_offer_breaks_both_proofs() {
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    assert!(goes_through(&kenji, &lina, None, None));
    let at = onion();
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    let offer = RoomServerAuth::new(at)
        .on_frame(&lina, &hello, member)
        .unwrap()
        .send
        .unwrap();
    assert!(client.on_frame(&kenji, &offer).is_ok());

    // Every region of both frames: version, variant, nonce, identity, key.
    let hello_at = (0..36).chain((36..hello.len()).step_by(97));
    for i in hello_at {
        assert!(
            !goes_through(&kenji, &lina, Some((i, 1)), None),
            "hello {i}"
        );
    }
    let offer_at = (0..36).chain((36..offer.len()).step_by(97));
    for i in offer_at {
        assert!(
            !goes_through(&kenji, &lina, None, Some((i, 1))),
            "offer {i}"
        );
    }
    // The nonce feeds no key: only the signature covers it. Both sides hold the
    // same secret, and both refuse.
    let at = onion();
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    let mut server = RoomServerAuth::new(at);
    let offer = server
        .on_frame(&lina, &hello, member)
        .unwrap()
        .send
        .unwrap();
    let Ok(RoomOpening::Offer {
        mut nonce,
        identity,
        sealed,
    }) = decode_opening(&offer)
    else {
        panic!("not an offer")
    };
    nonce[0] ^= 1;
    let changed = encode_opening(&RoomOpening::Offer {
        nonce,
        identity,
        sealed,
    });
    let proof = client.on_frame(&kenji, &changed).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina, &proof, never).err(),
        Some(CloseReason::Refused)
    );
}

#[test]
fn a_proof_for_another_room_service_is_refused() {
    // The same two people: lina has one service per room.
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let (tea, chess) = (onion(), onion());
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), tea).unwrap();
    let mut server = RoomServerAuth::new(chess);
    let offer = server
        .on_frame(&lina, &hello, member)
        .unwrap()
        .send
        .unwrap();
    let proof = client.on_frame(&kenji, &offer).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina, &proof, never).err(),
        Some(CloseReason::Refused)
    );
}

#[test]
fn a_stranger_learns_nothing_before_its_proof() {
    let (kenji, lina, orin) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let at = onion();
    let mut sizes = Vec::new();
    for (caller, access) in [(&kenji, Access::Member), (&orin, Access::Refused)] {
        let (mut client, hello) = RoomClientAuth::new(caller, lina.public(), at).unwrap();
        let mut server = RoomServerAuth::new(at);
        let offer = server.on_frame(&lina, &hello, never).unwrap().send.unwrap();
        let proof = client.on_frame(caller, &offer).unwrap().send.unwrap();
        sizes.push((hello.len(), offer.len(), proof.len()));
        let answer = server.on_frame(&lina, &proof, |who| {
            assert_eq!(*who, caller.public());
            access
        });
        match access {
            Access::Refused => assert_eq!(answer.err(), Some(CloseReason::Refused)),
            _ => assert!(answer.unwrap().send.is_some()),
        }
    }
    assert_eq!(sizes[0], sizes[1]);

    // Claiming to be a member is not enough: no access is even looked up.
    let at = onion();
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    let mut server = RoomServerAuth::new(at);
    let offer = server.on_frame(&lina, &hello, never).unwrap().send.unwrap();
    let proof = client.on_frame(&orin, &offer).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina, &proof, never).err(),
        Some(CloseReason::Refused)
    );
    // Over: nothing more is answered.
    assert!(server.on_frame(&lina, &proof, never).is_err());
    assert!(server.on_frame(&lina, &hello, never).is_err());
}

#[test]
fn a_caller_refuses_anyone_but_the_member_it_called() {
    let (kenji, lina, orin) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let at = onion();
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    // orin holds the service it reached, and answers in its own name.
    let offer = RoomServerAuth::new(at)
        .on_frame(&orin, &hello, never)
        .unwrap()
        .send
        .unwrap();
    assert_eq!(
        client.on_frame(&kenji, &offer).err(),
        Some(CloseReason::Refused)
    );

    // Claiming to be lina, it cannot prove it.
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    let mut server = RoomServerAuth::new(at);
    let offer = server.on_frame(&orin, &hello, never).unwrap().send.unwrap();
    let Ok(RoomOpening::Offer { nonce, sealed, .. }) = decode_opening(&offer) else {
        panic!("not an offer")
    };
    let forged = encode_opening(&RoomOpening::Offer {
        nonce,
        identity: lina.public(),
        sealed,
    });
    let proof = client.on_frame(&kenji, &forged).unwrap().send.unwrap();
    assert!(server.on_frame(&orin, &proof, member).is_err());
    // Nor does the caller take its own proof back as an answer.
    assert!(client.on_frame(&kenji, &proof).is_err());
}

#[test]
fn replayed_or_reordered_frames_are_refused() {
    let (kenji, lina) = (Identity::generate(), Identity::generate());
    let at = onion();
    let mut a = connect_as(&kenji, &lina, at, Access::Member);

    let first = a.client.seal(&RoomBody::Ping).unwrap().remove(0);
    let second = a.client.seal(&RoomBody::Pong).unwrap().remove(0);
    // Reordered, replayed, or sent back to its author.
    assert!(a.server.open(&second).is_err());
    assert!(a.server.open(&first).unwrap() == Some(RoomBody::Ping));
    assert!(a.server.open(&first).is_err());
    assert!(a.client.open(&first).is_err());
    assert!(a.server.open(&second).unwrap() == Some(RoomBody::Pong));
    // The proofs cannot come back as bodies.
    assert!(a.server.open(&a.frames[2]).is_err());
    assert!(a.client.open(&a.frames[3]).is_err());

    // The whole connection played again to the same service: its new secret
    // does not open the old proof.
    let mut server = RoomServerAuth::new(at);
    server.on_frame(&lina, &a.frames[0], never).unwrap();
    assert!(server.on_frame(&lina, &a.frames[2], never).is_err());

    // Out of turn.
    let (mut client, hello) = RoomClientAuth::new(&kenji, lina.public(), at).unwrap();
    assert!(client.on_frame(&kenji, &hello).is_err());
    let mut server = RoomServerAuth::new(at);
    server.on_frame(&lina, &hello, never).unwrap();
    assert!(server.on_frame(&lina, &hello, never).is_err());
    let mut server = RoomServerAuth::new(at);
    assert!(server.on_frame(&lina, &a.frames[1], never).is_err());
    let mut server = RoomServerAuth::new(at);
    assert!(server.on_frame(&lina, &a.frames[2], never).is_err());
    let step = RoomServerAuth::new(at).on_frame(&lina, &a.frames[0], refused);
    assert!(step.unwrap().link.is_none());
}
