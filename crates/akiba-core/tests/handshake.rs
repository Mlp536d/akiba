use std::time::Duration;

use akiba_core::handshake::{
    Event, HandshakeError, IssuerHandshake, JoinerHandshake, MyCard, NewContact, Outcome,
    PhraseInvites, commitment,
};
use akiba_core::phrase::{PHRASE_TTL, Phrase, PhraseKeys, VerificationCode};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_mls::dm::{DmGroup, Opened};
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::phrase::{AbortReason, ContactCard, PhraseMsg, PhraseRoom};
use akiba_proto::room::RoomName;
use akiba_store::kdf::KdfParams;
use akiba_tor::{ClientAuthPublic, ClientAuthSecret, OnionAddress, OnionIdentity};

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

fn phrase_keys() -> PhraseKeys {
    PhraseKeys::derive_with(&Phrase::generate(), &FAST).unwrap()
}

struct Person {
    id: Identity,
    nick: Nick,
    onion: OnionAddress,
    reach: ClientAuthPublic,
    reach_secret: [u8; 32],
}

impl Person {
    fn new(nick: &str) -> Person {
        let secret = ClientAuthSecret::generate();
        Person {
            id: Identity::generate(),
            nick: Nick::parse(nick).unwrap(),
            onion: OnionIdentity::generate().address(),
            reach: secret.public(),
            reach_secret: *secret.to_bytes(),
        }
    }

    fn card(&self) -> MyCard {
        MyCard {
            onion: self.onion,
            reach_key: ClientAuthSecret::from_bytes(&self.reach_secret),
        }
    }

    fn issue(&self, keys: &PhraseKeys) -> IssuerHandshake {
        IssuerHandshake::new(keys, self.id.public(), self.nick.clone(), self.card())
    }

    fn join(&self, keys: &PhraseKeys) -> (JoinerHandshake, PhraseMsg) {
        JoinerHandshake::new(keys, &self.id, self.nick.clone(), self.card()).unwrap()
    }

    /// `contact` is `other`, as this person must know them.
    fn check_contact(&self, contact: &NewContact, other: &Person) {
        assert_eq!(contact.identity, other.id.public());
        assert_eq!(contact.nick, other.nick);
        assert_eq!(contact.onion, other.onion);
        assert_eq!(contact.their_key, other.reach);
        assert_eq!(contact.reach_key.public(), self.reach);
        assert_eq!(contact.group.peer(), other.id.public());
    }
}

fn one(mut outcome: Outcome) -> PhraseMsg {
    assert_eq!(outcome.send.len(), 1);
    outcome.send.remove(0)
}

fn code(outcome: &Outcome) -> VerificationCode {
    match outcome.event {
        Some(Event::ShowCode { code, .. }) => code,
        _ => panic!("expected a code: {outcome:?}"),
    }
}

fn done(outcome: Outcome) -> NewContact {
    match outcome.event {
        Some(Event::Done(contact)) => *contact,
        event => panic!("expected a contact: {event:?}"),
    }
}

fn aborted(outcome: &Outcome) -> AbortReason {
    match outcome.event {
        Some(Event::Aborted(reason)) => reason,
        _ => panic!("expected an abort: {outcome:?}"),
    }
}

fn shows(outcome: &Outcome, person: &Person) {
    assert!(matches!(
        &outcome.event,
        Some(Event::ShowCode { peer, nick, .. })
            if *peer == person.id.public() && *nick == person.nick
    ));
}

/// Up to the point where both screens show the code.
fn until_codes(kenji: &Person, lina: &Person) -> (IssuerHandshake, JoinerHandshake) {
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = lina.join(&keys);
    let offer = one(issuer.on_msg(hello).unwrap());
    let outcome = joiner.on_msg(&lina.id, offer).unwrap();
    let joiner_code = code(&outcome);
    shows(&outcome, kenji);
    let outcome = issuer.on_msg(one(outcome)).unwrap();
    shows(&outcome, lina);
    assert!(outcome.send.is_empty());
    assert_eq!(code(&outcome), joiner_code);
    (issuer, joiner)
}

/// Delivers messages; only the last one may produce an event.
fn deliver(
    mut on_msg: impl FnMut(PhraseMsg) -> Result<Outcome, HandshakeError>,
    messages: Vec<PhraseMsg>,
) -> Outcome {
    let mut last = None;
    for msg in messages {
        if let Some(Outcome { send, event }) = last.replace(on_msg(msg).unwrap()) {
            assert!(send.is_empty() && event.is_none());
        }
    }
    last.unwrap()
}

#[test]
fn kenji_and_lina_become_contacts_with_a_phrase() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    // Whoever confirms first.
    for issuer_first in [true, false] {
        let (mut issuer, mut joiner) = until_codes(&kenji, &lina);
        let from_joiner = if issuer_first {
            let sent = issuer.confirm(&kenji.id).unwrap();
            assert!(sent.event.is_none());
            let waiting = deliver(|m| joiner.on_msg(&lina.id, m), sent.send);
            assert!(waiting.send.is_empty() && waiting.event.is_none());
            joiner.confirm(&lina.id).unwrap()
        } else {
            let early = joiner.confirm(&lina.id).unwrap();
            assert!(early.send.is_empty() && early.event.is_none());
            let sent = issuer.confirm(&kenji.id).unwrap();
            deliver(|m| joiner.on_msg(&lina.id, m), sent.send)
        };
        let Outcome { send, event } = from_joiner;
        let mut lina_side = done(Outcome {
            send: vec![],
            event,
        });
        let mut kenji_side = done(deliver(|m| issuer.on_msg(m), send));
        lina.check_contact(&lina_side, &kenji);
        kenji.check_contact(&kenji_side, &lina);

        for (from, to, me) in [(0, 1, &kenji.id), (1, 0, &lina.id)] {
            let sides = [&mut kenji_side.group, &mut lina_side.group];
            let sealed = sides
                .into_iter()
                .nth(from)
                .unwrap()
                .seal(me, b"hi")
                .unwrap();
            let sides = [&mut kenji_side.group, &mut lina_side.group];
            let opened = sides.into_iter().nth(to).unwrap().open(&sealed).unwrap();
            assert!(matches!(opened, Opened::Application { payload, .. } if *payload == b"hi"));
        }
    }
}

/// Both people confirm; the contact each side ends with.
fn finish(
    (kenji, mut issuer): (&Person, IssuerHandshake),
    (lina, mut joiner): (&Person, JoinerHandshake),
) -> (NewContact, NewContact) {
    let sent = issuer.confirm(&kenji.id).unwrap();
    let waiting = deliver(|m| joiner.on_msg(&lina.id, m), sent.send);
    assert!(waiting.event.is_none());
    let Outcome { send, event } = joiner.confirm(&lina.id).unwrap();
    let lina_side = done(Outcome {
        send: vec![],
        event,
    });
    let kenji_side = done(deliver(|m| issuer.on_msg(m), send));
    (kenji_side, lina_side)
}

#[test]
fn a_room_phrase_shows_the_room_and_the_code_covers_it() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let name = RoomName::parse("#den").unwrap();
    let den = PhraseRoom {
        id: RoomId([5; 32]),
        name: name.clone(),
    };
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys).for_room(den.clone());
    let (mut joiner, hello) = lina.join(&keys);
    let offer = one(issuer.on_msg(hello).unwrap());
    let outcome = joiner.on_msg(&lina.id, offer.clone()).unwrap();
    assert!(matches!(
        &outcome.event,
        Some(Event::ShowCode { room: Some(room), .. }) if *room == name
    ));
    let lina_code = code(&outcome);
    let shown = issuer.on_msg(one(outcome)).unwrap();
    assert!(matches!(
        &shown.event,
        Some(Event::ShowCode { room: Some(room), .. }) if *room == name
    ));
    assert_eq!(code(&shown), lina_code);
    let (kenji_side, lina_side) = finish((&kenji, issuer), (&lina, joiner));
    assert_eq!(kenji_side.room, Some(den.clone()));
    assert_eq!(lina_side.room, Some(den.clone()));

    // Taken out, put into a contact phrase, or another room of the same name:
    // the code changes.
    let other = PhraseRoom {
        id: RoomId([6; 32]),
        name,
    };
    for (room, changed) in [
        (Some(den.clone()), None),
        (None, Some(den.clone())),
        (Some(den), Some(other)),
    ] {
        let keys = phrase_keys();
        let mut issuer = kenji.issue(&keys);
        if let Some(room) = room {
            issuer = issuer.for_room(room);
        }
        let (mut joiner, hello) = lina.join(&keys);
        let mut offer = one(issuer.on_msg(hello).unwrap());
        if let PhraseMsg::Offer { room, .. } = &mut offer {
            *room = changed;
        }
        let outcome = joiner.on_msg(&lina.id, offer).unwrap();
        let lina_code = code(&outcome);
        let kenji_code = code(&issuer.on_msg(one(outcome)).unwrap());
        assert_ne!(kenji_code, lina_code);
    }
}

#[test]
fn a_contact_phrase_brings_into_no_room() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let (issuer, joiner) = until_codes(&kenji, &lina);
    let (kenji_side, lina_side) = finish((&kenji, issuer), (&lina, joiner));
    assert_eq!(kenji_side.room, None);
    assert_eq!(lina_side.room, None);
}

fn invites() -> (PhraseInvites, ManualClock) {
    (
        PhraseInvites::new(),
        ManualClock::new(Timestamp(1_800_000_000_000)),
    )
}

#[test]
fn second_use_is_refused() {
    let (mut invites, clock) = invites();
    let (id, first) = invites.issue(clock.wall(), clock.mono());
    let (other, second) = invites.issue(clock.wall(), clock.mono());
    assert_ne!(first.to_string(), second.to_string());
    assert_eq!(invites.admit(id, clock.wall(), clock.mono()), Ok(()));
    // Used for good, even once expired or cancelled.
    invites.cancel(id);
    clock.advance(PHRASE_TTL);
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Used)
    );
    assert_eq!(
        invites.admit(other, clock.wall(), clock.mono()),
        Err(AbortReason::Expired)
    );
}

#[test]
fn expired_phrase_is_refused() {
    let second = Duration::from_secs(1);
    let (mut invites, clock) = invites();
    let (id, _) = invites.issue(clock.wall(), clock.mono());
    clock.advance(PHRASE_TTL - second);
    assert_eq!(invites.admit(id, clock.wall(), clock.mono()), Ok(()));

    // Setting the clock back does not extend it.
    let (id, _) = invites.issue(clock.wall(), clock.mono());
    clock.shift_wall(-2 * 3_600_000);
    clock.advance(PHRASE_TTL);
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Expired)
    );

    // Time spent asleep, seen by the wall clock only, counts; and an expired
    // phrase never comes back.
    let (id, _) = invites.issue(clock.wall(), clock.mono());
    clock.shift_wall(3_600_000);
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Expired)
    );
    clock.shift_wall(-3_600_000);
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Expired)
    );
}

#[test]
fn cancelled_phrase_is_refused() {
    let (mut invites, clock) = invites();
    let (id, _) = invites.issue(clock.wall(), clock.mono());
    invites.cancel(id);
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Cancelled)
    );
}

#[test]
fn code_mismatch_lets_nobody_in() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    // The issuer rejects, even after the joiner confirmed.
    let (mut issuer, mut joiner) = until_codes(&kenji, &lina);
    joiner.confirm(&lina.id).unwrap();
    let abort = issuer.reject();
    let outcome = joiner.on_msg(&lina.id, abort).unwrap();
    assert_eq!(aborted(&outcome), AbortReason::CodeMismatch);
    assert!(outcome.send.is_empty());
    assert!(matches!(
        issuer.confirm(&kenji.id),
        Err(HandshakeError::Closed)
    ));
    assert!(matches!(
        joiner.confirm(&lina.id),
        Err(HandshakeError::Closed)
    ));

    // The joiner rejects after the issuer confirmed.
    let (mut issuer, mut joiner) = until_codes(&kenji, &lina);
    let sent = issuer.confirm(&kenji.id).unwrap().send;
    deliver(|m| joiner.on_msg(&lina.id, m), sent);
    let abort = joiner.reject();
    let outcome = issuer.on_msg(abort).unwrap();
    assert_eq!(aborted(&outcome), AbortReason::CodeMismatch);
    assert!(matches!(
        issuer.on_msg(PhraseMsg::Confirmed),
        Err(HandshakeError::Closed)
    ));
    assert!(matches!(
        joiner.confirm(&lina.id),
        Err(HandshakeError::Closed)
    ));
}

#[test]
fn nobody_confirms_before_seeing_the_code() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = lina.join(&keys);
    assert!(matches!(
        issuer.confirm(&kenji.id),
        Err(HandshakeError::NotReady)
    ));
    assert!(matches!(
        joiner.confirm(&lina.id),
        Err(HandshakeError::NotReady)
    ));
    // The exchange goes on.
    let offer = one(issuer.on_msg(hello).unwrap());
    assert!(matches!(
        issuer.confirm(&kenji.id),
        Err(HandshakeError::NotReady)
    ));
    code(&joiner.on_msg(&lina.id, offer).unwrap());
}

#[test]
fn joiner_keeps_nothing_before_its_own_confirmation() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let (mut issuer, mut joiner) = until_codes(&kenji, &lina);
    for msg in issuer.confirm(&kenji.id).unwrap().send {
        let outcome = joiner.on_msg(&lina.id, msg).unwrap();
        assert!(outcome.send.is_empty() && outcome.event.is_none());
    }
    // Not even looked at: a damaged Welcome only shows after the confirmation.
    let (mut issuer, mut joiner) = until_codes(&kenji, &lina);
    let mut sent = issuer.confirm(&kenji.id).unwrap().send;
    sent[0] = PhraseMsg::Welcome {
        welcome: vec![1, 2, 3],
    };
    let outcome = deliver(|m| joiner.on_msg(&lina.id, m), sent);
    assert!(outcome.send.is_empty() && outcome.event.is_none());
    let outcome = joiner.confirm(&lina.id).unwrap();
    assert_eq!(aborted(&outcome), AbortReason::Invalid);
    assert!(matches!(
        outcome.send[..],
        [PhraseMsg::Abort {
            reason: AbortReason::Invalid
        }]
    ));
}

#[test]
fn man_in_the_middle_with_the_phrase_shows_different_codes() {
    let (kenji, lina, orin) = (
        Person::new("kenji"),
        Person::new("lina"),
        Person::new("orin"),
    );
    // orin knows the phrase, answers lina as if kenji, and reaches kenji as if lina.
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = lina.join(&keys);
    let mut to_lina = orin.issue(&keys);
    let (mut to_kenji, orin_hello) = orin.join(&keys);

    let offer = one(issuer.on_msg(orin_hello).unwrap());
    let reveal = one(to_kenji.on_msg(&orin.id, offer).unwrap());
    let kenji_code = code(&issuer.on_msg(reveal).unwrap());

    let offer = one(to_lina.on_msg(hello).unwrap());
    let lina_code = code(&joiner.on_msg(&lina.id, offer).unwrap());
    assert_ne!(kenji_code, lina_code);
}

#[test]
fn a_changed_offer_or_reveal_changes_the_code() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let keys = phrase_keys();
    // The nick shown to lina is part of what the code covers.
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = lina.join(&keys);
    let mut offer = one(issuer.on_msg(hello).unwrap());
    if let PhraseMsg::Offer { nick, .. } = &mut offer {
        *nick = Nick::parse("noor").unwrap();
    }
    let outcome = joiner.on_msg(&lina.id, offer).unwrap();
    let lina_code = code(&outcome);
    let kenji_code = code(&issuer.on_msg(one(outcome)).unwrap());
    assert_ne!(kenji_code, lina_code);
}

#[test]
fn bad_commitment_aborts() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    for field in 0..4 {
        let keys = phrase_keys();
        let mut issuer = kenji.issue(&keys);
        let (mut joiner, hello) = lina.join(&keys);
        let offer = one(issuer.on_msg(hello).unwrap());
        let mut reveal = one(joiner.on_msg(&lina.id, offer).unwrap());
        let PhraseMsg::Reveal {
            nonce,
            key_package,
            nick,
        } = &mut reveal
        else {
            panic!("expected a reveal");
        };
        match field {
            0 => nonce[0] ^= 1,
            1 => key_package[10] ^= 1,
            2 => *nick = Nick::parse("orin").unwrap(),
            // The end of one field moved to the start of the next.
            _ => {
                key_package.push(b'l');
                *nick = Nick::parse("ina").unwrap();
            }
        }
        let outcome = issuer.on_msg(reveal).unwrap();
        assert_eq!(aborted(&outcome), AbortReason::Invalid, "field {field}");
        assert!(matches!(
            issuer.confirm(&kenji.id),
            Err(HandshakeError::Closed)
        ));
    }
}

#[test]
fn welcome_from_another_identity_than_the_offer_is_refused() {
    let (kenji, lina, noor) = (
        Person::new("kenji"),
        Person::new("lina"),
        Person::new("noor"),
    );
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = lina.join(&keys);
    let offer = one(issuer.on_msg(hello).unwrap());
    let reveal = one(joiner.on_msg(&lina.id, offer).unwrap());
    let PhraseMsg::Reveal { key_package, .. } = &reveal else {
        panic!("expected a reveal");
    };
    let (mut group, welcome) = DmGroup::create(&noor.id, key_package, None).unwrap();
    let card = ContactCard {
        onion: noor.onion.to_bytes(),
        client_key: noor.reach.to_bytes(),
    };
    let mls = group.seal(&noor.id, &card.to_bytes()).unwrap();
    joiner.confirm(&lina.id).unwrap();
    let outcome = deliver(
        |m| joiner.on_msg(&lina.id, m),
        vec![
            PhraseMsg::Welcome { welcome },
            PhraseMsg::Sealed { mls },
            PhraseMsg::Confirmed,
        ],
    );
    assert_eq!(aborted(&outcome), AbortReason::Invalid);
}

#[test]
fn unusable_contact_cards_are_refused() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let mut identity_point = [0; 32];
    identity_point[0] = 1;
    let good = ContactCard {
        onion: kenji.onion.to_bytes(),
        client_key: kenji.reach.to_bytes(),
    };
    let cards = [
        // Small-order onion key, low-order client keys, lina's own address and key.
        ContactCard {
            onion: identity_point,
            ..good
        },
        ContactCard {
            client_key: [0; 32],
            ..good
        },
        ContactCard {
            client_key: identity_point,
            ..good
        },
        ContactCard {
            onion: lina.onion.to_bytes(),
            ..good
        },
        ContactCard {
            client_key: lina.reach.to_bytes(),
            ..good
        },
        // The same key written another way.
        ContactCard {
            client_key: {
                let mut key = good.client_key;
                key[31] |= 0x80;
                key
            },
            ..good
        },
    ];
    let mut payloads: Vec<Vec<u8>> = cards.iter().map(|c| c.to_bytes().to_vec()).collect();
    payloads.push(vec![1; 63]);
    for payload in payloads {
        let keys = phrase_keys();
        let (mut joiner, _) = lina.join(&keys);
        let offer = PhraseMsg::Offer {
            issuer: kenji.id.public(),
            nick: kenji.nick.clone(),
            nonce: [1; 32],
            room: None,
        };
        let reveal = one(joiner.on_msg(&lina.id, offer).unwrap());
        let PhraseMsg::Reveal { key_package, .. } = reveal else {
            panic!("expected a reveal");
        };
        let (mut group, welcome) = DmGroup::create(&kenji.id, &key_package, None).unwrap();
        let mls = group.seal(&kenji.id, &payload).unwrap();
        joiner.confirm(&lina.id).unwrap();
        let outcome = deliver(
            |m| joiner.on_msg(&lina.id, m),
            vec![
                PhraseMsg::Welcome { welcome },
                PhraseMsg::Sealed { mls },
                PhraseMsg::Confirmed,
            ],
        );
        assert_eq!(aborted(&outcome), AbortReason::Invalid);
    }
}

#[test]
fn exchange_with_oneself_is_refused() {
    let kenji = Person::new("kenji");
    let keys = phrase_keys();
    let mut issuer = kenji.issue(&keys);
    let (mut joiner, hello) = kenji.join(&keys);
    let offer = one(issuer.on_msg(hello).unwrap());
    let outcome = joiner.on_msg(&kenji.id, offer).unwrap();
    assert_eq!(aborted(&outcome), AbortReason::Invalid);
}

#[test]
fn unexpected_messages_abort() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    // Confirmed without a card: the issuer must not create the contact.
    let (mut issuer, _joiner) = until_codes(&kenji, &lina);
    issuer.confirm(&kenji.id).unwrap();
    let outcome = issuer.on_msg(PhraseMsg::Confirmed).unwrap();
    assert_eq!(aborted(&outcome), AbortReason::Invalid);

    // A second Offer, or a card before the Welcome.
    for msg in [
        PhraseMsg::Offer {
            issuer: kenji.id.public(),
            nick: kenji.nick.clone(),
            nonce: [1; 32],
            room: None,
        },
        PhraseMsg::Sealed { mls: vec![] },
        PhraseMsg::Confirmed,
    ] {
        let (_issuer, mut joiner) = until_codes(&kenji, &lina);
        let outcome = joiner.on_msg(&lina.id, msg).unwrap();
        assert_eq!(aborted(&outcome), AbortReason::Invalid);
    }
}

#[test]
fn interrupted_exchange_leaves_no_half_contact() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let (mut invites, clock) = invites();
    let (id, phrase) = invites.issue(clock.wall(), clock.mono());
    let keys = PhraseKeys::derive_with(&phrase, &FAST).unwrap();
    invites.admit(id, clock.wall(), clock.mono()).unwrap();
    let mut issuer = kenji.issue(&keys);
    let (joiner, hello) = lina.join(&keys);
    let outcome = issuer.on_msg(hello).unwrap();
    assert!(outcome.event.is_none());
    // The connection is lost: nothing came out, and the phrase is spent.
    drop((issuer, joiner));
    assert_eq!(
        invites.admit(id, clock.wall(), clock.mono()),
        Err(AbortReason::Used)
    );
}

#[test]
fn debug_shows_no_secret() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let (issuer, joiner) = until_codes(&kenji, &lina);
    assert_eq!(format!("{issuer:?}"), "IssuerHandshake(..)");
    assert_eq!(format!("{joiner:?}"), "JoinerHandshake(..)");
}

#[test]
fn key_package_is_checked_before_the_code_is_shown() {
    let (kenji, lina) = (Person::new("kenji"), Person::new("lina"));
    let (_, own) = DmGroup::start_join(&kenji.id).unwrap();
    let (_, mut damaged) = DmGroup::start_join(&lina.id).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    for key_package in [own, damaged, vec![]] {
        let mut issuer = kenji.issue(&phrase_keys());
        let commitment = commitment(&[1; 32], &key_package, &lina.nick);
        issuer.on_msg(PhraseMsg::Hello { commitment }).unwrap();
        let outcome = issuer
            .on_msg(PhraseMsg::Reveal {
                nonce: [1; 32],
                key_package,
                nick: lina.nick.clone(),
            })
            .unwrap();
        assert_eq!(aborted(&outcome), AbortReason::Invalid);
    }
}
