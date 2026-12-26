use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;

use akiba_core::contacts::ContactBook;
use akiba_core::handshake::NewContact;
use akiba_core::outbox::Outbox;
use akiba_core::session::{
    Admission, ClientAuth, CloseReason, DmSession, Env, RATE_LIMIT, ROOM_PAYLOAD_LIMIT, ServerAuth,
    SessionError, SessionOut, SessionRegistry,
};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::ephemeral::EphemeralStore;
use akiba_messages::permanent::{PermanentLog, Quota, StoredEntry};
use akiba_mls::dm::DmGroup;
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{
    Body, Lifetime, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::room::RoomName;
use akiba_proto::session::{
    DmPayload, MAX_WELCOME_PIECE_BYTES, RoomInviteId, SessionBody, SessionFrame, encode_payload,
};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;
use akiba_tor::{ClientAuthSecret, OnionIdentity};
use tempfile::TempDir;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

struct Person {
    id: Identity,
    onion: OnionIdentity,
    dir: TempDir,
    store: EncryptedStore,
    book: ContactBook,
    ephemeral: EphemeralStore<ManualClock>,
    outbox: Outbox,
    clock: ManualClock,
}

impl Person {
    fn new(clock: &ManualClock) -> Person {
        let dir = tempfile::tempdir().unwrap();
        let store = EncryptedStore::create(dir.path(), b"password", FAST).unwrap();
        Person {
            id: Identity::generate(),
            onion: OnionIdentity::generate(),
            book: ContactBook::load(&store).unwrap(),
            store,
            dir,
            ephemeral: EphemeralStore::new(clock.clone()),
            outbox: Outbox::new(),
            clock: clock.clone(),
        }
    }

    /// Closes everything and opens the profile again.
    fn restart(self) -> Person {
        let Person {
            id,
            onion,
            dir,
            store,
            clock,
            ..
        } = self;
        drop(store);
        let store = EncryptedStore::open(dir.path(), b"password").unwrap();
        Person {
            id,
            onion,
            book: ContactBook::load(&store).unwrap(),
            store,
            dir,
            ephemeral: EphemeralStore::new(clock.clone()),
            outbox: Outbox::new(),
            clock,
        }
    }

    fn env(&mut self) -> Env<'_, ManualClock> {
        Env {
            me: &self.id,
            store: &self.store,
            ephemeral: &mut self.ephemeral,
            outbox: &mut self.outbox,
            clock: &self.clock,
            quota: Quota::CONTACT,
        }
    }

    fn message(&self, to: &PublicIdentity, mode: MessageMode, text: &str) -> SignedMessage {
        let room = RoomId::direct(&self.id.public(), to);
        SignedMessage::sign(
            &self.id,
            room,
            self.clock.wall(),
            mode,
            Body::Text(text.into()),
        )
        .unwrap()
    }

    fn queue(&mut self, to: &PublicIdentity, mode: MessageMode, text: &str) -> MessageKey {
        let message = self.message(to, mode, text);
        let key = message.key();
        self.outbox
            .push(&self.store, &self.clock, to, message)
            .unwrap();
        key
    }

    fn open(&mut self, peer: &PublicIdentity) -> (DmSession, Vec<SessionOut>) {
        let room = self.book.get(peer).unwrap().room;
        let group = DmGroup::load(&self.store, &room.0).unwrap().unwrap();
        self.open_with(peer, group).unwrap()
    }

    fn open_with(
        &mut self,
        peer: &PublicIdentity,
        group: DmGroup,
    ) -> Result<(DmSession, Vec<SessionOut>), SessionError> {
        let contact = self.book.get(peer).unwrap();
        let mut env = Env {
            me: &self.id,
            store: &self.store,
            ephemeral: &mut self.ephemeral,
            outbox: &mut self.outbox,
            clock: &self.clock,
            quota: Quota::CONTACT,
        };
        DmSession::new(&mut env, contact, group)
    }
}

fn introduce(a: &mut Person, b: &mut Person) {
    let (pending, key_package) = DmGroup::start_join(&b.id).unwrap();
    let (a_group, welcome) = DmGroup::create(&a.id, &key_package, None).unwrap();
    let b_group = pending.finish(&b.id, &welcome, a.id.public()).unwrap();
    let (a_reach, b_reach) = (ClientAuthSecret::generate(), ClientAuthSecret::generate());
    let contact = |peer: &Person, their_key, reach_key, group| NewContact {
        identity: peer.id.public(),
        nick: Nick::parse("ami").unwrap(),
        onion: peer.onion.address(),
        their_key,
        reach_key,
        group,
        room: None,
    };
    let (a_public, b_public) = (a_reach.public(), b_reach.public());
    let for_a = contact(b, b_public, a_reach, a_group);
    let for_b = contact(a, a_public, b_reach, b_group);
    a.book.upsert(&a.store, for_a, a.clock.wall()).unwrap();
    b.book.upsert(&b.store, for_b, b.clock.wall()).unwrap();
}

/// kenji, whose key is the smaller one, and lina, already contacts.
fn pair() -> (Person, Person, ManualClock) {
    let clock = ManualClock::new(Timestamp(1_800_000_000_000));
    let (mut a, mut b) = (Person::new(&clock), Person::new(&clock));
    introduce(&mut a, &mut b);
    if a.id.public().to_bytes() < b.id.public().to_bytes() {
        (a, b, clock)
    } else {
        (b, a, clock)
    }
}

/// Two open sessions and the frames in flight.
struct Link {
    sessions: [DmSession; 2],
    wires: [VecDeque<SessionFrame>; 2],
    /// Everything but `Send`, per side.
    events: [Vec<SessionOut>; 2],
}

impl Link {
    fn open(kenji: &mut Person, lina: &mut Person) -> Link {
        let (lina_id, kenji_id) = (lina.id.public(), kenji.id.public());
        let (a, a_out) = kenji.open(&lina_id);
        let (b, b_out) = lina.open(&kenji_id);
        let mut link = Link {
            sessions: [a, b],
            wires: Default::default(),
            events: Default::default(),
        };
        link.push(0, a_out);
        link.push(1, b_out);
        link
    }

    fn push(&mut self, side: usize, out: Vec<SessionOut>) {
        for out in out {
            match out {
                SessionOut::Send(frame) => self.wires[side].push_back(frame),
                event => self.events[side].push(event),
            }
        }
    }

    /// Delivers the next frame sent by `side`.
    fn step(&mut self, people: &mut [&mut Person; 2], side: usize) -> bool {
        let Some(frame) = self.wires[side].pop_front() else {
            return false;
        };
        let to = 1 - side;
        let out = self.sessions[to]
            .on_frame(&mut people[to].env(), frame)
            .unwrap();
        self.push(to, out);
        true
    }

    fn settle(&mut self, people: &mut [&mut Person; 2]) {
        while self.step(people, 0) | self.step(people, 1) {}
    }

    fn tick(&mut self, people: &mut [&mut Person; 2]) {
        for side in 0..2 {
            let out = self.sessions[side]
                .on_tick(&mut people[side].env())
                .unwrap();
            self.push(side, out);
        }
        self.settle(people);
    }

    /// `n` seconds, one tick per second.
    fn run(&mut self, people: &mut [&mut Person; 2], clock: &ManualClock, n: u64) {
        for _ in 0..n {
            clock.advance(s(1));
            self.tick(people);
        }
    }

    fn texts(&self, side: usize) -> Vec<String> {
        self.events[side]
            .iter()
            .filter_map(|e| match e {
                SessionOut::Deliver(m) => match &m.message.body {
                    Body::Text(text) => Some(text.clone()),
                    Body::Action(_) => None,
                },
                _ => None,
            })
            .collect()
    }

    fn delivered(&self, side: usize) -> Vec<MessageKey> {
        self.events[side]
            .iter()
            .filter_map(|e| match e {
                SessionOut::Delivered(key) => Some(*key),
                _ => None,
            })
            .collect()
    }

    fn closed(&self, side: usize) -> Option<CloseReason> {
        self.events[side].iter().find_map(|e| match e {
            SessionOut::Close(reason) => Some(*reason),
            _ => None,
        })
    }

    fn recreated(&self, side: usize) -> bool {
        self.events[side]
            .iter()
            .any(|e| matches!(e, SessionOut::GroupRecreated))
    }
}

fn raw_holds(dir: &Path, needle: &[u8]) -> bool {
    let raw = std::fs::read(dir.join("profile.redb")).unwrap();
    raw.windows(needle.len()).any(|w| w == needle)
}

// Authentication.

#[test]
fn mutual_proofs_authenticate_both_sides() {
    let (kenji, lina, _) = pair();
    let contact = kenji.book.get(&lina.id.public()).unwrap();
    let (mut client, hello) = ClientAuth::new(&kenji.id, contact);
    let mut server = ServerAuth::new(lina.onion.address());
    let step = server.on_frame(&lina.id, &lina.book, hello).unwrap();
    assert!(step.peer.is_none());
    let step = client.on_frame(&kenji.id, step.send.unwrap()).unwrap();
    assert!(step.peer.is_none());
    let step = server
        .on_frame(&lina.id, &lina.book, step.send.unwrap())
        .unwrap();
    assert_eq!(step.peer, Some(kenji.id.public()));
    let step = client.on_frame(&kenji.id, step.send.unwrap()).unwrap();
    assert_eq!(step.peer, Some(lina.id.public()));
    assert!(step.send.is_none());
}

/// Runs an authentication; the reason the server refused, if it did.
fn authenticate(
    client_id: &Identity,
    client: (ClientAuth, SessionFrame),
    server_person: &Person,
) -> Result<PublicIdentity, CloseReason> {
    let (mut client, hello) = client;
    let mut server = ServerAuth::new(server_person.onion.address());
    let step = server.on_frame(&server_person.id, &server_person.book, hello)?;
    let step = client.on_frame(client_id, step.send.unwrap())?;
    let step = server.on_frame(&server_person.id, &server_person.book, step.send.unwrap())?;
    client.on_frame(client_id, step.send.unwrap())?;
    Ok(step.peer.unwrap())
}

#[test]
fn unknown_client_is_rejected() {
    let (kenji, mut lina, clock) = pair();
    let noor = Person::new(&clock);
    // noor knows how to reach lina, but is not her contact.
    let contact = kenji.book.get(&lina.id.public()).unwrap();
    let stranger = authenticate(&noor.id, ClientAuth::new(&noor.id, contact), &lina);
    assert_eq!(stranger, Err(CloseReason::Refused));

    // Claiming to be a contact without its key ends the same way, at the same
    // step: the answer does not tell who lina's contacts are.
    let mut server = ServerAuth::new(lina.onion.address());
    for claimed in [kenji.id.public(), noor.id.public()] {
        let hello = SessionFrame::new(SessionBody::Hello {
            nonce: [1; 32],
            identity: claimed,
        });
        let step = server.on_frame(&lina.id, &lina.book, hello).unwrap();
        assert!(matches!(step.send.unwrap().body, SessionBody::Hello { .. }));
        let proof = SessionFrame::new(SessionBody::Proof { signature: [1; 64] });
        assert_eq!(
            server.on_frame(&lina.id, &lina.book, proof).unwrap_err(),
            CloseReason::Refused
        );
        server = ServerAuth::new(lina.onion.address());
    }

    // A removed contact is a stranger again.
    lina.book.remove(&lina.store, &kenji.id.public()).unwrap();
    let removed = authenticate(&kenji.id, ClientAuth::new(&kenji.id, contact), &lina);
    assert_eq!(removed, Err(CloseReason::Refused));
}

#[test]
fn server_with_the_wrong_identity_is_rejected() {
    let (kenji, lina, clock) = pair();
    let noor = Person::new(&clock);
    let contact = kenji.book.get(&lina.id.public()).unwrap();
    // noor answers at lina's address, under her own name or under lina's.
    for claimed in [noor.id.public(), lina.id.public()] {
        let (mut client, _) = ClientAuth::new(&kenji.id, contact);
        let hello = SessionFrame::new(SessionBody::Hello {
            nonce: [1; 32],
            identity: claimed,
        });
        let result = client.on_frame(&kenji.id, hello).and_then(|step| {
            assert!(step.peer.is_none());
            let signature = noor.id.sign(b"akiba/session/v1", b"anything");
            let proof = SessionFrame::new(SessionBody::Proof { signature });
            client.on_frame(&kenji.id, proof)
        });
        assert_eq!(result.unwrap_err(), CloseReason::Refused);
    }
}

#[test]
fn proof_for_another_onion_or_nonce_is_rejected() {
    let (mut kenji, lina, clock) = pair();
    let mut noor = Person::new(&clock);
    introduce(&mut kenji, &mut noor);
    // kenji calls noor, who forwards everything to lina to pass for kenji.
    let to_noor = kenji.book.get(&noor.id.public()).unwrap();
    let (mut client, hello) = ClientAuth::new(&kenji.id, to_noor);
    let mut server = ServerAuth::new(lina.onion.address());
    let step = server.on_frame(&lina.id, &lina.book, hello).unwrap();
    let Some(SessionBody::Hello { nonce, .. }) = step.send.map(|f| f.body) else {
        panic!("expected a hello");
    };
    let forwarded = SessionFrame::new(SessionBody::Hello {
        nonce,
        identity: noor.id.public(),
    });
    let proof = client.on_frame(&kenji.id, forwarded).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina.id, &lina.book, proof).unwrap_err(),
        CloseReason::Refused
    );

    // A proof recorded from an earlier session does not fit the next one.
    let to_lina = || ClientAuth::new(&kenji.id, kenji.book.get(&lina.id.public()).unwrap());
    let (mut client, hello) = to_lina();
    let mut server = ServerAuth::new(lina.onion.address());
    let step = server
        .on_frame(&lina.id, &lina.book, hello.clone())
        .unwrap();
    let proof = client
        .on_frame(&kenji.id, step.send.unwrap())
        .unwrap()
        .send
        .unwrap();
    let mut again = ServerAuth::new(lina.onion.address());
    again.on_frame(&lina.id, &lina.book, hello).unwrap();
    assert_eq!(
        again.on_frame(&lina.id, &lina.book, proof).unwrap_err(),
        CloseReason::Refused
    );
}

#[test]
fn duplicate_sessions_keep_the_same_one_on_both_sides() {
    let (small, large) = (
        Identity::from_secret_bytes(&[1; 32]).public(),
        Identity::from_secret_bytes(&[2; 32]).public(),
    );
    let (small, large) = if small.to_bytes() < large.to_bytes() {
        (small, large)
    } else {
        (large, small)
    };
    for (me, peer) in [(small, large), (large, small)] {
        // Whatever the order of arrival, the session opened by `small` stays.
        let mut registry = SessionRegistry::new();
        assert_eq!(registry.admit(&peer, small), Admission::Keep);
        assert_eq!(registry.admit(&peer, large), Admission::RejectNew);
        let mut registry = SessionRegistry::new();
        assert_eq!(registry.admit(&peer, large), Admission::Keep);
        assert_eq!(registry.admit(&peer, small), Admission::ReplaceExisting);
        // The same caller again: its previous connection is dead.
        assert_eq!(registry.admit(&peer, small), Admission::ReplaceExisting);
        registry.release(&peer);
        assert_eq!(registry.admit(&peer, large), Admission::Keep);
        assert_eq!(registry.admit(&me, large), Admission::Keep);
    }
}

// Messages.

#[test]
fn ephemeral_goes_to_memory_permanent_to_the_log() {
    let (mut kenji, mut lina, _) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    kenji.queue(
        &lina_id,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "marqueur-ephemere",
    );
    kenji.queue(&lina_id, MessageMode::Permanent, "marqueur-permanent");
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    let mut texts = link.texts(1);
    texts.sort();
    assert_eq!(texts, ["marqueur-ephemere", "marqueur-permanent"]);

    let room = RoomId::direct(&kenji_id, &lina_id);
    assert_eq!(lina.ephemeral.messages(&room).len(), 1);
    let log = PermanentLog::new(&lina.store).read(&room, 0, 10).unwrap();
    assert!(matches!(&log[..], [StoredEntry::Message { message, .. }]
        if message.message.mode == MessageMode::Permanent));
    drop(link);
    for person in [kenji, lina] {
        let Person { store, dir, .. } = person;
        drop(store);
        assert!(!raw_holds(dir.path(), b"marqueur"));
    }
}

/// Sends `message` from kenji to lina as is, whatever it contains.
fn inject(message: SignedMessage, kenji: &mut Person, lina: &mut Person) -> Link {
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    // A session for lina's side only; kenji speaks through the group directly.
    let mut group = DmGroup::load(&kenji.store, &room.0).unwrap().unwrap();
    let mut link = Link::open(kenji, lina);
    link.settle(&mut [kenji, lina]);
    let mls = group
        .seal(&kenji.id, &encode_payload(&DmPayload::Message(message)))
        .unwrap();
    link.wires[0].push_back(SessionFrame::new(SessionBody::Mls(mls)));
    link.settle(&mut [kenji, lina]);
    link
}

#[test]
fn message_signed_by_someone_else_is_dropped() {
    let (mut kenji, mut lina, clock) = pair();
    let noor = Person::new(&clock);
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let from_noor = SignedMessage::sign(
        &noor.id,
        room,
        clock.wall(),
        MessageMode::Permanent,
        Body::Text("x".into()),
    )
    .unwrap();
    let mut forged = from_noor.clone();
    forged.message.author = kenji.id.public();
    // Not even one of lina's own messages sent back to her.
    let own = lina.message(&kenji.id.public(), MessageMode::Permanent, "x");
    for message in [from_noor, forged, own] {
        let link = inject(message, &mut kenji, &mut lina);
        assert!(link.texts(1).is_empty());
        assert!(link.delivered(0).is_empty());
        assert!(
            PermanentLog::new(&lina.store)
                .read(&room, 0, 10)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn message_for_another_room_is_dropped() {
    let (mut kenji, mut lina, clock) = pair();
    let elsewhere = SignedMessage::sign(
        &kenji.id,
        RoomId([5; 32]),
        clock.wall(),
        MessageMode::Permanent,
        Body::Text("x".into()),
    )
    .unwrap();
    let link = inject(elsewhere, &mut kenji, &mut lina);
    assert!(link.texts(1).is_empty() && link.delivered(0).is_empty());
    let log = PermanentLog::new(&lina.store);
    assert!(log.read(&RoomId([5; 32]), 0, 10).unwrap().is_empty());
}

#[test]
fn a_refused_ephemeral_message_stops_waiting_and_its_author_knows() {
    let (mut kenji, mut lina, _) = pair();
    let kenji_id = kenji.id.public();
    // More than 5 min ahead.
    lina.clock = ManualClock::new(Timestamp(1_800_000_000_000 + 6 * 60_000));
    let key = lina.queue(&kenji_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "lost");
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(link.texts(0).is_empty() && link.delivered(1).is_empty());
    let told = |e: &SessionOut| matches!(e, SessionOut::ClockDiffers);
    assert!(link.events[0].iter().any(told));
    let refused =
        |e: &SessionOut| matches!(e, SessionOut::Refused { key: k, clock: true } if *k == key);
    assert!(link.events[1].iter().any(refused));
    assert!(lina.outbox.is_empty(&lina.store, &kenji_id).unwrap());
}

#[test]
fn a_permanent_message_cannot_be_refused() {
    let (mut kenji, mut lina, _) = pair();
    let kenji_id = kenji.id.public();
    let room = RoomId::direct(&kenji_id, &lina.id.public());
    let mut group = DmGroup::load(&kenji.store, &room.0).unwrap().unwrap();
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    let key = lina.queue(&kenji_id, MessageMode::Permanent, "kept");
    let refusal = DmPayload::Refused { key, clock: false };
    let mls = group.seal(&kenji.id, &encode_payload(&refusal)).unwrap();
    link.wires[0].push_back(SessionFrame::new(SessionBody::Mls(mls)));
    assert!(link.step(&mut [&mut kenji, &mut lina], 0));
    // Without its record it would look delivered.
    assert!(!lina.outbox.is_empty(&lina.store, &kenji_id).unwrap());
    let refused = |e: &SessionOut| matches!(e, SessionOut::Refused { .. });
    assert!(!link.events[1].iter().any(refused));
}

fn rooms_told(link: &Link, side: usize) -> Vec<DmPayload> {
    link.events[side]
        .iter()
        .filter_map(|e| match e {
            SessionOut::Room(payload) => Some(payload.clone()),
            _ => None,
        })
        .collect()
}

fn invitation(n: u8) -> DmPayload {
    DmPayload::RoomInvite {
        id: RoomInviteId([n; 16]),
        room: RoomId([9; 32]),
        name: RoomName::parse("#den").unwrap(),
        members: 3,
        by_phrase: false,
    }
}

#[test]
fn room_invitation_payloads_pass_through_the_conversation() {
    let (mut kenji, mut lina, clock) = pair();
    let mut link = Link::open(&mut kenji, &mut lina);
    // Given before the two sides agree: it waits.
    let early = link.sessions[0]
        .send_room(&mut kenji.env(), invitation(1))
        .unwrap();
    assert!(early.is_empty());
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(rooms_told(&link, 1), [invitation(1)]);

    let piece = DmPayload::RoomWelcome {
        id: RoomInviteId([1; 16]),
        index: 0,
        total: 1,
        bytes: vec![7; MAX_WELCOME_PIECE_BYTES],
    };
    let out = link.sessions[0]
        .send_room(&mut kenji.env(), piece.clone())
        .unwrap();
    link.push(0, out);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(rooms_told(&link, 1), [invitation(1), piece]);

    // Many at once leave within the pace of the other side.
    for n in 0..ROOM_PAYLOAD_LIMIT as u8 * 2 {
        let out = link.sessions[0]
            .send_room(&mut kenji.env(), invitation(n))
            .unwrap();
        link.push(0, out);
    }
    link.run(&mut [&mut kenji, &mut lina], &clock, 60);
    assert_eq!(link.closed(1), None);
    assert_eq!(rooms_told(&link, 1).len(), 2 + 2 * ROOM_PAYLOAD_LIMIT);

    // Only what belongs to an invitation.
    let message = kenji.message(
        &lina.id.public(),
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        "x",
    );
    assert!(matches!(
        link.sessions[0].send_room(&mut kenji.env(), DmPayload::Message(message)),
        Err(SessionError::NotRoomPayload)
    ));
}

#[test]
fn a_flood_of_room_payloads_closes_the_session() {
    let (mut kenji, mut lina, _) = pair();
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let mut group = DmGroup::load(&kenji.store, &room.0).unwrap().unwrap();
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    for i in 0..=ROOM_PAYLOAD_LIMIT {
        assert_eq!(link.closed(1), None, "payload {i}");
        let mls = group
            .seal(&kenji.id, &encode_payload(&invitation(i as u8)))
            .unwrap();
        let frame = SessionFrame::new(SessionBody::Mls(mls));
        let out = link.sessions[1].on_frame(&mut lina.env(), frame).unwrap();
        link.push(1, out);
    }
    assert_eq!(rooms_told(&link, 1).len(), ROOM_PAYLOAD_LIMIT);
    assert_eq!(link.closed(1), Some(CloseReason::RateLimited));
}

#[test]
fn pending_messages_are_delivered_when_the_session_opens() {
    let (mut kenji, mut lina, _) = pair();
    let lina_id = lina.id.public();
    let first = kenji.queue(&lina_id, MessageMode::Permanent, "un");
    let second = kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "deux");
    let mut link = Link::open(&mut kenji, &mut lina);
    // Nothing leaves before the two states were compared.
    for wire in &link.wires {
        assert!(
            wire.iter()
                .all(|f| matches!(f.body, SessionBody::Sync { .. }))
        );
    }
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(link.texts(1).len(), 2);
    let mut delivered = link.delivered(0);
    delivered.sort_by_key(|k| k != &first);
    assert_eq!(delivered, [first, second]);

    // While it is open, a new message leaves at once.
    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "trois");
    let out = link.sessions[0].flush(&mut kenji.env()).unwrap();
    link.push(0, out);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(link.texts(1).len(), 3);
}

#[test]
fn delivered_ack_clears_the_outbox() {
    let (mut kenji, mut lina, _) = pair();
    let lina_id = lina.id.public();
    kenji.queue(&lina_id, MessageMode::Permanent, "un");
    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "deux");
    assert!(!kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());

    // The connection drops after lina received them, before her answer arrives.
    let mut link = Link::open(&mut kenji, &mut lina);
    while link.step(&mut [&mut kenji, &mut lina], 1) {}
    while link.step(&mut [&mut kenji, &mut lina], 0) {}
    assert_eq!(link.texts(1).len(), 2);
    drop(link);
    assert!(!kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());

    // They are sent again, acknowledged, and shown once.
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(link.texts(1).is_empty());
    assert_eq!(link.delivered(0).len(), 2);
    assert!(kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
}

#[test]
fn permanent_outbox_survives_restart() {
    let (mut kenji, mut lina, _) = pair();
    let lina_id = lina.id.public();
    kenji.queue(&lina_id, MessageMode::Permanent, "un");
    let mut kenji = kenji.restart();
    assert!(!kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(link.texts(1), ["un"]);
    drop(link);
    let kenji = kenji.restart();
    assert!(kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
}

#[test]
fn ephemeral_outbox_is_lost_on_restart_and_after_12h() {
    let (mut kenji, mut lina, clock) = pair();
    let lina_id = lina.id.public();
    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "un");
    clock.advance(s(12 * 3600));
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(link.texts(1).is_empty());
    assert!(kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
    drop(link);

    // Setting the clock back does not extend it either.
    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "deux");
    clock.shift_wall(-3_600_000);
    clock.advance(s(12 * 3600));
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(link.texts(1).is_empty());
    drop(link);

    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "trois");
    let kenji = kenji.restart();
    assert!(kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
}

#[test]
fn flood_closes_the_session() {
    let (mut kenji, mut lina, _) = pair();
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let mut group = DmGroup::load(&kenji.store, &room.0).unwrap().unwrap();
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    for i in 0..=RATE_LIMIT {
        assert_eq!(link.closed(1), None, "message {i}");
        let message = kenji.message(
            &lina.id.public(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "x",
        );
        let mls = group
            .seal(&kenji.id, &encode_payload(&DmPayload::Message(message)))
            .unwrap();
        let frame = SessionFrame::new(SessionBody::Mls(mls));
        let out = link.sessions[1].on_frame(&mut lina.env(), frame).unwrap();
        link.push(1, out);
    }
    assert_eq!(link.texts(1).len(), RATE_LIMIT);
    assert_eq!(link.closed(1), Some(CloseReason::RateLimited));
    // Closed for good.
    let frame = SessionFrame::new(SessionBody::KeyPackageRequest);
    assert!(
        link.sessions[1]
            .on_frame(&mut lina.env(), frame)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_long_queue_is_paced_below_the_flood_limit() {
    let (mut kenji, mut lina, clock) = pair();
    let lina_id = lina.id.public();
    for i in 0..70 {
        kenji.queue(
            &lina_id,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("m{i}"),
        );
    }
    let mut link = Link::open(&mut kenji, &mut lina);
    let people = &mut [&mut kenji, &mut lina];
    link.settle(people);
    assert!(link.texts(1).len() <= RATE_LIMIT / 2);
    link.run(people, &clock, 60);
    assert_eq!((link.closed(0), link.closed(1)), (None, None));
    assert_eq!(link.texts(1).len(), 70);
    assert_eq!(link.delivered(0).len(), 70);
}

// Keys.

fn epochs(kenji: &Person, lina: &Person) -> (u64, u64) {
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let epoch = |p: &Person| DmGroup::load(&p.store, &room.0).unwrap().unwrap().epoch();
    (epoch(kenji), epoch(lina))
}

#[test]
fn key_renewal_during_a_session_converges() {
    let (mut kenji, mut lina, clock) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    let before = epochs(&kenji, &lina).0;
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    clock.advance(s(6 * 3600));
    // Both are due at once. Messages keep flowing, also while frames cross.
    for i in 0..30 {
        kenji.queue(
            &lina_id,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("k{i}"),
        );
        lina.queue(
            &kenji_id,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            &format!("l{i}"),
        );
        clock.advance(s(1));
        for side in 0..2 {
            let people = [&mut kenji, &mut lina];
            let out = link.sessions[side]
                .on_tick(&mut people[side].env())
                .unwrap();
            link.push(side, out);
        }
        // One side's frames arrive late, in turn.
        let mut people = [&mut kenji, &mut lina];
        while link.step(&mut people, i % 2) {}
        if i % 3 == 0 {
            link.settle(&mut people);
        }
    }
    let people = &mut [&mut kenji, &mut lina];
    link.run(people, &clock, 60);
    assert_eq!((link.closed(0), link.closed(1)), (None, None));
    assert_eq!((link.texts(0).len(), link.texts(1).len()), (30, 30));
    let (a, b) = epochs(&kenji, &lina);
    assert_eq!(a, b);
    // One renewal each, and no more until the next deadline.
    assert_eq!(a, before + 2);
    assert!(!link.recreated(0) && !link.recreated(1));
}

#[test]
fn renewal_happens_after_a_restart_too() {
    let (mut kenji, mut lina, clock) = pair();
    let before = epochs(&kenji, &lina).0;
    // Many short sessions, none of them six hours long.
    for _ in 0..7 {
        clock.advance(s(3600));
        let mut link = Link::open(&mut kenji, &mut lina);
        let people = &mut [&mut kenji, &mut lina];
        link.settle(people);
        link.run(people, &clock, 20);
    }
    let (a, b) = epochs(&kenji, &lina);
    assert_eq!(a, b);
    assert_eq!(a, before + 2);
}

#[test]
fn interrupted_renewal_is_settled_by_the_next_session() {
    let (mut kenji, mut lina, clock) = pair();
    let lina_id = lina.id.public();
    // Cut at every point of a renewal, then reconnect.
    for cut in 0..12 {
        clock.advance(s(6 * 3600));
        let mut link = Link::open(&mut kenji, &mut lina);
        for i in 0..cut {
            clock.advance(s(1));
            let mut people = [&mut kenji, &mut lina];
            for side in 0..2 {
                let out = link.sessions[side]
                    .on_tick(&mut people[side].env())
                    .unwrap();
                link.push(side, out);
            }
            link.step(&mut people, i % 2);
            link.step(&mut people, 0);
        }
        drop(link);
        kenji.queue(&lina_id, MessageMode::Permanent, &format!("m{cut}"));
        let mut link = Link::open(&mut kenji, &mut lina);
        let people = &mut [&mut kenji, &mut lina];
        link.settle(people);
        link.run(people, &clock, 30);
        assert_eq!((link.closed(0), link.closed(1)), (None, None), "cut {cut}");
        assert_eq!(link.texts(1), [format!("m{cut}")], "cut {cut}");
        // Cut between the winner's merge and the loser's receipt of it, the two
        // sides really diverged: ADR 0003 then recreates the group, on both.
        assert_eq!(link.recreated(0), link.recreated(1), "cut {cut}");
        let (a, b) = epochs(&kenji, &lina);
        assert_eq!(a, b, "cut {cut}");
    }
}

#[test]
fn silent_peer_closes_the_session_after_60s() {
    let (mut kenji, mut lina, clock) = pair();
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    clock.advance(s(6 * 3600));
    for _ in 0..=61 {
        let out = link.sessions[0].on_tick(&mut kenji.env()).unwrap();
        link.push(0, out);
        clock.advance(s(1));
    }
    assert_eq!(link.closed(0), Some(CloseReason::Stalled));

    // Nor does a session wait for ever for the first state.
    let (mut session, _) = lina.open(&kenji.id.public());
    clock.advance(s(60));
    let out = session.on_tick(&mut lina.env()).unwrap();
    assert!(matches!(
        out.last(),
        Some(SessionOut::Close(CloseReason::Stalled))
    ));
}

#[test]
fn diverged_group_is_recreated_and_the_room_is_unchanged() {
    let (mut kenji, mut lina, _) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    let room = kenji.book.get(&lina_id).unwrap().room;
    // kenji's side is another group altogether.
    let (_, key_package) = DmGroup::start_join(&lina.id).unwrap();
    let (other, _) = DmGroup::create(&kenji.id, &key_package, Some(lina_id)).unwrap();
    kenji.store.update(|txn| other.save(txn)).unwrap();
    drop(other);
    kenji.queue(&lina_id, MessageMode::Permanent, "un");
    lina.queue(&kenji_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "deux");
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(link.recreated(0) && link.recreated(1));
    assert_eq!(
        (link.texts(1), link.texts(0)),
        (vec!["un".into()], vec!["deux".into()])
    );
    assert_eq!(kenji.book.get(&lina_id).unwrap().room, room);
    drop(link);
    let load = |p: &Person| {
        DmGroup::load(&p.store, &room.0)
            .unwrap()
            .unwrap()
            .group_id()
    };
    assert_eq!(load(&kenji), load(&lina));

    // Settled: the next session changes nothing.
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert!(!link.recreated(0) && !link.recreated(1));
}

#[test]
fn a_recreated_group_must_be_new_and_with_the_contact() {
    let (mut kenji, mut lina, clock) = pair();
    let kenji_id = kenji.id.public();
    let noor = Person::new(&clock);
    // lina waits for kenji's Welcome (kenji has the smaller key).
    let sync = |group| {
        SessionFrame::new(SessionBody::Sync {
            group,
            epoch: 1,
            last_hash: None,
            pending: None,
        })
    };
    let request = || SessionFrame::new(SessionBody::KeyPackageRequest);
    let (mut session, _) = lina.open(&kenji_id);
    session.on_frame(&mut lina.env(), sync([7; 32])).unwrap();
    let out = session.on_frame(&mut lina.env(), request()).unwrap();
    let [SessionOut::Send(frame)] = &out[..] else {
        panic!("expected a key package: {out:?}");
    };
    let SessionBody::KeyPackage(key_package) = &frame.body else {
        panic!("expected a key package");
    };
    let (_, welcome) = DmGroup::create(&noor.id, key_package, None).unwrap();
    let frame = SessionFrame::new(SessionBody::Welcome(welcome));
    let out = session.on_frame(&mut lina.env(), frame).unwrap();
    assert!(matches!(
        out.last(),
        Some(SessionOut::Close(CloseReason::Protocol))
    ));

    // Neither a request nor a Welcome when the groups match.
    for body in [
        SessionBody::KeyPackageRequest,
        SessionBody::Welcome(vec![1]),
    ] {
        let mut link = Link::open(&mut kenji, &mut lina);
        link.settle(&mut [&mut kenji, &mut lina]);
        let out = link.sessions[1]
            .on_frame(&mut lina.env(), SessionFrame::new(body))
            .unwrap();
        assert!(matches!(
            out.last(),
            Some(SessionOut::Close(CloseReason::Protocol))
        ));
    }
}

#[test]
fn an_open_session_cannot_bring_back_a_removed_contact() {
    let (mut kenji, mut lina, _) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    let room = lina.book.get(&kenji_id).unwrap().room;
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    lina.book.remove(&lina.store, &kenji_id).unwrap();
    kenji.queue(&lina_id, MessageMode::Permanent, "un");
    let out = link.sessions[0].flush(&mut kenji.env()).unwrap();
    link.push(0, out);
    let frame = link.wires[0].pop_front().unwrap();
    assert!(matches!(
        link.sessions[1].on_frame(&mut lina.env(), frame),
        Err(SessionError::ContactGone)
    ));
    assert!(DmGroup::load(&lina.store, &room.0).unwrap().is_none());
}

#[test]
fn an_open_session_cannot_undo_a_new_exchange() {
    let (mut kenji, mut lina, _) = pair();
    let lina_id = lina.id.public();
    let room = kenji.book.get(&lina_id).unwrap().room;
    let (mut old, _) = kenji.open(&lina_id);
    let sync = {
        let group = DmGroup::load(&lina.store, &room.0).unwrap().unwrap();
        SessionBody::Sync {
            group: group.group_id(),
            epoch: group.epoch(),
            last_hash: group.last_commit_hash(),
            pending: None,
        }
    };
    old.on_frame(&mut kenji.env(), SessionFrame::new(sync))
        .unwrap();
    introduce(&mut kenji, &mut lina);
    let new = |p: &Person| {
        DmGroup::load(&p.store, &room.0)
            .unwrap()
            .unwrap()
            .group_id()
    };
    let expected = new(&kenji);
    kenji.queue(&lina_id, MessageMode::Ephemeral(Lifetime::DEFAULT), "un");
    assert!(matches!(
        old.flush(&mut kenji.env()),
        Err(SessionError::ContactGone)
    ));
    assert_eq!(new(&kenji), expected);
    assert_eq!(new(&lina), expected);
}

#[test]
fn a_session_refuses_a_group_replaced_by_a_new_exchange() {
    let (mut kenji, mut lina, _) = pair();
    let lina_id = lina.id.public();
    let (old, _) = kenji.open(&lina_id);
    introduce(&mut kenji, &mut lina);
    assert!(matches!(
        kenji.open_with(&lina_id, old.into_group()),
        Err(SessionError::ContactGone)
    ));
    kenji.open(&lina_id);
}

#[test]
fn a_renewal_by_the_contact_does_not_replace_the_own_one() {
    let (mut kenji, mut lina, clock) = pair();
    let before = epochs(&kenji, &lina).0;
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    clock.advance(s(6 * 3600));
    // kenji's commit reaches lina before she makes hers.
    let out = link.sessions[0].on_tick(&mut kenji.env()).unwrap();
    link.push(0, out);
    let people = &mut [&mut kenji, &mut lina];
    link.settle(people);
    link.run(people, &clock, 30);
    assert_eq!(epochs(&kenji, &lina), (before + 2, before + 2));
}

/// lina's client, modified: `n` commits made in a row on a copy of her group,
/// each in the epoch after the one before, all sent to kenji at once.
fn early_commits(kenji: &mut Person, lina: &mut Person, n: usize) -> Link {
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let mut forged = DmGroup::load(&lina.store, &room.0).unwrap().unwrap();
    let mut link = Link::open(kenji, lina);
    link.settle(&mut [kenji, lina]);
    for _ in 0..n {
        let commit = forged.self_update(&lina.id).unwrap();
        forged.merge_own().unwrap();
        let frame = SessionFrame::new(SessionBody::Mls(commit.bytes));
        let out = link.sessions[0].on_frame(&mut kenji.env(), frame).unwrap();
        link.push(0, out);
    }
    link
}

/// kenji alone ticks, once a second, for `n` seconds or until `done`.
fn run_kenji(
    link: &mut Link,
    kenji: &mut Person,
    clock: &ManualClock,
    n: u64,
    done: impl Fn(&Link) -> bool,
) -> u64 {
    for t in 1..=n {
        clock.advance(s(1));
        let out = link.sessions[0].on_tick(&mut kenji.env()).unwrap();
        link.push(0, out);
        if done(link) {
            return t;
        }
    }
    n
}

fn renewed_or_closed(link: &Link) -> bool {
    let own = link.wires[0]
        .iter()
        .any(|f| matches!(f.body, SessionBody::Mls(_)));
    own || link.closed(0).is_some()
}

#[test]
fn a_contact_sending_early_commits_cannot_put_off_our_renewal() {
    let (mut kenji, mut lina, clock) = pair();
    clock.advance(s(6 * 3600));
    // Enough to hold kenji's renewal off for minutes, one epoch after another.
    let mut link = early_commits(&mut kenji, &mut lina, 19);
    let after = run_kenji(&mut link, &mut kenji, &clock, 200, renewed_or_closed);
    // Renewed, or cut as a contact that stops answering would be.
    assert!(after <= 60 + 6, "renewal put off for {after} s");
    let closed = link.closed(0);
    assert!(closed.is_none() || closed == Some(CloseReason::Stalled));
}

#[test]
fn a_contact_committing_too_often_is_cut() {
    let (mut kenji, mut lina, clock) = pair();
    // kenji's renewal is not due: only the count of lina's commits cuts.
    let mut link = early_commits(&mut kenji, &mut lina, 21);
    run_kenji(&mut link, &mut kenji, &clock, 200, |l| {
        l.closed(0).is_some()
    });
    assert_eq!(link.closed(0), Some(CloseReason::RateLimited));

    // Twenty in ten minutes stay within the limit.
    let (mut kenji, mut lina, clock) = pair();
    let before = epochs(&kenji, &lina).0;
    let mut link = early_commits(&mut kenji, &mut lina, 20);
    run_kenji(&mut link, &mut kenji, &clock, 200, |l| {
        l.closed(0).is_some()
    });
    assert_eq!(link.closed(0), None);
    assert_eq!(epochs(&kenji, &lina).0, before + 20);
}

#[test]
fn outbox_is_empty_right_after_the_last_acknowledgement() {
    let (mut kenji, lina, _) = pair();
    let lina_id = lina.id.public();
    for mode in [
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageMode::Permanent,
    ] {
        let key = kenji.queue(&lina_id, mode, "un");
        assert!(!kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
        assert!(
            kenji
                .outbox
                .delivered(&kenji.store, &lina_id, &key)
                .unwrap()
        );
        assert!(kenji.outbox.is_empty(&kenji.store, &lina_id).unwrap());
    }
}

#[test]
fn debug_shows_no_key_or_content() {
    let (mut kenji, mut lina, _) = pair();
    let link = Link::open(&mut kenji, &mut lina);
    let text = format!("{:?}", link.sessions[0]);
    assert_eq!(
        text,
        format!("DmSession({})", lina.id.public().fingerprint())
    );
    for frame in &link.wires[0] {
        assert!(format!("{:?}", frame.body).len() < 40);
    }
}

// Deletions (plan 3, task 5).

/// Sends `payload` from kenji to lina's open session, sealed in kenji's group.
fn inject_payload(payload: &DmPayload, kenji: &mut Person, lina: &mut Person, link: &mut Link) {
    let room = RoomId::direct(&kenji.id.public(), &lina.id.public());
    let mut group = DmGroup::load(&kenji.store, &room.0).unwrap().unwrap();
    let mls = group.seal(&kenji.id, &encode_payload(payload)).unwrap();
    // The next one must not reuse its key.
    kenji.store.update(|txn| group.save(txn)).unwrap();
    link.wires[0].push_back(SessionFrame::new(SessionBody::Mls(mls)));
    link.settle(&mut [kenji, lina]);
}

#[test]
fn a_contact_cannot_delete_my_message() {
    let (mut kenji, mut lina, clock) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    let room = RoomId::direct(&kenji_id, &lina_id);
    let mine = lina.queue(&kenji_id, MessageMode::Permanent, "lina's own");
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(link.delivered(1), [mine]);
    // The session is closed here: kenji's group goes on without it.
    let noor = Person::new(&clock);
    let at = clock.wall();
    let theirs = MessageKey {
        author: kenji_id,
        id: akiba_proto::message::MessageId([3; 16]),
    };
    let forged = [
        // kenji deletes lina's message.
        SignedDeletion::sign(&kenji.id, room, mine, at),
        // Someone else deletes it.
        SignedDeletion::sign(&noor.id, room, mine, at),
        // kenji's own message, of another room.
        SignedDeletion::sign(&kenji.id, RoomId([5; 32]), theirs, at),
    ];
    let mut tampered = SignedDeletion::sign(&kenji.id, room, theirs, at);
    tampered.at = Timestamp(at.0 + 1);
    for deletion in forged.into_iter().chain([tampered]) {
        let mut link = Link::open(&mut kenji, &mut lina);
        link.settle(&mut [&mut kenji, &mut lina]);
        inject_payload(
            &DmPayload::Delete(deletion),
            &mut kenji,
            &mut lina,
            &mut link,
        );
        let deleted = |e: &SessionOut| matches!(e, SessionOut::Deleted { .. });
        assert!(!link.events[1].iter().any(deleted));
        assert!(link.closed(1).is_none());
        let entry = PermanentLog::new(&lina.store).get(&room, &mine).unwrap();
        assert!(matches!(entry, Some(StoredEntry::Message { .. })));
        let elsewhere = PermanentLog::new(&lina.store)
            .read(&RoomId([5; 32]), 0, 10)
            .unwrap();
        assert!(elsewhere.is_empty());
        assert!(
            PermanentLog::new(&lina.store)
                .get(&room, &theirs)
                .unwrap()
                .is_none()
        );
    }
    // kenji's own message: deleted, and acknowledged.
    let own = kenji.message(&lina_id, MessageMode::Permanent, "kenji's");
    let key = own.key();
    PermanentLog::new(&lina.store).append(&own).unwrap();
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    let deletion = SignedDeletion::sign(&kenji.id, room, key, at);
    inject_payload(
        &DmPayload::Delete(deletion),
        &mut kenji,
        &mut lina,
        &mut link,
    );
    let deleted = |e: &SessionOut| matches!(e, SessionOut::Deleted { key: k } if *k == key);
    assert!(link.events[1].iter().any(deleted));
}

#[test]
fn a_deletion_waits_until_the_contact_acknowledges_it() {
    let (mut kenji, mut lina, clock) = pair();
    let (kenji_id, lina_id) = (kenji.id.public(), lina.id.public());
    let room = RoomId::direct(&kenji_id, &lina_id);
    let key = kenji.queue(&lina_id, MessageMode::Permanent, "regret");
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    assert_eq!(link.delivered(0), [key]);
    drop(link);
    let deletion = SignedDeletion::sign(&kenji.id, room, key, clock.wall());
    PermanentLog::new(&kenji.store)
        .delete_for_everyone(&deletion)
        .unwrap();
    kenji
        .outbox
        .push_deletion(&kenji.store, &lina_id, &deletion)
        .unwrap();
    // Kept across a restart, until lina says she has it.
    let mut kenji = kenji.restart();
    assert_eq!(
        kenji.outbox.deletions(&kenji.store, &lina_id).unwrap(),
        [deletion]
    );
    let mut link = Link::open(&mut kenji, &mut lina);
    link.settle(&mut [&mut kenji, &mut lina]);
    let deleted = |e: &SessionOut| matches!(e, SessionOut::Deleted { key: k } if *k == key);
    assert!(link.events[1].iter().any(deleted));
    assert!(
        kenji
            .outbox
            .deletions(&kenji.store, &lina_id)
            .unwrap()
            .is_empty()
    );
    let entry = PermanentLog::new(&lina.store).get(&room, &key).unwrap();
    assert!(matches!(entry, Some(StoredEntry::Deleted { .. })));
}
