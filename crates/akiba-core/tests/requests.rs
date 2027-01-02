//! Listed private rooms and the knocks at them (plan 5, task 15): the rules
//! without I/O, then whole runtimes over the in-memory network. Tokio's clock
//! is paused.

use std::time::Duration;

mod secrets;

use akiba_core::directory::{Entry, MAX_ENTRIES};
use akiba_core::events::{
    Command, ContactView, Event, ExchangeOutcome, KnockView, PastedAddress, PhraseText,
    RequestView, RoomView, UserError,
};
use akiba_core::public_room::ProfileWorks;
use akiba_core::requests::{
    MAX_KNOCKS_PER_ROOM, MAX_PENDING_PER_ROOM, Offer, REQUEST_TTL, Requests, check_knock,
    is_room_knocked_at, read_knock,
};
use akiba_core::rooms::RoomKind;
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::Clock;
use akiba_mls::hpke::{SessionKey, seal_request};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{Beacon, Listing, ListingId, ListingKind, SignedBeacon, SignedListing};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::pow::{self, ProfileWork, Work};
use akiba_proto::presence::PRESENCE_TIMEOUT;
use akiba_proto::public::{
    OnionKey, PublicBody, Purpose, SealedRequest, XWING_PUBLIC_LEN, XWingPublic,
};
use akiba_proto::request::{Knock, SignedKnock};
use akiba_proto::room::{Role, RoomName, RoomOp, RoomState, Topic};
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::record::Table;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{IsolationToken, OnionAddress, Transport};
use proptest::collection::vec;
use proptest::prelude::*;
use tempfile::TempDir;
use tokio::time::{Instant, timeout};

const T: Timestamp = Timestamp(1_800_000_000_000);

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

// The rules.

fn knock_by(by: &Identity, room: ListingId, at: Timestamp) -> Knock {
    pow::fast_request_work_for_tests();
    pow::fast_profile_work_for_tests();
    Knock {
        room,
        from: by.public(),
        nick: Nick::parse("sam").unwrap(),
        key_package: vec![1; 2000],
        reply_to: OnionKey::from_bytes(&by.public().to_bytes()).unwrap(),
        reply_key: XWingPublic([9; XWING_PUBLIC_LEN]),
        at,
        profile_work: ProfileWork::solve(&by.public()),
        work: Work::from_bytes(&[0; pow::WORK_BYTES]),
    }
}

const ROOM: ListingId = ListingId([7; 32]);

#[test]
fn a_well_made_knock_is_read() {
    let sam = Identity::generate();
    let (key, public) = SessionKey::generate().unwrap();
    let signed = SignedKnock::solve_and_sign(&sam, knock_by(&sam, ROOM, T));
    let sealed = seal_request(&public, &signed.encode()).unwrap();
    let mut works = ProfileWorks::new();
    let knock = read_knock(&key, &sealed, &mut works, T).expect("read");
    assert_eq!(knock.from, sam.public());
    // An hour on, it is over.
    let later = Timestamp(T.0 + u64::try_from(REQUEST_TTL.as_millis()).unwrap());
    assert!(read_knock(&key, &sealed, &mut works, later).is_none());
}

#[test]
fn a_knock_without_work_is_dropped() {
    let sam = Identity::generate();
    let mut works = ProfileWorks::new();
    // No work of the request.
    let lazy = SignedKnock::sign(&sam, knock_by(&sam, ROOM, T));
    assert!(check_knock(&lazy.encode(), &mut works, T).is_none());
    // The work of the request, but no profile work: that of another one.
    let mut knock = knock_by(&sam, ROOM, T);
    knock.profile_work = ProfileWork::solve(&Identity::generate().public());
    let borrowed = SignedKnock::solve_and_sign(&sam, knock);
    assert!(check_knock(&borrowed.encode(), &mut works, T).is_none());
    // Both: taken.
    let fine = SignedKnock::solve_and_sign(&sam, knock_by(&sam, ROOM, T));
    assert!(check_knock(&fine.encode(), &mut works, T).is_some());
    // Signed by someone else.
    let mut forged = SignedKnock::solve_and_sign(&sam, knock_by(&sam, ROOM, T));
    forged.knock.from = Identity::generate().public();
    assert!(check_knock(&forged.encode(), &mut works, T).is_none());
}

#[test]
fn a_knock_sealed_for_another_key_is_dropped() {
    let sam = Identity::generate();
    let (mine, _) = SessionKey::generate().unwrap();
    let (_, theirs) = SessionKey::generate().unwrap();
    let signed = SignedKnock::solve_and_sign(&sam, knock_by(&sam, ROOM, T));
    let sealed = seal_request(&theirs, &signed.encode()).unwrap();
    let mut works = ProfileWorks::new();
    assert!(read_knock(&mine, &sealed, &mut works, T).is_none());
    // Nor does a knock written ahead of the clock.
    let (key, public) = SessionKey::generate().unwrap();
    let ahead = Timestamp(T.0 + 3_600_000);
    let early = SignedKnock::solve_and_sign(&sam, knock_by(&sam, ROOM, ahead));
    let sealed = seal_request(&public, &early.encode()).unwrap();
    assert!(read_knock(&key, &sealed, &mut works, T).is_none());
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap()
}

#[test]
fn one_request_per_person_and_room() {
    let sam = Identity::generate();
    let mut requests = Requests::new();
    let later = Timestamp(T.0 + 2000);
    assert_eq!(requests.offer(knock_by(&sam, ROOM, T), T), Offer::New);
    assert_eq!(
        requests.offer(knock_by(&sam, ROOM, later), later),
        Offer::Replaced
    );
    // An older knock come late replaces nothing, nor does the same one.
    let older = Timestamp(T.0 + 1000);
    assert_eq!(
        requests.offer(knock_by(&sam, ROOM, older), later),
        Offer::Stale
    );
    assert_eq!(
        requests.offer(knock_by(&sam, ROOM, later), later),
        Offer::Seen
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(requests.iter().next().unwrap().knock.at, later);
    // At another room of the same staff, a request of its own.
    let other = ListingId([8; 32]);
    assert_eq!(requests.offer(knock_by(&sam, other, T), later), Offer::New);
    assert_eq!(requests.len(), 2);
    // Each taken once, at its room.
    assert!(requests.take(&ROOM, &sam.public()).is_some());
    assert!(requests.take(&ROOM, &sam.public()).is_none());
    assert_eq!(requests.iter().next().unwrap().knock.room, other);
    assert!(requests.take(&other, &sam.public()).is_some());
    assert!(requests.is_empty());
}

#[test]
fn past_three_knocks_in_an_hour_at_a_room_the_next_are_dropped() {
    let sam = Identity::generate();
    let mut requests = Requests::new();
    let minute = |i: u64| Timestamp(T.0 + i * 60_000);
    let cap = u64::try_from(MAX_KNOCKS_PER_ROOM).unwrap();
    // Knock, denied, knock again: refusals count.
    for i in 0..cap {
        let knock = knock_by(&sam, ROOM, minute(i));
        assert_eq!(requests.offer(knock, minute(i)), Offer::New);
        assert!(requests.take(&ROOM, &sam.public()).is_some(), "denied");
    }
    for i in cap..cap + 5 {
        let knock = knock_by(&sam, ROOM, minute(i));
        assert_eq!(requests.offer(knock, minute(i)), Offer::TooMany);
    }
    assert!(requests.is_empty());
    // A denied knock sent again is known.
    let again = knock_by(&sam, ROOM, minute(0));
    assert_eq!(requests.offer(again, minute(cap + 5)), Offer::Seen);
    // Another room still takes sam, and another knocker this room.
    let other = ListingId([8; 32]);
    let there = knock_by(&sam, other, minute(cap));
    assert_eq!(requests.offer(there, minute(cap)), Offer::New);
    let yuki = Identity::generate();
    let hers = knock_by(&yuki, ROOM, minute(cap));
    assert_eq!(requests.offer(hers, minute(cap)), Offer::New);
    // An hour after the first knock, it no longer counts: one more is taken,
    // not two, and the first cannot come back.
    let hour = Timestamp(minute(0).0 + ms(REQUEST_TTL));
    let first = knock_by(&sam, ROOM, minute(0));
    assert_eq!(requests.offer(first, hour), Offer::Expired);
    assert_eq!(requests.offer(knock_by(&sam, ROOM, hour), hour), Offer::New);
    let next = Timestamp(hour.0 + 1000);
    assert_eq!(
        requests.offer(knock_by(&sam, ROOM, next), next),
        Offer::TooMany
    );
}

#[test]
fn at_most_50_pending_knocks_per_room() {
    let mut requests = Requests::new();
    for _ in 0..MAX_PENDING_PER_ROOM {
        let who = Identity::generate();
        assert_eq!(requests.offer(knock_by(&who, ROOM, T), T), Offer::New);
    }
    let late = Identity::generate();
    assert_eq!(requests.offer(knock_by(&late, ROOM, T), T), Offer::RoomFull);
    // Another room still takes some.
    let other = ListingId([8; 32]);
    assert_eq!(requests.offer(knock_by(&late, other, T), T), Offer::New);
    assert_eq!(requests.len(), MAX_PENDING_PER_ROOM + 1);
    // An hour on, every one is gone.
    let later = Timestamp(T.0 + ms(REQUEST_TTL));
    assert!(requests.expire(later));
    assert!(requests.is_empty());
}

#[test]
fn a_knocker_enters_only_a_room_of_the_listings_owner() {
    let (kenji, mika) = (Identity::generate().public(), Identity::generate().public());
    // kenji's room A, listed as ROOM; mika moderates it.
    let mut a = RoomState::create(tea(), kenji, T);
    a.settings.listed = Some(ROOM);
    a.moderators.push(mika);
    assert!(is_room_knocked_at(&a, &ROOM, &kenji));
    // mika's own room B, under the listing of A: refused.
    let mut b = RoomState::create(tea(), mika, T);
    b.settings.listed = Some(ROOM);
    b.moderators.push(kenji);
    assert!(!is_room_knocked_at(&b, &ROOM, &kenji));
    // Neither A under another listing, nor A unlisted, nor A without owner.
    assert!(!is_room_knocked_at(&a, &ListingId([8; 32]), &kenji));
    let mut unlisted = a.clone();
    unlisted.settings.listed = None;
    assert!(!is_room_knocked_at(&unlisted, &ROOM, &kenji));
    let mut ownerless = a.clone();
    ownerless.owner = None;
    assert!(!is_room_knocked_at(&ownerless, &ROOM, &kenji));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn sealed_request_decode_never_panics(bytes in vec(any::<u8>(), 0..20000)) {
        let (key, _) = SessionKey::generate().unwrap();
        let mut works = ProfileWorks::new();
        let sealed = SealedRequest(bytes.clone());
        prop_assert!(read_knock(&key, &sealed, &mut works, T).is_none());
        let _ = check_knock(&bytes, &mut works, T);
        let _ = SignedKnock::decode(&bytes);
        let _ = akiba_proto::request::AdmissionPiece::decode(&bytes);
    }
}

// Whole runtimes.

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "correct horse battery";
const START: u64 = 1_800_000_000_000;

/// Follows tokio's paused clock, for the wall as well.
#[derive(Clone)]
struct TokioClock(Instant);

impl Clock for TokioClock {
    fn wall(&self) -> Timestamp {
        Timestamp(START + u64::try_from(self.mono().as_millis()).unwrap())
    }

    fn mono(&self) -> Duration {
        self.0.elapsed()
    }
}

struct Node {
    _dir: TempDir,
    handle: RuntimeHandle,
    me: PublicIdentity,
    public: OnionAddress,
    directory: Vec<Entry>,
    rooms: Vec<RoomView>,
    requests: Vec<RequestView>,
    knocks: Vec<KnockView>,
    contacts: Vec<ContactView>,
    errors: Vec<UserError>,
}

impl Node {
    async fn start(transport: MemTransport, name: &str, clock: TokioClock) -> Node {
        pow::fast_profile_work_for_tests();
        pow::fast_request_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let nick = Nick::parse(name).unwrap();
        let (store, profile) = Profile::create(dir.path(), nick, PASSWORD, FAST).unwrap();
        let me = profile.identity.public();
        let work = ProfileWork::solve(&me);
        Profile::save_work(&store, &work).unwrap();
        drop(store);
        let profile = Runtime::open(dir.path(), PASSWORD).unwrap();
        let mut handle = profile.start_with(transport, clock, FAST).unwrap();
        let wait = async {
            loop {
                match handle.events.recv().await.expect("runtime stopped") {
                    Event::PublicAddress(address) => return address,
                    _ => continue,
                }
            }
        };
        let public = timeout(s(60), wait).await.expect("no public address");
        Node {
            _dir: dir,
            handle,
            me,
            public,
            directory: Vec::new(),
            rooms: Vec::new(),
            requests: Vec::new(),
            knocks: Vec::new(),
            contacts: Vec::new(),
            errors: Vec::new(),
        }
    }

    async fn command(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    fn keep(&mut self, event: &Event) {
        match event {
            Event::Directory(entries) => self.directory = entries.clone(),
            Event::Rooms(rooms) => self.rooms = rooms.clone(),
            Event::Requests(requests) => self.requests = requests.clone(),
            Event::Knocks(knocks) => self.knocks = knocks.clone(),
            Event::Contacts(contacts) => self.contacts = contacts.clone(),
            Event::Error(error) => self.errors.push(error.clone()),
            _ => {}
        }
    }

    /// Paused time goes on until `pick` takes an event, or `limit` has passed;
    /// what is told meanwhile is kept.
    async fn wait_for<R>(
        &mut self,
        limit: Duration,
        mut pick: impl FnMut(&Event) -> Option<R>,
    ) -> Option<R> {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let event = match timeout(left, self.handle.events.recv()).await {
                Ok(Some(event)) => event,
                _ => return None,
            };
            self.keep(&event);
            if let Some(picked) = pick(&event) {
                return Some(picked);
            }
        }
    }

    /// Takes every event waiting.
    fn drain(&mut self) {
        while let Ok(event) = self.handle.events.try_recv() {
            self.keep(&event);
        }
    }

    /// The next error told, within a few seconds.
    async fn error(&mut self) -> Option<UserError> {
        let pick = |e: &Event| match e {
            Event::Error(error) => Some(error.clone()),
            _ => None,
        };
        self.wait_for(s(5), pick).await
    }

    fn entry(&self, name: &str) -> Option<&Entry> {
        (self.directory.iter()).find(|e| e.listing.name == RoomName::parse(name).unwrap())
    }

    fn room_in(&self) -> Option<&RoomView> {
        self.rooms.iter().find(|r| r.my_role.is_some())
    }

    async fn quit(self) {
        self.stop().await;
    }

    /// Quits, and gives back the profile's folder.
    async fn stop(self) -> TempDir {
        self.handle.commands.send(Command::Quit).await.unwrap();
        let mut handle = self.handle;
        while handle.events.recv().await.is_some() {}
        self._dir
    }
}

/// Whether the profile in `dir` keeps a listing salt for `room`.
fn keeps_salt(dir: &TempDir, room: &RoomId) -> bool {
    let (store, _) = Profile::unlock(dir.path(), PASSWORD).unwrap();
    let key = [b"listed-salt/".as_slice(), &room.0].concat();
    store.get(Table::Rooms, &key).unwrap().is_some()
}

/// Paused time goes on, a second at a time, until `done` holds for every node
/// or `limit` has passed.
async fn wait_all(nodes: &mut [&mut Node], limit: Duration, done: impl Fn(&Node) -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        tokio::time::sleep(s(1)).await;
        for node in nodes.iter_mut() {
            node.drain();
        }
        if nodes.iter().all(|n| done(n)) {
            return true;
        }
    }
    false
}

/// [`wait_all`], `done` holding for the first node only.
async fn wait_first(
    nodes: &mut [&mut Node],
    limit: Duration,
    done: impl Fn(&Node) -> bool,
) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        tokio::time::sleep(s(1)).await;
        for node in nodes.iter_mut() {
            node.drain();
        }
        if done(nodes[0]) {
            return true;
        }
    }
    false
}

fn paste(address: &OnionAddress) -> Command {
    Command::PasteLobbyAddress(PastedAddress::from(address.to_string()))
}

fn tea() -> RoomName {
    RoomName::parse("#tea").unwrap()
}

/// `issuer` gives a phrase, `joiner` types it, both confirm: contacts.
async fn befriend(issuer: &mut Node, joiner: &mut Node) {
    issuer.command(Command::CreatePhrase { room: None }).await;
    let phrase = issuer
        .wait_for(s(60), |e| match e {
            Event::PhraseCreated { phrase, .. } => {
                Some(PhraseText::from(phrase.as_str().to_owned()))
            }
            _ => None,
        })
        .await
        .expect("no phrase");
    joiner.command(Command::JoinWithPhrase(phrase)).await;
    let code = |e: &Event| match e {
        Event::ExchangeCode { id, .. } => Some(*id),
        _ => None,
    };
    let issuer_id = issuer.wait_for(s(60), code).await.expect("no code");
    let joiner_id = joiner.wait_for(s(60), code).await.expect("no code");
    issuer.command(Command::ConfirmCode(issuer_id)).await;
    joiner.command(Command::ConfirmCode(joiner_id)).await;
    let added = |e: &Event| {
        matches!(
            e,
            Event::ExchangeEnded {
                outcome: ExchangeOutcome::Added(_),
                ..
            }
        )
        .then_some(())
    };
    issuer.wait_for(s(60), added).await.expect("not added");
    joiner.wait_for(s(60), added).await.expect("not added");
}

/// kenji's listed `#tea`: its group.
async fn listed_tea(kenji: &mut Node) -> RoomId {
    kenji
        .command(Command::CreateRoom {
            name: tea(),
            kind: RoomKind::Listed,
        })
        .await;
    let room = kenji
        .wait_for(s(30), |e| match e {
            Event::Rooms(rooms) => rooms.first().map(|r| r.room),
            _ => None,
        })
        .await
        .expect("no room");
    let listed = kenji.rooms[0].settings.listed;
    assert!(listed.is_some(), "listed in its state");
    room
}

/// `host`, in `room`, invites its contact `guest`, who accepts.
async fn bring_in(host: &mut Node, guest: &mut Node, room: RoomId) {
    host.command(Command::Invite {
        room,
        who: guest.me,
    })
    .await;
    let id = guest
        .wait_for(s(60), |e| match e {
            Event::RoomInvited { id, .. } => Some(*id),
            _ => None,
        })
        .await
        .expect("not invited");
    guest
        .command(Command::AnswerInvite { id, accept: true })
        .await;
    let guest_me = guest.me;
    let inside = move |n: &Node| {
        n.rooms
            .iter()
            .any(|r| r.room == room && r.members.iter().any(|m| m.identity == guest_me))
    };
    assert!(wait_all(&mut [host, guest], s(120), inside).await, "not in");
}

fn knock_tea(owner: Option<&Node>) -> Command {
    Command::Knock {
        name: tea(),
        owner: owner.map(|o| o.me.fingerprint()),
    }
}

/// kenji lists `#tea`, lina in it as a moderator; sam knows lina's address
/// only. Returns the room.
async fn tea_with_lina(kenji: &mut Node, lina: &mut Node, sam: &mut Node) -> RoomId {
    lina.command(paste(&kenji.public)).await;
    sam.command(paste(&lina.public)).await;
    befriend(kenji, lina).await;
    let room = listed_tea(kenji).await;
    bring_in(kenji, lina, room).await;
    kenji
        .command(Command::ChangeRoom {
            room,
            op: RoomOp::Op(lina.me),
        })
        .await;
    let lina_me = lina.me;
    let announced = move |n: &Node| {
        n.entry("#tea")
            .is_some_and(|e| e.online && e.announcers.iter().any(|b| b.by == lina_me))
    };
    assert!(
        wait_all(&mut [kenji, lina, sam], s(300), announced).await,
        "lina does not announce #tea"
    );
    room
}

#[tokio::test(start_paused = true)]
async fn a_knock_admitted_by_a_moderator_lets_sam_in() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut sam = Node::start(net.transport(), "sam", clock).await;
    let room = tea_with_lina(&mut kenji, &mut lina, &mut sam).await;
    // With kenji away, lina lets sam in.
    kenji.quit().await;
    sam.command(knock_tea(None)).await;
    let sam_me = sam.me;
    let asked = move |n: &Node| n.requests.iter().any(|r| r.who == sam_me && r.room == room);
    assert!(
        wait_first(&mut [&mut lina, &mut sam], s(120), asked).await,
        "no request"
    );
    assert_eq!(lina.requests.len(), 1);
    assert_eq!(lina.requests[0].nick.as_str(), "sam");
    assert!(!sam.knocks.is_empty(), "sam sees his knock");
    lina.command(Command::Admit { room, who: sam.me }).await;
    let inside = move |n: &Node| {
        n.room_in()
            .is_some_and(|r| r.room == room && r.members.iter().any(|m| m.identity == sam_me))
    };
    assert!(
        wait_all(&mut [&mut lina, &mut sam], s(180), inside).await,
        "sam not in"
    );
    let view = sam.room_in().unwrap();
    assert_eq!(view.name, tea());
    assert_eq!(view.my_role, Some(Role::Member));
    assert!(sam.knocks.is_empty(), "the knock is over");
    assert!(lina.requests.is_empty());
    assert!(sam.errors.is_empty(), "{:?}", sam.errors);
    lina.quit().await;
    sam.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_denied_knock_tells_nothing_to_the_knocker() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(&kenji.public)).await;
    let room = listed_tea(&mut kenji).await;
    let online = |n: &Node| n.entry("#tea").is_some_and(|e| e.online);
    assert!(
        wait_all(&mut [&mut yuki], s(300), online).await,
        "not listed"
    );
    yuki.command(knock_tea(Some(&kenji))).await;
    let yuki_me = yuki.me;
    let asked = move |n: &Node| n.requests.iter().any(|r| r.who == yuki_me);
    assert!(wait_first(&mut [&mut kenji, &mut yuki], s(120), asked).await);
    kenji.command(Command::Deny { room, who: yuki.me }).await;
    let knocks_before = yuki.knocks.len();
    assert_eq!(knocks_before, 1);
    // Nothing comes: no room, no error, the knock still waiting.
    let denied = |n: &Node| n.requests.is_empty();
    assert!(wait_all(&mut [&mut kenji, &mut yuki], s(10), denied).await);
    tokio::time::sleep(s(600)).await;
    yuki.drain();
    assert!(yuki.room_in().is_none());
    assert!(yuki.errors.is_empty(), "{:?}", yuki.errors);
    assert_eq!(yuki.knocks.len(), 1, "told nothing");
    // Only its hour ends it.
    let over = |n: &Node| n.knocks.is_empty();
    assert!(wait_all(&mut [&mut yuki], REQUEST_TTL, over).await);
    assert!(yuki.room_in().is_none());
    // Denied twice is no request.
    kenji.command(Command::Deny { room, who: yuki.me }).await;
    assert_eq!(kenji.error().await, Some(UserError::NoSuchRequest));
    kenji.quit().await;
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_listed_room_listing_shows_no_member_nor_count_nor_group_id() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut noor = Node::start(net.transport(), "noor", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(&kenji.public)).await;
    befriend(&mut kenji, &mut noor).await;
    let room = listed_tea(&mut kenji).await;
    bring_in(&mut kenji, &mut noor, room).await;
    let topic = Topic::parse("green and black").unwrap();
    kenji
        .command(Command::ChangeRoom {
            room,
            op: RoomOp::Topic(topic.clone()),
        })
        .await;
    let shown = topic.clone();
    let online = move |n: &Node| {
        n.entry("#tea")
            .is_some_and(|e| e.online && e.listing.topic == shown)
    };
    assert!(
        wait_all(&mut [&mut yuki], s(300), online).await,
        "not listed with its topic"
    );
    // Through a beacon or two more.
    tokio::time::sleep(s(130)).await;
    yuki.drain();
    let entry = yuki.entry("#tea").unwrap().clone();
    assert_eq!(entry.listing.owner, kenji.me);
    assert_eq!(entry.listing.name, tea());
    assert_eq!(entry.listing.topic, topic);
    assert!(entry.listing.moderators.is_empty());
    assert!(entry.announcers.iter().all(|b| b.present.is_none()));
    assert!(entry.announcers.iter().all(|b| b.by == kenji.me));
    let mut shown = vec![postcard::to_allocvec(&entry.listing).unwrap()];
    let beacons = entry.announcers.iter();
    shown.extend(beacons.map(|b| postcard::to_allocvec(b).unwrap()));
    assert_ne!(entry.listing.id.0, room.0);
    let noor_me = noor.me.to_bytes();
    let dir = kenji.stop().await;
    let needles = secrets::private_room_needles(dir.path(), PASSWORD, room);
    assert_eq!(needles.len(), 4, "kenji's and noor's services");
    for bytes in &shown {
        assert_eq!(secrets::found(&needles, bytes), None, "listed");
        assert!(
            !bytes.windows(32).any(|w| w == noor_me),
            "a member is listed"
        );
    }
    noor.quit().await;
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn an_admitted_knocker_is_not_made_a_contact() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut orin = Node::start(net.transport(), "orin", clock).await;
    orin.command(paste(&kenji.public)).await;
    let room = listed_tea(&mut kenji).await;
    let online = |n: &Node| n.entry("#tea").is_some_and(|e| e.online);
    assert!(
        wait_all(&mut [&mut orin], s(300), online).await,
        "not listed"
    );
    orin.command(knock_tea(Some(&kenji))).await;
    let orin_me = orin.me;
    let asked = move |n: &Node| n.requests.iter().any(|r| r.who == orin_me);
    assert!(wait_first(&mut [&mut kenji, &mut orin], s(120), asked).await);
    kenji.command(Command::Admit { room, who: orin.me }).await;
    let inside = move |n: &Node| {
        n.room_in()
            .is_some_and(|r| r.room == room && r.members.iter().any(|m| m.identity == orin_me))
    };
    assert!(wait_all(&mut [&mut kenji, &mut orin], s(180), inside).await);
    tokio::time::sleep(s(30)).await;
    kenji.drain();
    orin.drain();
    assert!(kenji.contacts.iter().all(|c| c.identity != orin.me));
    assert!(orin.contacts.iter().all(|c| c.identity != kenji.me));
    // Knocking again at a room one is in.
    orin.command(knock_tea(Some(&kenji))).await;
    assert_eq!(orin.error().await, Some(UserError::AlreadyInRoom));
    kenji.quit().await;
    orin.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_listed_room_is_offline_without_owner_nor_moderator() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    lina.command(paste(&kenji.public)).await;
    yuki.command(paste(&lina.public)).await;
    listed_tea(&mut kenji).await;
    let online = |n: &Node| n.entry("#tea").is_some_and(|e| e.online);
    assert!(wait_all(&mut [&mut lina, &mut yuki], s(300), online).await);
    kenji.quit().await;
    let offline = |n: &Node| n.entry("#tea").is_some_and(|e| !e.online);
    let limit = PRESENCE_TIMEOUT + s(120);
    assert!(
        wait_all(&mut [&mut lina, &mut yuki], limit, offline).await,
        "still online"
    );
    yuki.command(knock_tea(None)).await;
    assert_eq!(yuki.error().await, Some(UserError::RoomClosed));
    assert!(yuki.knocks.is_empty());
    lina.quit().await;
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_member_listing_a_room_writes_no_salt() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut noor = Node::start(net.transport(), "noor", clock).await;
    befriend(&mut kenji, &mut noor).await;
    let room = listed_tea(&mut kenji).await;
    bring_in(&mut kenji, &mut noor, room).await;
    // Only the owner lists: noor is refused, with nothing written.
    let id = ListingId([3; 32]);
    noor.command(Command::ChangeRoom {
        room,
        op: RoomOp::Listed(Some(id)),
    })
    .await;
    assert_eq!(noor.error().await, Some(UserError::RoomRight));
    let noor_dir = noor.stop().await;
    assert!(!keeps_salt(&noor_dir, &room), "a salt for a refused change");
    let kenji_dir = kenji.stop().await;
    assert!(keeps_salt(&kenji_dir, &room), "the owner keeps his");
}

#[tokio::test(start_paused = true)]
async fn unlisting_a_room_erases_its_salt() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock).await;
    let room = listed_tea(&mut kenji).await;
    kenji
        .command(Command::ChangeRoom {
            room,
            op: RoomOp::Listed(None),
        })
        .await;
    let unlisted = move |n: &Node| {
        n.rooms
            .iter()
            .any(|r| r.room == room && r.settings.listed.is_none())
    };
    assert!(wait_all(&mut [&mut kenji], s(60), unlisted).await);
    assert!(kenji.errors.is_empty(), "{:?}", kenji.errors);
    let dir = kenji.stop().await;
    assert!(!keeps_salt(&dir, &room));
}

#[tokio::test(start_paused = true)]
async fn forgetting_a_listed_room_erases_its_salt() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock).await;
    let room = listed_tea(&mut kenji).await;
    kenji.command(Command::LeaveRoom(room)).await;
    let left = move |n: &Node| {
        n.rooms
            .iter()
            .all(|r| r.room != room || r.my_role.is_none())
    };
    assert!(wait_all(&mut [&mut kenji], s(60), left).await, "not left");
    kenji.command(Command::ForgetRoom(room)).await;
    let erased = kenji
        .wait_for(s(60), |e| {
            matches!(e, Event::Erased(r) if *r == room).then_some(())
        })
        .await;
    assert!(erased.is_some(), "not forgotten");
    assert!(kenji.errors.is_empty(), "{:?}", kenji.errors);
    let dir = kenji.stop().await;
    assert!(!keeps_salt(&dir, &room));
}

/// kenji's listed `#tea` with lina in it as a moderator, then in her hands:
/// `/owner`.
async fn tea_handed_to_lina(kenji: &mut Node, lina: &mut Node, room: RoomId) {
    bring_in(kenji, lina, room).await;
    kenji
        .command(Command::ChangeRoom {
            room,
            op: RoomOp::Op(lina.me),
        })
        .await;
    let lina_mod = move |n: &Node| {
        n.room_in()
            .is_some_and(|r| r.my_role == Some(Role::Moderator))
    };
    assert!(
        wait_first(&mut [&mut *lina, &mut *kenji], s(120), lina_mod).await,
        "not op"
    );
    kenji
        .command(Command::ChangeRoom {
            room,
            op: RoomOp::Transfer(lina.me),
        })
        .await;
    let handed = |n: &Node| n.room_in().is_some_and(|r| r.my_role == Some(Role::Owner));
    assert!(
        wait_first(&mut [&mut *lina, &mut *kenji], s(120), handed).await,
        "not handed"
    );
    let former = |n: &Node| {
        n.room_in()
            .is_some_and(|r| r.my_role == Some(Role::Moderator))
    };
    assert!(wait_first(&mut [&mut *kenji, &mut *lina], s(120), former).await);
}

#[tokio::test(start_paused = true)]
async fn after_a_transfer_the_former_owner_lists_no_more() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(&kenji.public)).await;
    befriend(&mut kenji, &mut lina).await;
    let room = listed_tea(&mut kenji).await;
    let online = |n: &Node| n.entry("#tea").is_some_and(|e| e.online);
    assert!(
        wait_all(&mut [&mut yuki], s(300), online).await,
        "not listed"
    );
    assert!(kenji.room_in().is_some_and(|r| r.on_lobby), "not shown on");
    tea_handed_to_lina(&mut kenji, &mut lina, room).await;
    // The new owner does not list it: shown off, whatever the state holds.
    let view = lina.room_in().expect("lina is in");
    assert!(view.settings.listed.is_some() && !view.on_lobby);
    // Nobody announces the room any more: offline until lina lists it.
    let offline = |n: &Node| n.directory.iter().all(|e| !e.online);
    let limit = PRESENCE_TIMEOUT + s(120);
    assert!(
        wait_first(&mut [&mut yuki, &mut kenji, &mut lina], limit, offline).await,
        "still online"
    );
    tokio::time::sleep(s(120)).await;
    yuki.drain();
    assert!(yuki.directory.iter().all(|e| !e.online), "online again");
    // lina lists it: a click on "off".
    let op = RoomOp::Listed(Some(ListingId([0; 32])));
    lina.command(Command::ChangeRoom { room, op }).await;
    let on = |n: &Node| n.room_in().is_some_and(|r| r.on_lobby);
    assert!(
        wait_first(&mut [&mut lina, &mut kenji], s(60), on).await,
        "not shown on"
    );
    let dir = kenji.stop().await;
    assert!(!keeps_salt(&dir, &room), "the former owner keeps his salt");
    lina.quit().await;
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn after_a_transfer_a_knock_is_not_admitted() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut sam = Node::start(net.transport(), "sam", clock).await;
    sam.command(paste(&kenji.public)).await;
    befriend(&mut kenji, &mut lina).await;
    let room = listed_tea(&mut kenji).await;
    let online = |n: &Node| n.entry("#tea").is_some_and(|e| e.online);
    assert!(
        wait_all(&mut [&mut sam], s(300), online).await,
        "not listed"
    );
    sam.command(knock_tea(Some(&kenji))).await;
    let sam_me = sam.me;
    let asked = move |n: &Node| n.requests.iter().any(|r| r.who == sam_me);
    assert!(wait_first(&mut [&mut kenji, &mut sam], s(120), asked).await);
    tea_handed_to_lina(&mut kenji, &mut lina, room).await;
    let members = kenji.room_in().unwrap().members.len();
    // kenji, no longer the owner, may not let sam in: no Add.
    kenji.command(Command::Admit { room, who: sam.me }).await;
    assert_eq!(kenji.error().await, Some(UserError::NotListedByOwner));
    tokio::time::sleep(s(120)).await;
    for node in [&mut kenji, &mut lina, &mut sam] {
        node.drain();
    }
    assert!(kenji.requests.is_empty(), "the request is dropped");
    assert_eq!(kenji.room_in().unwrap().members.len(), members);
    assert_eq!(lina.room_in().unwrap().members.len(), members);
    assert!(sam.room_in().is_none());
    assert!(sam.errors.is_empty(), "{:?}", sam.errors);
    kenji.quit().await;
    lina.quit().await;
    sam.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_knock_by_listing_reaches_the_room_pointed_at_among_namesakes() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut sam = Node::start(net.transport(), "sam", clock).await;
    sam.command(paste(&kenji.public)).await;
    // Two listed rooms of one owner: the name and the fingerprint tell nothing.
    for _ in 0..2 {
        kenji
            .command(Command::CreateRoom {
                name: tea(),
                kind: RoomKind::Listed,
            })
            .await;
    }
    let listed = |n: &Node| n.directory.iter().filter(|e| e.online).count() == 2;
    assert!(
        wait_all(&mut [&mut sam], s(300), listed).await,
        "two rooms are not listed: {:?}",
        sam.directory
    );
    let ids: Vec<_> = sam.directory.iter().map(|e| e.listing.id).collect();
    sam.command(knock_tea(Some(&kenji))).await;
    let told = sam.error().await;
    assert!(
        matches!(told, Some(UserError::AmbiguousRoom(_))),
        "{told:?}"
    );
    // Each of the two is reached by its own listing.
    for (count, id) in [(1, ids[1]), (2, ids[0])] {
        sam.command(Command::KnockListing(id)).await;
        let asked = move |n: &Node| n.requests.len() == count;
        assert!(
            wait_first(&mut [&mut kenji, &mut sam], s(180), asked).await,
            "no request: {:?}",
            sam.errors
        );
        let last = kenji.requests.iter().map(|r| r.room);
        let listed = (kenji.rooms.iter())
            .find(|r| r.settings.listed == Some(id))
            .map(|r| r.room)
            .unwrap();
        assert!(last.into_iter().any(|room| room == listed));
    }
    kenji.quit().await;
    sam.quit().await;
}

// A moderated room under a flood.

/// The entry `n` of a flood, of a free identity, signed `at`.
fn noise(n: u16, at: Timestamp) -> (Identity, SignedListing) {
    let mut seed = [0u8; 32];
    seed[..2].copy_from_slice(&n.to_le_bytes());
    seed[2] = 1;
    let owner = Identity::from_secret_bytes(&seed);
    let salt = [1; 32];
    let listing = Listing {
        id: ListingId::derive(&owner.public(), &salt),
        salt,
        kind: ListingKind::Listed,
        name: RoomName::parse("#noise").unwrap(),
        topic: Topic::parse("noise").unwrap(),
        owner: owner.public(),
        owner_nick: Nick::parse("orin").unwrap(),
        moderators: Vec::new(),
        signed_at: at,
        work: Work::from_bytes(&[0; pow::WORK_BYTES]),
    };
    let signed = SignedListing::solve_and_sign(&owner, listing);
    (owner, signed)
}

fn noise_beacon(by: &Identity, listing: &SignedListing, at: Timestamp) -> SignedBeacon {
    let beacon = Beacon {
        id: listing.listing.id,
        by: by.public(),
        at,
        address: OnionKey::from_bytes(&by.public().to_bytes()).unwrap(),
        contact_key: XWingPublic([5; XWING_PUBLIC_LEN]),
        present: None,
    };
    SignedBeacon::sign(by, beacon)
}

async fn send(stream: &mut tokio::io::DuplexStream, body: &PublicBody) {
    let frame = akiba_proto::public::encode_body(body).unwrap();
    akiba_core::framing::write_frame(stream, &frame)
        .await
        .unwrap();
}

/// A full book of entries newer than any held, each with its beacon, sent to
/// `node` on a stranger's directory link; then one more, newer still, waited
/// for. Returns the link.
async fn flood(net: &MemNetwork, node: &mut Node, at: Timestamp) -> tokio::io::DuplexStream {
    let transport = net.transport();
    let mut stream = transport
        .connect_once(&node.public, IsolationToken::fresh(), s(30))
        .await
        .unwrap();
    let opening = akiba_proto::public::encode_opening(Purpose::Directory);
    akiba_core::framing::write_frame(&mut stream, &opening)
        .await
        .unwrap();
    let (listings, beacons): (Vec<_>, Vec<_>) = (1..=MAX_ENTRIES as u16)
        .map(|n| {
            let (owner, listing) = noise(n, at);
            let beacon = noise_beacon(&owner, &listing, at);
            (listing, beacon)
        })
        .unzip();
    for chunk in listings.chunks(7) {
        send(&mut stream, &PublicBody::Listings(chunk.to_vec())).await;
    }
    tokio::time::sleep(s(11)).await;
    for chunk in beacons.chunks(11) {
        send(&mut stream, &PublicBody::Beacons(chunk.to_vec())).await;
    }
    let full = |n: &Node| {
        let noise = n.directory.iter().filter(|e| e.online);
        noise.count() >= MAX_ENTRIES - 1
    };
    assert!(wait_all(&mut [node], s(30), full).await, "no flood");
    let (_, late) = noise(MAX_ENTRIES as u16 + 1, at);
    let id = late.listing.id;
    send(&mut stream, &PublicBody::Listings(vec![late])).await;
    let held = move |n: &Node| n.directory.iter().any(|e| e.listing.id == id);
    assert!(wait_all(&mut [node], s(30), held).await, "no late entry");
    stream
}

#[tokio::test(start_paused = true)]
async fn a_moderated_room_stays_through_a_flood_and_is_still_announced() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut sam = Node::start(net.transport(), "sam", clock.clone()).await;
    tea_with_lina(&mut kenji, &mut lina, &mut sam).await;
    kenji.quit().await;
    sam.quit().await;
    tokio::time::sleep(s(1)).await;

    let _stream = flood(&net, &mut lina, clock.wall()).await;
    assert!(lina.entry("#tea").is_some(), "the moderated room left");
    // Past the beacons of the owner and of the flood: lina's alone keep it
    // online.
    tokio::time::sleep(PRESENCE_TIMEOUT + s(60)).await;
    let lina_me = lina.me;
    let announced = move |n: &Node| {
        n.entry("#tea")
            .is_some_and(|e| e.online && e.announcers.iter().any(|b| b.by == lina_me))
    };
    assert!(wait_all(&mut [&mut lina], s(120), announced).await);
    lina.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_room_no_longer_moderated_is_an_entry_as_any_other() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let mut sam = Node::start(net.transport(), "sam", clock.clone()).await;
    let room = tea_with_lina(&mut kenji, &mut lina, &mut sam).await;
    sam.quit().await;
    let op = RoomOp::Deop(lina.me);
    kenji.command(Command::ChangeRoom { room, op }).await;
    let lina_me = lina.me;
    let member = move |n: &Node| {
        n.room_in().is_some_and(|r| r.my_role == Some(Role::Member))
            && n.entry("#tea")
                .is_some_and(|e| !e.listing.moderators.contains(&lina_me))
    };
    assert!(
        wait_all(&mut [&mut lina], s(300), member).await,
        "still a moderator"
    );
    tokio::time::sleep(s(5)).await;

    let _stream = flood(&net, &mut lina, clock.wall()).await;
    assert!(lina.entry("#tea").is_none(), "still held as its own");
    kenji.quit().await;
    lina.quit().await;
}
