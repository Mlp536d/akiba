//! The mesh of a private room in whole runtimes, over the in-memory network:
//! six neighbours per member, relays, busy members. Tokio's clock is paused.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use akiba_core::contacts::OnionKeys;
use akiba_core::events::{
    Command, Event, ExchangeId, ExchangeOutcome, MessageView, PhraseText, RoomView, Target,
};
use akiba_core::framing::{read_frame, write_frame};
use akiba_core::mesh::{AUTHOR_LIMIT, ROTATE_PERIOD};
use akiba_core::room_link::{RoomClientAuth, RoomLink};
use akiba_core::rooms::{RoomBook, RoomKeys, RoomKind, RoomStatus};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::Clock;
use akiba_mls::room::RoomGroup;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::SignedMessage;
use akiba_proto::message::{Body, Lifetime, MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::room::{Role, RoomName, RoomOp, mute_until};
use akiba_proto::room_link::RoomBody;
use akiba_proto::session::RoomInviteId;
use akiba_proto::wire;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::store::EncryptedStore;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{ClientAuthSecret, ConnectError, IsolationToken, OnionAddress, Transport};
use tempfile::TempDir;
use tokio::io::DuplexStream;
use tokio::time::Instant;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "correct horse battery";
const START: u64 = 1_800_000_000_000;

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn nick(name: &str) -> Nick {
    Nick::parse(name).unwrap()
}

fn text(body: &Body) -> &str {
    match body {
        Body::Text(t) => t,
        _ => "",
    }
}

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

/// A profile and its place on the network, closed.
struct Home<T = MemTransport, C = TokioClock> {
    dir: TempDir,
    transport: T,
    me: PublicIdentity,
    clock: C,
}

impl Home {
    fn new(net: &MemNetwork, name: &str, clock: TokioClock) -> Home {
        Home::with(net.transport(), name, clock)
    }
}

impl<T: Transport + Clone, C: Clock + Clone + Send + 'static> Home<T, C> {
    fn with(transport: T, name: &str, clock: C) -> Home<T, C> {
        // Made with its proof of work, as by `Runtime::create_profile`, in
        // milliseconds.
        akiba_proto::pow::fast_profile_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let (store, profile) = Profile::create(dir.path(), nick(name), PASSWORD, FAST).unwrap();
        let work = akiba_proto::pow::ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work).unwrap();
        OnionKeys::load_or_create(&store).unwrap();
        Home {
            dir,
            transport,
            me: profile.identity.public(),
            clock,
        }
    }

    fn store(&self) -> EncryptedStore {
        Profile::unlock(self.dir.path(), PASSWORD).unwrap().0
    }

    fn start(self) -> Node<T, C> {
        let profile = Runtime::open(self.dir.path(), PASSWORD).unwrap();
        let handle = profile
            .start_with(self.transport.clone(), self.clock.clone(), FAST)
            .unwrap();
        Node {
            home: self,
            handle,
            seen: Vec::new(),
            rooms: Vec::new(),
        }
    }
}

/// A running runtime.
struct Node<T = MemTransport, C = TokioClock> {
    home: Home<T, C>,
    handle: RuntimeHandle,
    /// Events received and not waited for yet.
    seen: Vec<Event>,
    /// The last list of rooms received.
    rooms: Vec<RoomView>,
}

impl<T: Transport + Clone, C: Clock + Clone + Send + 'static> Node<T, C> {
    fn me(&self) -> PublicIdentity {
        self.home.me
    }

    async fn send(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    /// The first event `pick` accepts, already received or to come; the others
    /// are kept.
    async fn wait<R>(&mut self, what: &str, mut pick: impl FnMut(&Event) -> Option<R>) -> R {
        if let Some((i, found)) =
            (self.seen.iter().enumerate()).find_map(|(i, e)| Some((i, pick(e)?)))
        {
            self.seen.remove(i);
            return found;
        }
        let next = async {
            loop {
                let event = self.handle.events.recv().await.expect("runtime stopped");
                if let Event::Rooms(list) = &event {
                    self.rooms = list.clone();
                }
                match pick(&event) {
                    Some(found) => return found,
                    None => self.seen.push(event),
                }
            }
        };
        match tokio::time::timeout(s(3600), next).await {
            Ok(found) => found,
            Err(_) => {
                let rooms = self.seen.iter().rev().find_map(|e| match e {
                    Event::Rooms(list) => Some(list.clone()),
                    _ => None,
                });
                let kinds: Vec<String> = self
                    .seen
                    .iter()
                    .map(|e| format!("{e:?}").chars().take(40).collect())
                    .collect();
                panic!("no event: {what}; last rooms: {rooms:?}; seen: {kinds:?}")
            }
        }
    }

    /// Lets time pass, then the events `pick` accepts among those seen.
    async fn within<R>(
        &mut self,
        time: Duration,
        mut pick: impl FnMut(&Event) -> Option<R>,
    ) -> Vec<R> {
        tokio::time::sleep(time).await;
        while let Ok(event) = self.handle.events.try_recv() {
            if let Event::Rooms(list) = &event {
                self.rooms = list.clone();
            }
            self.seen.push(event);
        }
        self.seen.iter().filter_map(&mut pick).collect()
    }

    /// `room` as it is now, or once it is as `wanted` says.
    async fn room(
        &mut self,
        room: RoomId,
        what: &str,
        wanted: impl Fn(&RoomView) -> bool,
    ) -> RoomView {
        // Older than the last list: only new ones tell.
        self.seen.retain(|e| !matches!(e, Event::Rooms(_)));
        if let Some(view) = self.rooms.iter().find(|r| r.room == room && wanted(r)) {
            return view.clone();
        }
        self.wait(what, |e| match e {
            Event::Rooms(list) => list.iter().find(|r| r.room == room && wanted(r)).cloned(),
            _ => None,
        })
        .await
    }

    /// In `room` with `others` linked to this member.
    async fn linked(&mut self, room: RoomId, others: &[PublicIdentity]) -> RoomView {
        self.room(room, "members linked", |r| {
            r.status == RoomStatus::Active
                && others
                    .iter()
                    .all(|o| r.members.iter().any(|m| m.identity == *o && m.online))
        })
        .await
    }

    async fn create_room(&mut self, name: &str) -> RoomId {
        let name = RoomName::parse(name).unwrap();
        self.send(Command::CreateRoom {
            name: name.clone(),
            kind: RoomKind::Unlisted,
        })
        .await;
        let view = self
            .wait("room created", |e| match e {
                Event::Rooms(list) => list.iter().find(|r| r.name == name).cloned(),
                _ => None,
            })
            .await;
        assert_eq!(view.my_role, Some(Role::Owner));
        assert_eq!(view.members.len(), 1);
        view.room
    }

    async fn invited(&mut self) -> (RoomInviteId, PublicIdentity, RoomName, u16) {
        self.wait("invitation", |e| match e {
            Event::RoomInvited {
                id,
                from,
                name,
                members,
            } => Some((*id, *from, name.clone(), *members)),
            _ => None,
        })
        .await
    }

    async fn say_in(&mut self, room: RoomId, mode: MessageMode, words: &str) -> MessageKey {
        self.send(Command::Send {
            to: Target::Room(room),
            mode,
            body: Body::Text(words.into()),
        })
        .await;
        let view = self.message_in(room, words).await;
        assert_eq!(view.author, self.me());
        assert_eq!(view.mode, mode);
        view.key
    }

    async fn message_in(&mut self, room: RoomId, words: &str) -> MessageView {
        self.wait(words, |e| match e {
            Event::Message(view) => {
                (view.room == room && text(&view.body) == words).then(|| view.clone())
            }
            _ => None,
        })
        .await
    }

    async fn code(&mut self) -> (ExchangeId, Option<RoomName>) {
        self.wait("code", |e| match e {
            Event::ExchangeCode { id, room, .. } => Some((*id, room.clone())),
            _ => None,
        })
        .await
    }

    async fn added(&mut self) {
        self.wait("contact added", |e| match e {
            Event::ExchangeEnded {
                outcome: ExchangeOutcome::Added(_),
                ..
            } => Some(()),
            _ => None,
        })
        .await;
    }

    /// Quits and waits until the profile is closed.
    async fn quit(mut self) -> Home<T, C> {
        self.send(Command::Quit).await;
        while self.handle.events.recv().await.is_some() {}
        self.home
    }
}

fn copy(phrase: &PhraseText) -> PhraseText {
    PhraseText::from(phrase.as_str().to_owned())
}

/// `issuer` gives a phrase, `joiner` types it, both confirm.
async fn exchange(issuer: &mut Node, joiner: &mut Node) {
    issuer.send(Command::CreatePhrase { room: None }).await;
    let phrase = issuer
        .wait("phrase", |e| match e {
            Event::PhraseCreated { phrase, .. } => Some(copy(phrase)),
            _ => None,
        })
        .await;
    joiner.send(Command::JoinWithPhrase(phrase)).await;
    let (issuer_id, shown) = issuer.code().await;
    let (joiner_id, seen) = joiner.code().await;
    assert_eq!(shown, seen);
    issuer.send(Command::ConfirmCode(issuer_id)).await;
    joiner.send(Command::ConfirmCode(joiner_id)).await;
    issuer.added().await;
    joiner.added().await;
}

/// kenji, then each name, contacts of kenji only.
async fn people(names: &[&str]) -> (MemNetwork, Vec<Node>) {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut nodes = vec![Home::new(&net, "kenji", clock.clone()).start()];
    for name in names {
        let mut node = Home::new(&net, name, clock.clone()).start();
        exchange(&mut nodes[0], &mut node).await;
        nodes.push(node);
    }
    (net, nodes)
}

const NAMES: [&str; 11] = [
    "lina", "noor", "sam", "yuki", "orin", "mika", "tao", "rin", "ash", "juno", "pia",
];

fn in_room(view: &RoomView, count: usize) -> bool {
    view.status == RoomStatus::Active && view.members.len() == count
}

/// kenji invites the guest at `nodes[guest]`, who comes in; every member
/// before it sees it in.
async fn enter(nodes: &mut [Node], guest: usize, room: RoomId) {
    let who = nodes[guest].me();
    nodes[0].send(Command::Invite { room, who }).await;
    let (id, from, ..) = nodes[guest].invited().await;
    assert_eq!(from, nodes[0].me());
    let accept = Command::AnswerInvite { id, accept: true };
    nodes[guest].send(accept).await;
    for node in &mut nodes[..=guest] {
        node.room(room, "the guest in", |r| in_room(r, guest + 1))
            .await;
    }
}

/// kenji's `#den` with everyone named in it, each one in before the next is
/// invited. Members are not all linked to each other past seven.
async fn room_of(names: &[&str]) -> (MemNetwork, Vec<Node>, RoomId) {
    room_with(names, names.len() + 1).await
}

/// kenji and each name, contacts; `inside` of them in kenji's `#den`.
async fn room_with(names: &[&str], inside: usize) -> (MemNetwork, Vec<Node>, RoomId) {
    let (net, mut nodes) = people(names).await;
    let room = nodes[0].create_room("#den").await;
    for guest in 1..inside {
        enter(&mut nodes, guest, room).await;
    }
    (net, nodes, room)
}

/// The members `node` is linked to in `room` now.
async fn linked_to(node: &mut Node, room: RoomId) -> Vec<PublicIdentity> {
    node.within(Duration::ZERO, |_| None::<()>).await;
    let me = node.me();
    let view = node.rooms.iter().find(|r| r.room == room);
    view.map_or_else(Vec::new, |v| {
        let online = v.members.iter().filter(|m| m.online && m.identity != me);
        online.map(|m| m.identity).collect()
    })
}

async fn links_of(node: &mut Node, room: RoomId) -> usize {
    linked_to(node, room).await.len()
}

/// `nodes[from]` writes `words`: every other member reads it once, `within`
/// it was sent.
async fn talk_and_wait(
    nodes: &mut [Node],
    from: usize,
    room: RoomId,
    words: &str,
    within: Duration,
) {
    let mode = MessageMode::Ephemeral(Lifetime::DEFAULT);
    nodes[from].say_in(room, mode, words).await;
    let deadline = Instant::now() + within;
    for (i, node) in nodes.iter_mut().enumerate().filter(|(i, _)| *i != from) {
        let got = tokio::time::timeout_at(deadline, node.message_in(room, words)).await;
        assert!(got.is_ok(), "member {i} did not read {words:?} in time");
    }
    for (i, node) in nodes.iter_mut().enumerate() {
        let again = node
            .within(s(1), |e| match e {
                Event::Message(view) => {
                    (view.room == room && text(&view.body) == words).then_some(())
                }
                _ => None,
            })
            .await;
        assert!(again.is_empty(), "member {i} read {words:?} twice");
    }
}

/// Every member's links, by its position.
async fn all_links(nodes: &mut [Node], room: RoomId) -> Vec<usize> {
    let mut links = Vec::new();
    for node in nodes {
        links.push(links_of(node, room).await);
    }
    links
}

#[tokio::test(start_paused = true)]
async fn twelve_members_each_keep_six_to_twelve_links() {
    let (_net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    let links = all_links(&mut nodes, room).await;
    assert!(
        links.iter().all(|l| (6..=12).contains(l)),
        "links: {links:?}"
    );
    assert!(
        links.iter().any(|l| *l < 11),
        "everyone links to everyone: {links:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_message_reaches_all_twelve_through_relays() {
    let (_net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    let links = all_links(&mut nodes, room).await;
    // Someone not linked to everyone writes: relays take it the rest of the way.
    let author = (0..nodes.len()).min_by_key(|i| links[*i]).unwrap();
    assert!(links[author] < 11, "everyone links to everyone: {links:?}");
    talk_and_wait(&mut nodes, author, room, "through the mesh", s(30)).await;
    talk_and_wait(&mut nodes, 0, room, "from the owner", s(30)).await;
}

#[tokio::test(start_paused = true)]
async fn seven_members_are_all_linked_and_the_eighth_loses_nothing() {
    let (_net, mut nodes, room) = room_with(&NAMES[..7], 7).await;
    let eighth = nodes.pop().unwrap();
    tokio::time::sleep(s(60)).await;
    let links = all_links(&mut nodes, room).await;
    assert_eq!(links, vec![6; 7], "seven members are all linked");
    nodes.push(eighth);
    enter(&mut nodes, 7, room).await;
    tokio::time::sleep(s(60)).await;
    let links = all_links(&mut nodes, room).await;
    assert_eq!(links[7], 6, "the eighth calls six: {links:?}");
    assert!(
        links[..7].contains(&6),
        "one of the seven is not linked to the eighth: {links:?}"
    );
    // Messages go on through a rotation of the links.
    for round in 0..10 {
        let from = round % nodes.len();
        talk_and_wait(&mut nodes, from, room, &format!("round {round}"), s(30)).await;
        tokio::time::sleep(s(120)).await;
    }
    let links = all_links(&mut nodes, room).await;
    assert!(links.iter().all(|l| *l >= 6), "links: {links:?}");
}

/// A member nobody runs, brought into `room` in the closed profile at `home`:
/// the test speaks for it.
fn forge_member(home: &Home, room: RoomId, name: &str) -> (Identity, RoomKeys) {
    let (store, profile) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let mut book = RoomBook::load(&store).unwrap();
    let den = book.get_mut(&room).unwrap();
    let id = Identity::generate();
    let keys = RoomKeys::generate();
    let (_, key_package) = RoomGroup::start_join(&id, keys.card(nick(name)), room).unwrap();
    let now = home.clock.wall();
    let op = RoomOp::Add {
        who: id.public(),
        at: now,
        by_phrase: false,
    };
    let own = den
        .group
        .commit_op(&profile.identity, op, Some(&key_package));
    den.stage(&profile.identity, own.unwrap());
    den.merge_own(now).unwrap();
    store.update(|txn| RoomBook::save(txn, den, now)).unwrap();
    (id, keys)
}

/// The address of the service `home` runs for `room`.
fn room_service(home: &Home, room: RoomId) -> OnionAddress {
    let book = RoomBook::load(&home.store()).unwrap();
    book.get(&room).unwrap().keys.service.address()
}

/// `me` links to `called` at `address`, proven both ways.
async fn link_as(
    net: &MemNetwork,
    me: &Identity,
    keys: &RoomKeys,
    called: PublicIdentity,
    address: OnionAddress,
) -> (DuplexStream, RoomLink) {
    let transport = net.transport();
    transport
        .set_client_key(&address, Some(&keys.client))
        .unwrap();
    let attempt = transport.connect_once(&address, IsolationToken::fresh(), s(20));
    let mut stream = attempt.await.unwrap();
    let (mut auth, hello) = RoomClientAuth::new(me, called, address).unwrap();
    write_frame(&mut stream, &hello).await.unwrap();
    let offer = read_frame(&mut stream).await.unwrap();
    let proof = auth.on_frame(me, &offer).unwrap().send.unwrap();
    write_frame(&mut stream, &proof).await.unwrap();
    let theirs = read_frame(&mut stream).await.unwrap();
    let link = auth.on_frame(me, &theirs).unwrap().link.unwrap();
    (stream, link)
}

/// `me` links to `called` at `address`, then reads whatever comes until the
/// task is aborted, counting the messages.
async fn hold_link(
    net: &MemNetwork,
    me: &Identity,
    keys: &RoomKeys,
    called: PublicIdentity,
    address: OnionAddress,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
    let (mut stream, mut link) = link_as(net, me, keys, called, address).await;
    let lives = Arc::new(AtomicUsize::new(0));
    let counted = lives.clone();
    let task = tokio::spawn(async move {
        while let Ok(frame) = read_frame(&mut stream).await {
            if let Ok(Some(RoomBody::Live { .. })) = link.open(&frame) {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    (task, lives)
}

#[tokio::test(start_paused = true)]
async fn a_full_member_answers_busy_and_the_caller_finds_another() {
    let (net, mut nodes) = people(&NAMES[..2]).await;
    let room = nodes[0].create_room("#den").await;
    enter(&mut nodes, 1, room).await;
    enter(&mut nodes, 2, room).await;
    let [kenji, lina, noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let (lina, noor) = (lina.quit().await, noor.quit().await);
    let home = kenji.quit().await;
    let address = room_service(&home, room);
    let forged: Vec<(Identity, RoomKeys)> = (0..12)
        .map(|i| forge_member(&home, room, &format!("ghost{i}")))
        .collect();
    let called = home.me;
    let mut kenji = home.start();
    kenji.room(room, "ghosts in", |r| in_room(r, 15)).await;
    tokio::time::sleep(s(5)).await;
    let mut held = Vec::new();
    for (id, keys) in &forged {
        held.push(hold_link(&net, id, keys, called, address).await.0);
    }
    tokio::time::sleep(s(1)).await;
    assert_eq!(links_of(&mut kenji, room).await, 12, "kenji full");

    // lina and noor call kenji, who has all the links it takes: they link to
    // each other, and do not call kenji again at once.
    let (mut lina, mut noor) = (lina.start(), noor.start());
    lina.linked(room, &[noor.me()]).await;
    noor.linked(room, &[lina.me()]).await;
    tokio::time::sleep(s(5)).await;
    let calls = net.attempts(&address).len();
    let links = linked_to(&mut kenji, room).await;
    assert!(!links.contains(&lina.me()) && !links.contains(&noor.me()));
    assert_eq!(links.len(), 12);
    tokio::time::sleep(s(100)).await;
    assert_eq!(net.attempts(&address).len(), calls, "called again at once");
    assert!(!linked_to(&mut lina, room).await.contains(&kenji.me()));

    // Two links free: once their pause is over, both come in.
    for task in held.drain(..2) {
        task.abort();
    }
    lina.linked(room, &[kenji.me(), noor.me()]).await;
    noor.linked(room, &[kenji.me(), lina.me()]).await;
    drop(held);
}

fn without(view: &RoomView, who: PublicIdentity) -> bool {
    view.members.iter().all(|m| m.identity != who)
}

#[tokio::test(start_paused = true)]
async fn back_after_a_day_with_old_neighbours_away_finds_new_ones() {
    let (_net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    let links = all_links(&mut nodes, room).await;
    let back = (1..nodes.len()).min_by_key(|i| links[*i]).unwrap();
    let old = linked_to(&mut nodes[back], room).await;
    assert!(old.len() < 11, "everyone links to everyone: {links:?}");
    // Its neighbours go, then it does.
    let returning = nodes.remove(back);
    let (mut away, mut online) = (Vec::new(), Vec::new());
    for node in nodes {
        if old.contains(&node.me()) {
            away.push(node.quit().await);
        } else {
            online.push(node);
        }
    }
    let returning = returning.quit().await;
    online[0]
        .say_in(room, MessageMode::Permanent, "while away")
        .await;
    tokio::time::advance(s(23 * 3600)).await;
    tokio::time::sleep(s(5)).await;
    online[0]
        .say_in(
            room,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "an hour before",
        )
        .await;
    tokio::time::advance(s(3600)).await;
    tokio::time::sleep(s(5)).await;

    // A day later, back with them away: it links to every member online, and
    // reads what was written meanwhile.
    let mut returning = returning.start();
    let others: Vec<PublicIdentity> = online.iter().map(Node::me).collect();
    let found = tokio::time::timeout(s(180), returning.linked(room, &others)).await;
    assert!(
        found.is_ok(),
        "{} members online not all found",
        others.len()
    );
    let read = tokio::time::timeout(s(120), async {
        returning.message_in(room, "while away").await;
        returning.message_in(room, "an hour before").await;
    });
    assert!(read.await.is_ok(), "not caught up");
    drop((online, away));
}

#[tokio::test(start_paused = true)]
async fn a_former_member_is_never_called_nor_relayed_to() {
    let (net, mut nodes, room) = room_of(&NAMES[..7]).await;
    let mika = nodes.pop().unwrap();
    let me_mika = mika.me();
    let home = mika.quit().await;
    let address = room_service(&home, room);
    let kick = RoomOp::Kick(me_mika);
    nodes[0].send(Command::ChangeRoom { room, op: kick }).await;
    for node in &mut nodes {
        node.room(room, "mika kicked", |r| without(r, me_mika))
            .await;
    }
    let calls = net.attempts(&address).len();
    // mika, gone, still reaches kenji's service for a while: nothing written
    // after comes to it.
    let (store, profile) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let book = RoomBook::load(&store).unwrap();
    let mine = book.get(&room).unwrap();
    let kenji = nodes[0].me();
    let (_, at) = (mine.addresses().into_iter())
        .find(|(who, _)| *who == kenji)
        .unwrap();
    let (task, lives) = hold_link(&net, &profile.identity, &mine.keys, kenji, at).await;
    for round in 0..8 {
        let from = round % nodes.len();
        talk_and_wait(&mut nodes, from, room, &format!("after {round}"), s(30)).await;
        tokio::time::sleep(s(4 * 60)).await;
    }
    assert_eq!(
        lives.load(Ordering::SeqCst),
        0,
        "relayed to a former member"
    );
    assert_eq!(
        net.attempts(&address).len(),
        calls,
        "a former member called"
    );
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn an_outsider_never_sees_the_room() {
    let (_net, mut nodes, room) = room_of(&NAMES).await;
    // yuki is in: make a second room without yuki.
    let secret = nodes[0].create_room("#attic").await;
    enter(&mut nodes, 1, secret).await;
    nodes[0]
        .say_in(secret, MessageMode::Permanent, "attic-only")
        .await;
    nodes[1].message_in(secret, "attic-only").await;

    let yuki = &mut nodes[4];
    let leaks = yuki
        .within(s(120), |e| match e {
            Event::Rooms(list) => list.iter().any(|r| r.room == secret).then_some("rooms"),
            Event::RoomInvited { .. } => Some("invited"),
            Event::Message(view) if view.room == secret => Some("message"),
            _ => None,
        })
        .await;
    assert!(leaks.is_empty(), "yuki saw {leaks:?}");
    let den = yuki.room(room, "den", |_| true).await;
    assert_eq!(den.members.len(), 12);

    // kenji away, the attic's service is gone; kenji back, a key that is no
    // member's is refused.
    let home = nodes.remove(0).quit().await;
    // Its tasks, stopped, go at the next turn of the scheduler.
    tokio::time::sleep(s(1)).await;
    let address = room_service(&home, secret);
    let yuki = &nodes[3];
    let refused = yuki
        .home
        .transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await;
    assert!(
        matches!(refused, Err(ConnectError::NotFound)),
        "service still up: {:?}",
        refused.map(|_| ())
    );
    let kenji = home.start();
    tokio::time::sleep(s(5)).await;
    let key = ClientAuthSecret::generate();
    yuki.home
        .transport
        .set_client_key(&address, Some(&key))
        .unwrap();
    let refused = yuki
        .home
        .transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await;
    assert!(matches!(refused, Err(ConnectError::AuthRequired)));
    drop(kenji);
}

// Catch-up, history and commits across the mesh (task 8).

/// Whether `node` reads `words` in `room` within `time`.
async fn reads_within(node: &mut Node, room: RoomId, words: &str, time: Duration) -> bool {
    tokio::time::timeout(time, node.message_in(room, words))
        .await
        .is_ok()
}

/// Whether `node` has read `words` in `room` once `time` has passed.
async fn has_read(node: &mut Node, room: RoomId, words: &str, time: Duration) -> bool {
    let read = node
        .within(time, |e| match e {
            Event::Message(view) => (view.room == room && text(&view.body) == words).then_some(()),
            _ => None,
        })
        .await;
    !read.is_empty()
}

/// Every pair of one transport in `a` and one in `b` set apart, or back.
fn set_groups_apart(net: &MemNetwork, a: &[MemTransport], b: &[MemTransport], apart: bool) {
    for x in a {
        for y in b {
            net.set_apart(x, y, apart);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_absent_member_catches_up_from_neighbours_never_linked_to_the_author() {
    let (net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    // sam goes away; lina writes, and the two never reach each other again.
    let sam = nodes.remove(3).quit().await;
    net.set_apart(&sam.transport, &nodes[1].home.transport, true);
    let lina = nodes[1].me();
    nodes[1]
        .say_in(
            room,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "too old for sam",
        )
        .await;
    tokio::time::advance(s(13 * 3600)).await;
    tokio::time::sleep(s(5)).await;
    nodes[1]
        .say_in(room, MessageMode::Permanent, "kept for sam")
        .await;
    nodes[1]
        .say_in(
            room,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "still fresh for sam",
        )
        .await;
    tokio::time::sleep(s(60)).await;
    tokio::time::advance(s(3600)).await;
    tokio::time::sleep(s(5)).await;

    let mut sam = sam.start();
    assert!(
        reads_within(&mut sam, room, "kept for sam", s(300)).await,
        "permanent message not caught up"
    );
    assert!(
        reads_within(&mut sam, room, "still fresh for sam", s(60)).await,
        "ephemeral message of less than 12 h not caught up"
    );
    let links = linked_to(&mut sam, room).await;
    assert!(
        !links.is_empty() && !links.contains(&lina),
        "links: {links:?}"
    );
    assert!(
        !has_read(&mut sam, room, "too old for sam", s(300)).await,
        "an ephemeral message of more than 12 h came back"
    );
    drop(nodes);
}

#[tokio::test(start_paused = true)]
async fn history_for_a_newcomer_comes_through_the_mesh_and_only_if_allowed() {
    let (net, mut nodes, room) = room_with(&NAMES, 10).await;
    // lina writes before ash and pia come in, and never reaches either.
    for late in 10..12 {
        net.set_apart(&nodes[1].home.transport, &nodes[late].home.transport, true);
    }
    let lina = nodes[1].me();
    nodes[1]
        .say_in(room, MessageMode::Permanent, "written before them")
        .await;
    nodes[1]
        .say_in(
            room,
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "said before them",
        )
        .await;
    tokio::time::sleep(s(60)).await;
    // ash comes in without the history, pia with it.
    enter(&mut nodes, 10, room).await;
    let history = RoomOp::History(true);
    nodes[0]
        .send(Command::ChangeRoom { room, op: history })
        .await;
    for node in &mut nodes[..11] {
        node.room(room, "history on", |r| r.settings.history).await;
    }
    enter(&mut nodes, 11, room).await;

    assert!(
        reads_within(&mut nodes[11], room, "written before them", s(600)).await,
        "pia has no history"
    );
    for late in &mut nodes[10..12] {
        let links = linked_to(late, room).await;
        assert!(
            !links.is_empty() && !links.contains(&lina),
            "links: {links:?}"
        );
        assert!(
            !has_read(late, room, "said before them", Duration::ZERO).await,
            "an ephemeral message as history"
        );
    }
    assert!(
        !has_read(&mut nodes[10], room, "written before them", s(600)).await,
        "ash came in without the history and read it"
    );
    assert!(!has_read(&mut nodes[11], room, "said before them", Duration::ZERO).await);
}

#[tokio::test(start_paused = true)]
async fn a_kick_reaches_every_member_and_the_kicked_one_only_learns_it() {
    let (net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    // tao is back, and never reaches kenji again: the kick comes through others.
    let tao = nodes.remove(8).quit().await;
    net.set_apart(&tao.transport, &nodes[0].home.transport, true);
    let mut tao = tao.start();
    tokio::time::sleep(s(120)).await;
    let (me_kenji, me_tao) = (nodes[0].me(), tao.me());
    let links = linked_to(&mut tao, room).await;
    assert!(
        !links.is_empty() && !links.contains(&me_kenji),
        "links: {links:?}"
    );

    nodes[0]
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(me_tao),
        })
        .await;
    for node in &mut nodes {
        let kicked = node.room(room, "tao kicked", |r| without(r, me_tao));
        assert!(tokio::time::timeout(s(120), kicked).await.is_ok());
    }
    let removed = RoomStatus::Removed {
        by: Some(me_kenji),
        banned: false,
    };
    let told = tao.room(room, "told", |r| r.status == removed);
    assert!(
        tokio::time::timeout(s(120), told).await.is_ok(),
        "tao not told"
    );

    // Nothing written after reaches tao.
    let mode = MessageMode::Permanent;
    nodes[0].say_in(room, mode, "after tao").await;
    let neighbour = (1..nodes.len())
        .find(|i| links.contains(&nodes[*i].me()))
        .unwrap();
    nodes[neighbour].say_in(room, mode, "tao gone").await;
    for words in ["after tao", "tao gone"] {
        assert!(reads_within(&mut nodes[2], room, words, s(30)).await || neighbour == 2);
    }
    assert!(!has_read(&mut tao, room, "after tao", s(600)).await);
    assert!(!has_read(&mut tao, room, "tao gone", Duration::ZERO).await);
}

#[tokio::test(start_paused = true)]
async fn two_full_groups_of_six_become_one_room_after_a_few_rotations() {
    let (net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    // The last six go, and come back unable to reach the first six.
    let mut homes = Vec::new();
    for node in nodes.split_off(6) {
        homes.push(node.quit().await);
    }
    let first: Vec<MemTransport> = nodes.iter().map(|n| n.home.transport.clone()).collect();
    let second: Vec<MemTransport> = homes.iter().map(|h| h.transport.clone()).collect();
    set_groups_apart(&net, &first, &second, true);
    let mut others: Vec<Node> = homes.into_iter().map(Home::start).collect();
    tokio::time::sleep(s(180)).await;
    let (a, b): (Vec<PublicIdentity>, Vec<PublicIdentity>) = (
        nodes.iter().map(Node::me).collect(),
        others.iter().map(Node::me).collect(),
    );
    for (group, mine) in [(&mut nodes, &a), (&mut others, &b)] {
        for node in group.iter_mut() {
            let links = linked_to(node, room).await;
            assert_eq!(links.len(), 5, "a group of six is all linked: {links:?}");
            assert!(links.iter().all(|l| mine.contains(l)), "across the cut");
        }
    }
    let mode = MessageMode::Permanent;
    nodes[0].say_in(room, mode, "from the first six").await;
    others[0].say_in(room, mode, "from the second six").await;
    tokio::time::sleep(s(60)).await;
    for node in &mut others {
        assert!(!has_read(node, room, "from the first six", Duration::ZERO).await);
    }

    // Back together: within a few rotations, each group reads the other.
    set_groups_apart(&net, &first, &second, false);
    let deadline = Instant::now() + 4 * ROTATE_PERIOD;
    for (i, node) in others.iter_mut().enumerate() {
        let read = node.message_in(room, "from the first six");
        let read = tokio::time::timeout_at(deadline, read).await;
        assert!(read.is_ok(), "member {i} of the second six apart");
    }
    for (i, node) in nodes.iter_mut().enumerate() {
        let read = node.message_in(room, "from the second six");
        let read = tokio::time::timeout_at(deadline, read).await;
        assert!(read.is_ok(), "member {i} of the first six apart");
    }
    nodes.extend(others);
    talk_and_wait(&mut nodes, 0, room, "one room again", s(30)).await;
    talk_and_wait(&mut nodes, 11, room, "from the other side", s(30)).await;

    // The rotations go on: links change, and each member keeps six or more.
    let mut before = Vec::new();
    for node in &mut nodes {
        before.push(linked_to(node, room).await);
    }
    tokio::time::sleep(2 * ROTATE_PERIOD).await;
    let mut changed = 0;
    for (i, node) in nodes.iter_mut().enumerate() {
        let six = node.room(room, "six links", |r| {
            r.members
                .iter()
                .filter(|m| m.online && m.identity != r.me)
                .count()
                >= 6
        });
        assert!(tokio::time::timeout(s(60), six).await.is_ok(), "member {i}");
        let now = linked_to(node, room).await;
        changed += usize::from(before[i].iter().any(|l| !now.contains(l)));
    }
    assert!(changed > 0, "no link rotated");
}

/// The member closed at `home` writes `count` messages of its own in `room`,
/// sealed for it, to each of `called` straight over raw links, other ones to
/// each: `per_second` on each link, past what its own runtime would send. The
/// last one to the `k`th is `flood {k} {count - 1}`. Whatever comes back is
/// read and dropped.
async fn flood(
    net: &MemNetwork,
    home: &Home,
    room: RoomId,
    called: &[PublicIdentity],
    count: usize,
    per_second: usize,
) -> Vec<tokio::task::JoinHandle<()>> {
    let (store, profile) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let mut book = RoomBook::load(&store).unwrap();
    let den = book.get_mut(&room).unwrap();
    let me = &profile.identity;
    let links = called.len();
    // In turn, so that each one sees the generations of the sender in order.
    let mut sealed: Vec<Vec<RoomBody>> = vec![Vec::new(); links];
    for (i, body) in (0..count * links)
        .map(|i| {
            let body = Body::Text(format!("flood {} {}", i % links, i / links));
            let at = home.clock.wall();
            let message = SignedMessage::sign(
                me,
                room,
                at,
                MessageMode::Ephemeral(Lifetime::DEFAULT),
                body,
            );
            let message = message.unwrap();
            let bytes = den.group.seal(me, &wire::encode(&message)).unwrap();
            RoomBody::Live {
                key: message.key(),
                bytes,
            }
        })
        .enumerate()
    {
        sealed[i % links].push(body);
    }
    let mut tasks = Vec::new();
    let addresses = den.addresses();
    for (k, who) in called.iter().enumerate() {
        let Some((_, address)) = addresses.iter().copied().find(|(w, _)| w == who) else {
            panic!("no address");
        };
        let who = *who;
        let (stream, mut link) = link_as(net, me, &den.keys, who, address).await;
        let (mut reader, mut writer) = tokio::io::split(stream);
        tasks.push(tokio::spawn(async move {
            while read_frame(&mut reader).await.is_ok() {}
        }));
        let bodies = std::mem::take(&mut sealed[k]);
        tasks.push(tokio::spawn(async move {
            for batch in bodies.chunks(per_second) {
                for body in batch {
                    for frame in link.seal(body).unwrap() {
                        if write_frame(&mut writer, &frame).await.is_err() {
                            return;
                        }
                    }
                }
                tokio::time::sleep(s(1)).await;
            }
        }));
    }
    tasks
}

#[tokio::test(start_paused = true)]
async fn a_flooding_member_does_not_delay_the_others() {
    let (net, mut nodes, room) = room_of(&NAMES).await;
    tokio::time::sleep(s(120)).await;
    // orin, past its runtime, writes to two members eight times what an author
    // may on each link, other messages to each, for 10 s: under what a link
    // takes, past what may be relayed.
    let orin = nodes.remove(5).quit().await;
    let to: Vec<PublicIdentity> = nodes[1..3].iter().map(Node::me).collect();
    let per_second = 8 * AUTHOR_LIMIT / 10;
    let count = 10 * per_second;
    let tasks = flood(&net, &orin, room, &to, count, per_second).await;
    tokio::time::sleep(s(2)).await;
    talk_and_wait(&mut nodes, 3, room, "heard over the flood", s(30)).await;
    talk_and_wait(&mut nodes, 1, room, "from one flooded", s(30)).await;
    // Its messages reached the two it called, every one.
    for (k, node) in nodes[1..3].iter_mut().enumerate() {
        let last = format!("flood {k} {}", count - 1);
        assert!(reads_within(node, room, &last, s(30)).await, "{last}");
    }
    for task in tasks {
        task.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn a_mute_and_a_closed_room_reach_the_interface_and_nothing_is_sent() {
    use akiba_core::events::UserError;
    let (_net, mut nodes, room) = room_with(&["lina", "mika"], 3).await;
    let (lina, mika) = (1, 2);
    let mika_id = nodes[mika].me();
    for i in [0, lina, mika] {
        let view = nodes[i].room(room, "in", |r| in_room(r, 3)).await;
        assert!(view.open && view.muted_until.is_none());
    }
    nodes[0].send(Command::Mute { room, who: mika_id }).await;
    let view = nodes[mika]
        .room(room, "muted", |r| r.muted_until.is_some())
        .await;
    let until = view.muted_until.unwrap();
    let mode = MessageMode::Ephemeral(Lifetime::DEFAULT);
    nodes[mika]
        .send(Command::Send {
            to: Target::Room(room),
            mode,
            body: Body::Text("buy now".into()),
        })
        .await;
    let refused = nodes[mika]
        .wait("refused", |e| match e {
            Event::Error(e @ UserError::Muted { .. }) => Some(e.clone()),
            _ => None,
        })
        .await;
    assert_eq!(refused, UserError::Muted { until });
    assert!(!reads_within(&mut nodes[lina], room, "buy now", s(30)).await);

    // Moderator required, then the owner goes: closed for the others.
    let on = Command::ChangeRoom {
        room,
        op: RoomOp::ModeratorRequired(true),
    };
    nodes[0].send(on).await;
    let view = nodes[lina]
        .room(room, "required", |r| r.settings.moderator_required)
        .await;
    assert!(view.open, "the owner is online");
    let kenji = nodes.remove(0);
    kenji.quit().await;
    let lina = lina - 1;
    let view = nodes[lina].room(room, "closed", |r| !r.open).await;
    assert!(!view.open);
    nodes[lina]
        .send(Command::Send {
            to: Target::Room(room),
            mode,
            body: Body::Text("anyone?".into()),
        })
        .await;
    let refused = nodes[lina]
        .wait("refused", |e| match e {
            Event::Error(e @ UserError::RoomClosed) => Some(e.clone()),
            _ => None,
        })
        .await;
    assert_eq!(refused.to_string(), "Closed: no owner or moderator online");
}

#[tokio::test(start_paused = true)]
async fn muting_someone_muted_for_longer_is_said_to_its_author() {
    let (_net, mut nodes, room) = room_with(&["mika"], 2).await;
    let mika = 1;
    let mika_id = nodes[mika].me();
    // Ends a little later than any mute made from now: a clock a bit ahead.
    let ahead = Timestamp(nodes[0].home.clock.wall().0 + 4 * 60_000);
    let until = mute_until(ahead);
    let longer = Command::ChangeRoom {
        room,
        op: RoomOp::Mute {
            who: mika_id,
            until,
        },
    };
    nodes[0].send(longer).await;
    nodes[mika]
        .room(room, "muted", |r| r.muted_until == Some(until))
        .await;
    nodes[0].send(Command::Mute { room, who: mika_id }).await;
    let refused = nodes[0]
        .wait("refused", |e| match e {
            Event::Error(e) => Some(e.clone()),
            _ => None,
        })
        .await;
    assert_eq!(refused.to_string(), "Already muted for longer");
    // Nothing was committed: the mute ends when it did.
    nodes[mika].seen.retain(|e| !matches!(e, Event::Rooms(_)));
    let ends = nodes[mika]
        .within(s(30), |e| match e {
            Event::Rooms(list) => list.iter().find(|r| r.room == room).map(|r| r.muted_until),
            _ => None,
        })
        .await;
    assert!(ends.iter().all(|end| *end == Some(until)), "{ends:?}");
}

#[tokio::test(start_paused = true)]
async fn an_ignored_member_is_still_relayed_in_a_private_room() {
    let (net, mut nodes, room) = room_of(&["lina", "sam", "yuki"]).await;
    // sam comes back reaching lina only: yuki gets his messages through her.
    let sam = nodes.remove(2).quit().await;
    let others = [&nodes[0].home.transport, &nodes[2].home.transport];
    for other in others {
        net.set_apart(&sam.transport, other, true);
    }
    let mut sam = sam.start();
    tokio::time::sleep(s(60)).await;
    sam.say_in(room, MessageMode::Permanent, "first cup").await;
    assert!(reads_within(&mut nodes[2], room, "first cup", s(120)).await);
    assert!(reads_within(&mut nodes[1], room, "first cup", s(10)).await);
    let who = sam.me();
    nodes[1].send(Command::Ignore(who)).await;
    nodes[1]
        .wait("ignored", |e| match e {
            Event::Ignored(list) => (list == &vec![who]).then_some(()),
            _ => None,
        })
        .await;
    sam.say_in(room, MessageMode::Permanent, "second cup").await;
    assert!(
        reads_within(&mut nodes[2], room, "second cup", s(120)).await,
        "lina did not relay sam's message"
    );
    assert!(
        !has_read(&mut nodes[1], room, "second cup", s(30)).await,
        "lina was shown an ignored member's message"
    );
    // Nor is it in her history.
    nodes[1].send(Command::ReadOlder { room }).await;
    let older = nodes[1]
        .wait("history", |e| match e {
            Event::History {
                room: r, messages, ..
            } if *r == room => Some(messages.clone()),
            _ => None,
        })
        .await;
    assert!(older.iter().all(|m| m.author != who), "in lina's history");
    drop(sam);
    drop(nodes);
}
