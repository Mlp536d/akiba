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
use akiba_core::room_link::RoomClientAuth;
use akiba_core::rooms::{RoomBook, RoomKeys, RoomStatus};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::Clock;
use akiba_mls::room::RoomGroup;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{Body, MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::room::{Role, RoomName, RoomOp};
use akiba_proto::room_link::RoomBody;
use akiba_proto::session::RoomInviteId;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::store::EncryptedStore;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{ClientAuthSecret, ConnectError, IsolationToken, OnionAddress, Transport};
use tempfile::TempDir;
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
        let dir = tempfile::tempdir().unwrap();
        let (store, profile) = Profile::create(dir.path(), nick(name), PASSWORD, FAST).unwrap();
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
        self.send(Command::CreateRoom(name.clone())).await;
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
    let mode = MessageMode::Ephemeral;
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

/// `me` links to `called` at `address`, then reads whatever comes until the
/// task is aborted, counting the messages.
async fn hold_link(
    net: &MemNetwork,
    me: &Identity,
    keys: &RoomKeys,
    called: PublicIdentity,
    address: OnionAddress,
) -> (tokio::task::JoinHandle<()>, Arc<AtomicUsize>) {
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
    let mut link = auth.on_frame(me, &theirs).unwrap().link.unwrap();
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
        .say_in(room, MessageMode::Ephemeral, "an hour before")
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
