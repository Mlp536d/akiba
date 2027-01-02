//! Private rooms in whole runtimes, driven by their commands and events, over
//! the in-memory network. Tokio's clock is paused: waiting an hour takes no time.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use akiba_core::contacts::{ContactBook, OnionKeys};
use akiba_core::events::{
    Command, Event, ExchangeId, ExchangeOutcome, MessageView, PhraseText, RoomView, Target,
    UserError,
};
use akiba_core::framing::{read_frame, write_frame};
use akiba_core::room_link::RoomClientAuth;
use akiba_core::rooms::{FormerRoom, RoomBook, RoomKeys, RoomKind, RoomStatus};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::{Clock, SystemClock};
use akiba_messages::permanent::PermanentLog;
use akiba_mls::room::RoomGroup;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{Body, Lifetime, MessageKey, MessageMode, RoomId, Timestamp};
use akiba_proto::room::{Role, RoomName, RoomOp, Topic};
use akiba_proto::session::RoomInviteId;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::record::Table;
use akiba_store::store::{EncryptedStore, StoreError};
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{
    ArtiTransport, ClientAuthPublic, ClientAuthSecret, ConnectError, IsolationToken, OnionAddress,
    Transport,
};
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

    async fn error(&mut self) -> UserError {
        self.wait("error", |e| match e {
            Event::Error(error) => Some(error.clone()),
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

/// `issuer` gives a phrase (for `room`, if any), `joiner` types it, both confirm.
async fn exchange<T: Transport + Clone, C: Clock + Clone + Send + 'static>(
    issuer: &mut Node<T, C>,
    joiner: &mut Node<T, C>,
    room: Option<RoomId>,
) -> Option<RoomName> {
    issuer.send(Command::CreatePhrase { room }).await;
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
    shown
}

/// kenji, then each name, contacts of kenji only.
async fn people(names: &[&str]) -> (MemNetwork, Vec<Node>) {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut nodes = vec![Home::new(&net, "kenji", clock.clone()).start()];
    for name in names {
        let mut node = Home::new(&net, name, clock.clone()).start();
        exchange(&mut nodes[0], &mut node, None).await;
        nodes.push(node);
    }
    (net, nodes)
}

/// `host` invites `guest`, who accepts and comes in.
async fn bring_in<T: Transport + Clone, C: Clock + Clone + Send + 'static>(
    host: &mut Node<T, C>,
    guest: &mut Node<T, C>,
    room: RoomId,
) {
    host.send(Command::Invite {
        room,
        who: guest.me(),
    })
    .await;
    let (id, from, ..) = guest.invited().await;
    assert_eq!(from, host.me());
    guest.send(Command::AnswerInvite { id, accept: true }).await;
    guest.linked(room, &[host.me()]).await;
    host.linked(room, &[guest.me()]).await;
}

/// kenji's `#den` with everyone named in it, all linked to each other.
async fn den(names: &[&str]) -> (MemNetwork, Vec<Node>, RoomId) {
    let (net, mut nodes) = people(names).await;
    let room = nodes[0].create_room("#den").await;
    for i in 1..nodes.len() {
        let (host, rest) = nodes.split_at_mut(1);
        bring_in(&mut host[0], &mut rest[i - 1], room).await;
    }
    let everyone: Vec<PublicIdentity> = nodes.iter().map(Node::me).collect();
    for node in &mut nodes {
        let others: Vec<_> = everyone
            .iter()
            .copied()
            .filter(|o| *o != node.me())
            .collect();
        node.linked(room, &others).await;
    }
    (net, nodes, room)
}

fn contains(dir: &Path, needle: &str) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            return contains(&path, needle);
        }
        let bytes = std::fs::read(&path).unwrap();
        bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
    })
}

/// The address of the service `home` runs for `room`.
fn room_service(home: &Home, room: RoomId) -> OnionAddress {
    let book = RoomBook::load(&home.store()).unwrap();
    book.get(&room).unwrap().keys.service.address()
}

// The tests named in the plan.

#[tokio::test(start_paused = true)]
async fn create_invite_talk_restart() {
    let (_net, nodes, room) = den(&["lina"]).await;
    let [mut kenji, mut lina] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    let view = lina.room(room, "lina's view", |_| true).await;
    assert_eq!(view.name.as_str(), "den");
    assert_eq!(view.my_role, Some(Role::Member));
    let lina_there = view
        .members
        .iter()
        .find(|m| m.identity == lina.me())
        .unwrap();
    assert_eq!(lina_there.invited_by, Some(kenji.me()));
    assert!(!lina_there.by_phrase);
    assert_eq!(lina_there.nick, nick("lina"));

    let eph = "eph-in-the-den-4417";
    let perm = "perm-in-the-den-4417";
    kenji
        .say_in(room, MessageMode::Ephemeral(Lifetime::DEFAULT), eph)
        .await;
    kenji.say_in(room, MessageMode::Permanent, perm).await;
    assert_eq!(lina.message_in(room, eph).await.author, kenji.me());
    assert_eq!(lina.message_in(room, perm).await.author, kenji.me());
    let answer = "answer-from-lina-4417";
    lina.say_in(room, MessageMode::Permanent, answer).await;
    kenji.message_in(room, answer).await;

    let (me_kenji, me_lina) = (kenji.me(), lina.me());
    let homes = [kenji.quit().await, lina.quit().await];
    for home in &homes {
        assert!(!contains(home.dir.path(), eph), "ephemeral on disk");
        assert!(!contains(home.dir.path(), perm), "permanent in clear");
    }
    let mut nodes: Vec<Node> = homes.into_iter().map(Home::start).collect();
    let (kenji, lina) = nodes.split_at_mut(1);
    let (kenji, lina) = (&mut kenji[0], &mut lina[0]);
    // The history, without the ephemeral message.
    lina.message_in(room, perm).await;
    kenji.message_in(room, answer).await;
    lina.linked(room, &[me_kenji]).await;
    kenji.linked(room, &[me_lina]).await;
    let after = "after-the-restart-4417";
    lina.say_in(room, MessageMode::Ephemeral(Lifetime::DEFAULT), after)
        .await;
    kenji.message_in(room, after).await;
    let shown = lina
        .within(s(5), |e| match e {
            Event::Message(view) if text(&view.body) == eph => Some(()),
            _ => None,
        })
        .await;
    assert!(shown.is_empty(), "an ephemeral message came back");
}

#[tokio::test(start_paused = true)]
async fn an_outsider_never_sees_the_room() {
    let (_net, nodes, room) = den(&["lina", "yuki"]).await;
    let [mut kenji, lina, mut yuki] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    // yuki is in: make a second room without yuki.
    let secret = kenji.create_room("#attic").await;
    let mut lina = lina;
    bring_in(&mut kenji, &mut lina, secret).await;
    kenji
        .say_in(secret, MessageMode::Permanent, "attic-only")
        .await;
    lina.message_in(secret, "attic-only").await;

    let leaks = yuki
        .within(s(120), |e| match e {
            Event::Rooms(list) => list.iter().any(|r| r.room == secret).then_some("rooms"),
            Event::RoomInvited { .. } => Some("invited"),
            Event::Message(view) if view.room == secret => Some("message"),
            _ => None,
        })
        .await;
    assert!(leaks.is_empty(), "yuki saw {leaks:?}");
    // The den itself has no trace of the attic either.
    let den = yuki.room(room, "den", |_| true).await;
    assert_eq!(den.members.len(), 3);

    // kenji away, the attic's service is gone; kenji back, a key that is no
    // member's is refused.
    let mut homes = vec![kenji.quit().await];
    let address = room_service(&homes[0], secret);
    let refused = yuki
        .home
        .transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await;
    assert!(
        matches!(refused, Err(ConnectError::NotFound)),
        "service still up"
    );
    let kenji = homes.pop().unwrap().start();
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
    drop((kenji, lina));
}

#[tokio::test(start_paused = true)]
async fn a_banned_person_cannot_come_back_until_unban() {
    let (_net, nodes, room) = den(&["sam"]).await;
    let [mut kenji, mut sam] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    let ban = RoomOp::Ban {
        who: sam.me(),
        nick: nick("sam"),
    };
    kenji.send(Command::ChangeRoom { room, op: ban }).await;
    let by_kenji = kenji.me();
    sam.room(room, "banned", |r| {
        r.status
            == RoomStatus::Removed {
                by: Some(by_kenji),
                banned: true,
            }
    })
    .await;
    kenji.room(room, "sam out", |r| r.members.len() == 1).await;

    kenji
        .send(Command::Invite {
            room,
            who: sam.me(),
        })
        .await;
    assert_eq!(
        kenji.error().await,
        UserError::BannedHere { nick: nick("sam") }
    );
    let invited = sam
        .within(s(30), |e| {
            matches!(e, Event::RoomInvited { .. }).then_some(())
        })
        .await;
    assert!(invited.is_empty());

    let unban = RoomOp::Unban(sam.me());
    kenji.send(Command::ChangeRoom { room, op: unban }).await;
    kenji
        .wait("unban told", |e| match e {
            Event::RoomNotice {
                room: r, notice, ..
            } if *r == room => matches!(notice.op, RoomOp::Unban(_)).then_some(()),
            _ => None,
        })
        .await;
    bring_in(&mut kenji, &mut sam, room).await;
    let back = sam
        .room(room, "back", |r| r.status == RoomStatus::Active)
        .await;
    assert_eq!(back.members.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn two_halves_of_a_room_meet_again() {
    let (net, nodes, room) = den(&["lina", "noor", "sam"]).await;
    let ids: Vec<PublicIdentity> = nodes.iter().map(Node::me).collect();
    let (kenji, lina, noor, sam) = (ids[0], ids[1], ids[2], ids[3]);
    // kenji and lina on one side, noor and sam on the other.
    let mut homes = Vec::new();
    for node in nodes {
        homes.push(node.quit().await);
    }
    let apart = |net: &MemNetwork, homes: &[Home], apart: bool| {
        for a in 0..2 {
            for b in 2..4 {
                net.set_apart(&homes[a].transport, &homes[b].transport, apart);
            }
        }
    };
    apart(&net, &homes, true);
    let mut nodes: Vec<Node> = homes.into_iter().map(Home::start).collect();
    nodes[0].linked(room, &[lina]).await;
    nodes[1].linked(room, &[kenji]).await;
    nodes[2].linked(room, &[sam]).await;
    nodes[3].linked(room, &[noor]).await;

    // The owner removes sam on one side; noor renews its keys on the other.
    nodes[0]
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(sam),
        })
        .await;
    nodes[1]
        .room(room, "sam kicked", |r| {
            r.members.iter().all(|m| m.identity != sam)
        })
        .await;
    nodes[2].send(Command::SetNick(nick("noorb"))).await;
    nodes[3]
        .room(room, "noor renewed", |r| {
            r.members
                .iter()
                .any(|m| m.identity == noor && m.nick == nick("noorb"))
        })
        .await;
    let first = "from-the-first-half";
    let second = "from-the-second-half";
    nodes[1].say_in(room, MessageMode::Permanent, first).await;
    nodes[0].message_in(room, first).await;
    nodes[2].say_in(room, MessageMode::Permanent, second).await;
    nodes[3].message_in(room, second).await;
    // Apart for real: nothing crosses.
    let crossed = nodes[0]
        .within(s(120), |e| match e {
            Event::Message(view) if text(&view.body) == second => Some(()),
            _ => None,
        })
        .await;
    assert!(crossed.is_empty(), "the halves were not apart");
    let view = nodes[0].room(room, "kenji's half", |_| true).await;
    assert!(view.members.iter().any(|m| m.identity == noor && !m.online));

    let mut homes = Vec::new();
    for node in nodes {
        homes.push(node.quit().await);
    }
    apart(&net, &homes, false);
    let mut nodes: Vec<Node> = homes.into_iter().map(Home::start).collect();
    // One room: the kick stands, noor is in with its new name, nothing is lost.
    nodes[3]
        .room(room, "sam told", |r| {
            matches!(r.status, RoomStatus::Removed { banned: false, .. })
        })
        .await;
    for (i, wanted) in [(0, second), (1, second), (2, first)] {
        nodes[i].message_in(room, wanted).await;
    }
    for node in nodes.iter_mut().take(3) {
        let others: Vec<_> = [kenji, lina, noor]
            .into_iter()
            .filter(|o| *o != node.me())
            .collect();
        node.linked(room, &others).await;
        let view = node
            .room(room, "three members", |r| r.members.len() == 3)
            .await;
        assert!(view.members.iter().all(|m| m.identity != sam));
    }
    nodes[0]
        .room(room, "noor's new name kept", |r| {
            r.members
                .iter()
                .any(|m| m.identity == noor && m.nick == nick("noorb"))
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_kick_on_the_losing_side_holds_after_the_halves_meet() {
    let (net, mut nodes, room) = den(&["lina", "noor", "sam"]).await;
    let ids: Vec<PublicIdentity> = nodes.iter().map(Node::me).collect();
    let (kenji, lina, noor, sam) = (ids[0], ids[1], ids[2], ids[3]);
    nodes[0]
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Op(noor),
        })
        .await;
    for node in nodes.iter_mut() {
        node.room(room, "noor moderator", |r| r.moderators.contains(&noor))
            .await;
    }
    // kenji and lina on one side, noor and sam on the other.
    let mut homes = Vec::new();
    for node in nodes {
        homes.push(node.quit().await);
    }
    let apart = |net: &MemNetwork, homes: &[Home], apart: bool| {
        for a in 0..2 {
            for b in 2..4 {
                net.set_apart(&homes[a].transport, &homes[b].transport, apart);
            }
        }
    };
    apart(&net, &homes, true);
    let mut nodes: Vec<Node> = homes.into_iter().map(Home::start).collect();
    nodes[0].linked(room, &[lina]).await;
    nodes[1].linked(room, &[kenji]).await;
    nodes[2].linked(room, &[sam]).await;
    nodes[3].linked(room, &[noor]).await;

    // The moderator removes sam on one side; the owner renews on the other,
    // whose branch wins.
    nodes[2]
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(sam),
        })
        .await;
    nodes[3]
        .room(room, "sam told", |r| {
            matches!(r.status, RoomStatus::Removed { .. })
        })
        .await;
    nodes[0].send(Command::SetNick(nick("kenjib"))).await;
    nodes[1]
        .room(room, "kenji renewed", |r| {
            r.members
                .iter()
                .any(|m| m.identity == kenji && m.nick == nick("kenjib"))
        })
        .await;
    let first = "from-the-winning-half";
    let second = "from-the-losing-half";
    nodes[1].say_in(room, MessageMode::Permanent, first).await;
    nodes[0].message_in(room, first).await;
    nodes[2].say_in(room, MessageMode::Permanent, second).await;

    let mut homes = Vec::new();
    for node in nodes {
        homes.push(node.quit().await);
    }
    apart(&net, &homes, false);
    let mut nodes: Vec<Node> = homes.into_iter().map(Home::start).collect();
    for (i, wanted) in [(0, second), (1, second), (2, first)] {
        nodes[i].message_in(room, wanted).await;
    }
    for node in nodes.iter_mut().take(3) {
        let others: Vec<_> = [kenji, lina, noor]
            .into_iter()
            .filter(|o| *o != node.me())
            .collect();
        node.linked(room, &others).await;
        node.room(room, "sam out", |r| {
            r.members.len() == 3 && r.members.iter().all(|m| m.identity != sam)
        })
        .await;
    }
    nodes[2]
        .room(room, "the owner's new name", |r| {
            r.members
                .iter()
                .any(|m| m.identity == kenji && m.nick == nick("kenjib"))
        })
        .await;
    // Some time after, sam is still out everywhere.
    days(1).await;
    for node in nodes.iter_mut() {
        node.within(s(60), |_| None::<()>).await;
    }
    let view = nodes[3].room(room, "sam", |_| true).await;
    assert!(matches!(view.status, RoomStatus::Removed { .. }));
    for node in nodes.iter_mut().take(3) {
        let view = node.room(room, "still three", |_| true).await;
        assert!(view.members.iter().all(|m| m.identity != sam));
    }
}

#[tokio::test(start_paused = true)]
async fn a_contact_and_co_member_removed_as_contact_stays_in_the_room() {
    let (_net, nodes, room) = den(&["lina"]).await;
    let [mut kenji, mut lina] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji
        .wait("no contact left", |e| match e {
            Event::Contacts(list) => list.is_empty().then_some(()),
            _ => None,
        })
        .await;
    let words = "still-in-the-den";
    lina.say_in(room, MessageMode::Permanent, words).await;
    kenji.message_in(room, words).await;
    let view = kenji.linked(room, &[lina.me()]).await;
    assert_eq!(view.members.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_nickname_change_reaches_the_rooms() {
    let (_net, nodes, room) = den(&["lina", "noor"]).await;
    let [mut kenji, mut lina, mut noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    lina.send(Command::SetNick(nick("linatwo"))).await;
    let renamed = |r: &RoomView, who: PublicIdentity| {
        r.members
            .iter()
            .any(|m| m.identity == who && m.nick == nick("linatwo"))
    };
    let me = lina.me();
    kenji.room(room, "new nick", |r| renamed(r, me)).await;
    noor.room(room, "new nick", |r| renamed(r, me)).await;
    lina.room(room, "new nick", |r| renamed(r, me)).await;
}

/// Everything logged by this test program, fields included.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<String>>);

impl tracing::field::Visit for Captured {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let mut text = self.0.lock().unwrap();
        text.push_str(&format!("{field}={value:?} "));
    }
}

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        span.record(&mut self.clone());
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut self.clone());
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        event.record(&mut self.clone());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test(start_paused = true)]
async fn no_room_name_member_or_text_in_logs() {
    // For the whole program, not this thread: other threads log as well.
    static LOGS: OnceLock<Captured> = OnceLock::new();
    let logs = LOGS.get_or_init(Captured::default).clone();
    tracing::subscriber::set_global_default(logs.clone()).unwrap();

    let (_net, mut nodes) = people(&["lina"]).await;
    let room = nodes[0].create_room("#hideout6113").await;
    let (kenji, lina) = nodes.split_at_mut(1);
    let (kenji, lina) = (&mut kenji[0], &mut lina[0]);
    bring_in(kenji, lina, room).await;
    let topic = Topic::parse("topic-marker-6113").unwrap();
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Topic(topic),
        })
        .await;
    lina.room(room, "topic", |r| r.topic.as_str() == "topic-marker-6113")
        .await;
    let words = "text-marker-6113";
    lina.say_in(room, MessageMode::Permanent, words).await;
    kenji.message_in(room, words).await;
    let fingerprints = [kenji.me(), lina.me()].map(|id| id.fingerprint().to_string());
    let room_hex: String = room.0.iter().map(|b| format!("{b:02x}")).collect();
    let mut homes = Vec::new();
    for node in nodes {
        homes.push(node.quit().await);
    }
    let services: Vec<String> = homes
        .iter()
        .map(|home| room_service(home, room).to_string())
        .collect();

    let logged = logs.0.lock().unwrap();
    assert!(
        logged.contains("room link"),
        "nothing about rooms was captured"
    );
    let mut secrets = vec!["hideout6113", "topic-marker-6113", words, "6113", &room_hex];
    secrets.extend(fingerprints.iter().map(String::as_str));
    secrets.extend(services.iter().map(String::as_str));
    for secret in secrets {
        assert!(!logged.contains(secret), "logged: {secret}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_room_passphrase_puts_a_stranger_in_the_room_within_a_minute() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Home::new(&net, "kenji", clock.clone()).start();
    let mut orin = Home::new(&net, "orin", clock).start();
    let room = kenji.create_room("#den").await;
    let started = Instant::now();
    let shown = exchange(&mut kenji, &mut orin, Some(room)).await;
    assert_eq!(shown, Some(RoomName::parse("den").unwrap()));
    let view = orin.linked(room, &[kenji.me()]).await;
    assert!(started.elapsed() < s(60), "{:?}", started.elapsed());
    let me = view
        .members
        .iter()
        .find(|m| m.identity == orin.me())
        .unwrap();
    assert!(me.by_phrase);
    assert_eq!(me.invited_by, Some(kenji.me()));
    // Without a question: the phrase was the consent.
    let asked = orin
        .within(s(1), |e| {
            matches!(e, Event::RoomInvited { .. }).then_some(())
        })
        .await;
    assert!(asked.is_empty());
    kenji.linked(room, &[orin.me()]).await;
}

// The addition of task 14, and the commands' answers.

#[tokio::test(start_paused = true)]
async fn a_damaged_room_is_told_and_left_as_it_is() {
    let (_net, mut nodes) = people(&[]).await;
    let mut kenji = nodes.remove(0);
    let room = kenji.create_room("#den").await;
    let home = kenji.quit().await;
    let garbage = b"not a room".to_vec();
    home.store()
        .update(|txn| txn.put(Table::Rooms, &room.0, &garbage))
        .map_err(|e: StoreError| e)
        .unwrap();
    let mut kenji = home.start();
    let unreadable = kenji
        .wait("unreadable rooms", |e| match e {
            Event::RoomsUnreadable(list) => Some(list.clone()),
            _ => None,
        })
        .await;
    assert_eq!(unreadable, vec![room]);
    let rooms = kenji
        .wait("rooms", |e| match e {
            Event::Rooms(list) => Some(list.clone()),
            _ => None,
        })
        .await;
    assert!(rooms.is_empty());
    let home = kenji.quit().await;
    let kept = home.store().get(Table::Rooms, &room.0).unwrap().unwrap();
    assert_eq!(kept.as_slice(), garbage.as_slice());
}

#[tokio::test(start_paused = true)]
async fn a_damaged_room_can_be_forgotten() {
    let (_net, mut nodes) = people(&[]).await;
    let mut kenji = nodes.remove(0);
    let room = kenji.create_room("#den").await;
    let home = kenji.quit().await;
    home.store()
        .update(|txn| txn.put(Table::Rooms, &room.0, b"not a room"))
        .map_err(|e: StoreError| e)
        .unwrap();
    let mut kenji = home.start();
    kenji
        .wait("unreadable rooms", |e| match e {
            Event::RoomsUnreadable(list) => (list == &[room]).then_some(()),
            _ => None,
        })
        .await;
    kenji.send(Command::ForgetRoom(room)).await;
    kenji
        .wait("erased", |e| {
            matches!(e, Event::Erased(r) if *r == room).then_some(())
        })
        .await;
    kenji
        .wait("no unreadable room", |e| match e {
            Event::RoomsUnreadable(list) => list.is_empty().then_some(()),
            _ => None,
        })
        .await;
    let home = kenji.quit().await;
    assert!(home.store().get(Table::Rooms, &room.0).unwrap().is_none());
    let mut kenji = home.start();
    kenji
        .wait("no unreadable room", |e| match e {
            Event::RoomsUnreadable(list) => list.is_empty().then_some(()),
            _ => None,
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn room_commands_are_checked() {
    let (_net, nodes, room) = den(&["lina", "noor"]).await;
    let [mut kenji, mut lina, noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    // A plain member neither kicks nor invites.
    lina.send(Command::ChangeRoom {
        room,
        op: RoomOp::Kick(noor.me()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::RoomRight);
    lina.send(Command::CreatePhrase { room: Some(room) }).await;
    assert_eq!(lina.error().await, UserError::NotInRoom);
    // Nobody removes the owner.
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Op(lina.me()),
        })
        .await;
    lina.room(room, "moderator", |r| r.my_role == Some(Role::Moderator))
        .await;
    lina.send(Command::ChangeRoom {
        room,
        op: RoomOp::Kick(kenji.me()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::OwnerIsProtected);
    kenji
        .send(Command::Invite {
            room,
            who: lina.me(),
        })
        .await;
    assert_eq!(kenji.error().await, UserError::AlreadyInRoom);
    let unknown = RoomId([9; 32]);
    kenji
        .send(Command::Send {
            to: Target::Room(unknown),
            mode: MessageMode::Permanent,
            body: Body::Text("lost".into()),
        })
        .await;
    assert_eq!(kenji.error().await, UserError::NotInRoom);
    // Ephemeral only: a permanent message is refused, an ephemeral one passes.
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::EphemeralOnly(Some(Timestamp(START))),
        })
        .await;
    lina.room(room, "ephemeral only", |r| {
        r.settings.ephemeral_since.is_some()
    })
    .await;
    lina.send(Command::Send {
        to: Target::Room(room),
        mode: MessageMode::Permanent,
        body: Body::Text("kept".into()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::EphemeralOnly);
    lina.say_in(room, MessageMode::Ephemeral(Lifetime::DEFAULT), "fleeting")
        .await;
    kenji.message_in(room, "fleeting").await;
    drop(noor);
}

/// One link to `called` at `address`, opened as `me`: the stream if it is
/// accepted.
async fn link_once(
    transport: &MemTransport,
    me: &Identity,
    called: PublicIdentity,
    address: OnionAddress,
) -> Option<tokio::io::DuplexStream> {
    let attempt = transport.connect_once(&address, IsolationToken::fresh(), s(20));
    let mut stream = attempt.await.ok()?;
    let (mut auth, hello) = RoomClientAuth::new(me, called, address).unwrap();
    write_frame(&mut stream, &hello).await.ok()?;
    let offer = tokio::time::timeout(s(30), read_frame(&mut stream))
        .await
        .ok()?
        .ok()?;
    let proof = auth.on_frame(me, &offer).ok()?.send?;
    write_frame(&mut stream, &proof).await.ok()?;
    let theirs = tokio::time::timeout(s(30), read_frame(&mut stream))
        .await
        .ok()?
        .ok()?;
    auth.on_frame(me, &theirs).ok()?.link?;
    Some(stream)
}

#[tokio::test(start_paused = true)]
async fn a_member_linking_again_at_once_is_refused() {
    let (net, nodes, room) = den(&["lina"]).await;
    let [kenji, lina] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    let called = kenji.me();
    let home = lina.quit().await;
    let (store, profile) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let book = RoomBook::load(&store).unwrap();
    let mine = book.get(&room).unwrap();
    let (_, address) = mine
        .addresses()
        .into_iter()
        .find(|(who, _)| *who == called)
        .unwrap();
    let transport = net.transport();
    transport
        .set_client_key(&address, Some(&mine.keys.client))
        .unwrap();
    let me = &profile.identity;
    // lina's own runtime linked just before it quit.
    tokio::time::sleep(s(11)).await;
    let first = link_once(&transport, me, called, address).await;
    assert!(first.is_some(), "a member is linked");
    drop(first);
    tokio::time::sleep(s(1)).await;
    // Its limits would start again with each link.
    let again = link_once(&transport, me, called, address).await;
    assert!(again.is_none(), "linked again at once");
    tokio::time::sleep(s(11)).await;
    assert!(link_once(&transport, me, called, address).await.is_some());
    drop(kenji);
}

/// lina's Akiba of version 2 calls the room service at `address`, and is closed.
async fn call_in_version_2(
    transport: &MemTransport,
    claimed: PublicIdentity,
    address: OnionAddress,
) {
    let mut stream = transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await
        .unwrap();
    let hello = akiba_proto::room_link::RoomOpening::Hello {
        nonce: [7; 32],
        identity: claimed,
        kem: vec![1; 1216],
    };
    let old = postcard::to_allocvec(&(2u16, hello)).unwrap();
    write_frame(&mut stream, &old).await.unwrap();
    let answer = tokio::time::timeout(s(30), read_frame(&mut stream)).await;
    assert!(!matches!(answer, Ok(Ok(_))), "answered a version 2 opening");
}

#[tokio::test(start_paused = true)]
async fn a_version_2_member_is_told_to_update() {
    let (net, nodes, room) = den(&["lina", "noor"]).await;
    let [mut kenji, lina, mut noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let lina_id = lina.me();
    let (kenji_id, noor_id) = (kenji.me(), noor.me());
    let home = lina.quit().await;
    let (store, _) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let book = RoomBook::load(&store).unwrap();
    let mine = book.get(&room).unwrap();
    let address_of = |who: PublicIdentity| {
        (mine.addresses().into_iter())
            .find(|(w, _)| *w == who)
            .unwrap()
            .1
    };
    let transport = net.transport();
    for who in [kenji_id, noor_id] {
        transport
            .set_client_key(&address_of(who), Some(&mine.keys.client))
            .unwrap();
    }
    let told = |e: &Event| match e {
        Event::Error(UserError::OldVersion { name }) => Some(name.clone()),
        _ => None,
    };
    // The identity of a caller is not proven yet: it is not named.
    call_in_version_2(&transport, lina_id, address_of(kenji_id)).await;
    assert_eq!(kenji.wait("older version", told).await, None);
    call_in_version_2(&transport, lina_id, address_of(noor_id)).await;
    assert_eq!(noor.wait("older version", told).await, None);
    // Once per launch; someone who is not a member is not announced.
    call_in_version_2(&transport, lina_id, address_of(noor_id)).await;
    call_in_version_2(
        &transport,
        Identity::generate().public(),
        address_of(noor_id),
    )
    .await;
    assert!(noor.within(s(60), told).await.is_empty());
    drop(kenji);
}

// Task 17: leaving, handing over, being removed.

/// What `home` keeps of `room` once out of it: neither its keys, nor its group,
/// nor its chain; only how it ended, if it was not forgotten.
fn left_behind(home: &Home, room: RoomId) -> Option<FormerRoom> {
    let store = home.store();
    let kept = |table| store.get(table, &room.0).unwrap().is_some();
    assert!(!kept(Table::Rooms), "room keys kept");
    assert!(!kept(Table::MlsState), "group kept");
    let book = RoomBook::load(&store).unwrap();
    assert!(book.get(&room).is_none(), "room still open");
    book.formers().iter().find(|f| f.id == room).cloned()
}

/// Nothing of `room` on the disk of `home`, nor in its list of former rooms.
fn no_record(home: &Home, room: RoomId) {
    assert!(left_behind(home, room).is_none(), "still listed");
    let store = home.store();
    for table in [Table::RoomLogs, Table::Digests, Table::Usage] {
        assert!(
            store.get(table, &room.0).unwrap().is_none(),
            "{table:?} kept"
        );
    }
    let log = PermanentLog::new(&store);
    assert!(
        log.read_last(&room, 10).unwrap().is_empty(),
        "messages kept"
    );
    assert!(log.pending_erase(&room).unwrap().is_none());
}

/// Lets `days` pass, a day at a time, the runtimes running in between.
async fn days(days: u64) {
    for _ in 0..days {
        tokio::time::advance(s(86_400)).await;
        tokio::time::sleep(s(5)).await;
    }
}

fn without(view: &RoomView, who: PublicIdentity) -> bool {
    view.members.iter().all(|m| m.identity != who)
}

#[tokio::test(start_paused = true)]
async fn a_departure_made_alone_ends_when_someone_comes_online() {
    let (_net, nodes, room) = den(&["lina", "noor"]).await;
    let [kenji, mut lina, noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let me_lina = lina.me();
    let kenji_home = kenji.quit().await;
    let noor_home = noor.quit().await;
    lina.room(room, "alone", |r| {
        r.members.iter().all(|m| m.identity == me_lina || !m.online)
    })
    .await;
    lina.send(Command::LeaveRoom(room)).await;
    lina.room(room, "leaving", |r| r.status == RoomStatus::Leaving)
        .await;
    // Nobody to commit it, and a restart in between.
    lina.within(s(120), |_| None::<()>).await;
    let mut lina = lina.quit().await.start();
    lina.room(room, "still leaving", |r| r.status == RoomStatus::Leaving)
        .await;
    let mut kenji = kenji_home.start();
    lina.room(room, "left", |r| r.status == RoomStatus::Left)
        .await;
    kenji.room(room, "lina gone", |r| without(r, me_lina)).await;
    // noor, back later, learns it too.
    let mut noor = noor_home.start();
    noor.room(room, "lina gone", |r| without(r, me_lina)).await;
    let home = lina.quit().await;
    let former = left_behind(&home, room).unwrap();
    assert_eq!(former.status, RoomStatus::Left);
    drop((kenji, noor));
}

#[tokio::test(start_paused = true)]
async fn the_owner_leaves_and_the_oldest_moderator_takes_over() {
    let (_net, nodes, room) = den(&["lina", "noor", "sam"]).await;
    let [mut kenji, mut lina, mut noor, mut sam] = <[Node; 4]>::try_from(nodes).ok().unwrap();
    for who in [lina.me(), noor.me()] {
        kenji
            .send(Command::ChangeRoom {
                room,
                op: RoomOp::Op(who),
            })
            .await;
        kenji
            .room(room, "moderator named", |r| {
                r.members
                    .iter()
                    .any(|m| m.identity == who && m.role == Role::Moderator)
            })
            .await;
    }
    kenji.send(Command::LeaveRoom(room)).await;
    let view = kenji
        .room(room, "left", |r| r.status == RoomStatus::Left)
        .await;
    assert_eq!(view.my_role, None);
    let me_kenji = kenji.me();
    for node in [&mut lina, &mut noor, &mut sam] {
        node.room(room, "kenji gone", |r| without(r, me_kenji))
            .await;
    }
    let view = lina.room(room, "lina's view", |_| true).await;
    assert_eq!(view.my_role, Some(Role::Owner));
    let view = noor.room(room, "noor's view", |_| true).await;
    assert_eq!(view.my_role, Some(Role::Moderator));
    // The new owner names moderators.
    lina.send(Command::ChangeRoom {
        room,
        op: RoomOp::Op(sam.me()),
    })
    .await;
    sam.room(room, "named by lina", |r| {
        r.my_role == Some(Role::Moderator)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_last_in_charge_leaves_and_the_room_goes_on_without_owner() {
    let (_net, nodes, room) = den(&["lina", "noor"]).await;
    let [mut kenji, mut lina, mut noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let me_kenji = kenji.me();
    kenji.send(Command::LeaveRoom(room)).await;
    kenji
        .room(room, "left", |r| r.status == RoomStatus::Left)
        .await;
    let view = lina
        .room(room, "kenji gone", |r| without(r, me_kenji))
        .await;
    assert!(view.members.iter().all(|m| m.role == Role::Member));
    noor.room(room, "kenji gone", |r| without(r, me_kenji))
        .await;
    let words = "nobody-in-charge";
    lina.say_in(room, MessageMode::Permanent, words).await;
    noor.message_in(room, words).await;
    // Nobody may bring anyone in, nor name anyone.
    lina.send(Command::Invite {
        room,
        who: me_kenji,
    })
    .await;
    assert_eq!(lina.error().await, UserError::RoomRight);
    lina.send(Command::ChangeRoom {
        room,
        op: RoomOp::Op(noor.me()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::RoomRight);
}

#[tokio::test(start_paused = true)]
async fn an_owner_with_a_lost_profile_is_never_replaced() {
    let (_net, nodes, room) = den(&["lina", "noor"]).await;
    let [mut kenji, mut lina, mut noor] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let me_kenji = kenji.me();
    let me_lina = lina.me();
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Op(me_lina),
        })
        .await;
    kenji
        .room(room, "lina named", |r| {
            r.members
                .iter()
                .any(|m| m.identity == me_lina && m.role == Role::Moderator)
        })
        .await;
    lina.room(room, "named", |r| r.my_role == Some(Role::Moderator))
        .await;
    // Never back.
    drop(kenji.quit().await);
    days(60).await;
    let view = lina.linked(room, &[noor.me()]).await;
    let owner = view.members.iter().find(|m| m.identity == me_kenji);
    assert_eq!(owner.map(|m| m.role), Some(Role::Owner));
    assert_eq!(view.my_role, Some(Role::Moderator));
    lina.send(Command::ChangeRoom {
        room,
        op: RoomOp::Op(noor.me()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::RoomRight);
    let words = "still-owned-by-kenji";
    noor.say_in(room, MessageMode::Permanent, words).await;
    lina.message_in(room, words).await;
}

#[tokio::test(start_paused = true)]
async fn someone_kicked_while_away_learns_it_on_return() {
    let (_net, nodes, room) = den(&["lina", "sam"]).await;
    let [mut kenji, mut lina, sam] = <[Node; 3]>::try_from(nodes).ok().unwrap();
    let me_sam = sam.me();
    let sam_home = sam.quit().await;
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(me_sam),
        })
        .await;
    kenji.room(room, "sam kicked", |r| without(r, me_sam)).await;
    lina.room(room, "sam kicked", |r| without(r, me_sam)).await;
    days(3).await;
    let mut sam = sam_home.start();
    let removed = RoomStatus::Removed {
        by: Some(kenji.me()),
        banned: false,
    };
    let view = sam.room(room, "told", |r| r.status == removed).await;
    assert_eq!(view.my_role, None);
    let home = sam.quit().await;
    assert_eq!(left_behind(&home, room).unwrap().status, removed);
}

#[tokio::test(start_paused = true)]
async fn a_kicked_person_invited_again_finds_the_old_messages() {
    let (_net, nodes, room) = den(&["sam"]).await;
    let [mut kenji, mut sam] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    let before = "sam-before-the-kick";
    sam.say_in(room, MessageMode::Permanent, before).await;
    kenji.message_in(room, before).await;
    let home = sam.quit().await;
    let old_address = room_service(&home, room);
    let mut sam = home.start();
    sam.linked(room, &[kenji.me()]).await;
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(sam.me()),
        })
        .await;
    sam.room(room, "kicked", |r| {
        matches!(r.status, RoomStatus::Removed { .. })
    })
    .await;
    kenji.room(room, "alone", |r| r.members.len() == 1).await;

    bring_in(&mut kenji, &mut sam, room).await;
    let after = "kenji-after-the-return";
    kenji.say_in(room, MessageMode::Permanent, after).await;
    sam.message_in(room, after).await;
    let home = sam.quit().await;
    assert_ne!(room_service(&home, room), old_address, "the old keys");
    let mut sam = home.start();
    sam.message_in(room, before).await;
    sam.message_in(room, after).await;
    sam.linked(room, &[kenji.me()]).await;
}

#[tokio::test(start_paused = true)]
async fn a_room_left_has_no_service_left() {
    let (_net, nodes, room) = den(&["lina"]).await;
    let [mut kenji, lina] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    let home = lina.quit().await;
    let address = room_service(&home, room);
    let mut lina = home.start();
    lina.linked(room, &[kenji.me()]).await;
    let words = "lina-was-here";
    lina.say_in(room, MessageMode::Permanent, words).await;
    kenji.message_in(room, words).await;
    lina.send(Command::LeaveRoom(room)).await;
    let view = lina
        .room(room, "left", |r| r.status == RoomStatus::Left)
        .await;
    assert_eq!(view.my_role, None);
    let me_lina = lina.me();
    kenji.room(room, "lina gone", |r| without(r, me_lina)).await;
    tokio::time::sleep(s(5)).await;
    let reached = kenji
        .home
        .transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await;
    assert!(
        matches!(reached, Err(ConnectError::NotFound)),
        "service still up"
    );
    // Read only.
    lina.send(Command::Send {
        to: Target::Room(room),
        mode: MessageMode::Permanent,
        body: Body::Text("after-leaving".into()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::NotInRoom);
    let home = lina.quit().await;
    assert_eq!(left_behind(&home, room).unwrap().status, RoomStatus::Left);
    let mut lina = home.start();
    lina.message_in(room, words).await;
    let view = lina.room(room, "still listed", |_| true).await;
    assert_eq!(view.status, RoomStatus::Left);

    // Alone in a room, it is left at once.
    let attic = kenji.create_room("#attic").await;
    let home = kenji.quit().await;
    let address = room_service(&home, attic);
    let mut kenji = home.start();
    kenji
        .room(attic, "attic open", |r| r.status == RoomStatus::Active)
        .await;
    kenji.send(Command::LeaveRoom(attic)).await;
    kenji
        .room(attic, "left at once", |r| r.status == RoomStatus::Left)
        .await;
    tokio::time::sleep(s(5)).await;
    let reached = lina
        .home
        .transport
        .connect_once(&address, IsolationToken::fresh(), s(20))
        .await;
    assert!(matches!(reached, Err(ConnectError::NotFound)));
}

#[tokio::test(start_paused = true)]
async fn forgetting_a_room_leaves_no_record_of_it() {
    let (_net, nodes, room) = den(&["lina"]).await;
    let [kenji, mut lina] = <[Node; 2]>::try_from(nodes).ok().unwrap();
    lina.say_in(room, MessageMode::Permanent, "soon-forgotten")
        .await;
    // Only a room one is out of.
    lina.send(Command::ForgetRoom(room)).await;
    assert_eq!(lina.error().await, UserError::RoomRight);
    lina.send(Command::LeaveRoom(room)).await;
    lina.room(room, "left", |r| r.status == RoomStatus::Left)
        .await;
    lina.send(Command::ForgetRoom(room)).await;
    lina.wait("erased", |e| {
        matches!(e, Event::Erased(r) if *r == room).then_some(())
    })
    .await;
    lina.wait("not listed", |e| match e {
        Event::Rooms(list) => list.iter().all(|r| r.room != room).then_some(()),
        _ => None,
    })
    .await;
    let home = lina.quit().await;
    no_record(&home, room);
    let mut lina = home.start();
    let shown = lina
        .within(s(5), |e| match e {
            Event::Rooms(list) => list.iter().any(|r| r.room == room).then_some(()),
            Event::Message(view) => (view.room == room).then_some(()),
            _ => None,
        })
        .await;
    assert!(shown.is_empty(), "the room came back");

    // Stopped once the forgetting began, after its messages went: finished at
    // the next start.
    let attic = lina.create_room("#attic").await;
    lina.say_in(attic, MessageMode::Permanent, "in-the-attic")
        .await;
    lina.send(Command::LeaveRoom(attic)).await;
    lina.room(attic, "left", |r| r.status == RoomStatus::Left)
        .await;
    let home = lina.quit().await;
    let store = home.store();
    RoomBook::load(&store)
        .unwrap()
        .start_forgetting(&store, &attic, Timestamp(START))
        .unwrap();
    PermanentLog::new(&store)
        .erase(&attic, Timestamp(START))
        .unwrap();
    drop(store);
    let mut lina = home.start();
    let shown = lina
        .within(s(5), |e| match e {
            Event::Rooms(list) => list.iter().any(|r| r.room == attic).then_some(()),
            _ => None,
        })
        .await;
    assert!(shown.is_empty(), "a room half forgotten is listed");
    let home = lina.quit().await;
    no_record(&home, attic);
    drop(kenji);
}

// The real network.

/// Brings into `room`, in the closed profile at `home`, a member nobody runs
/// whose card shows `onion`, as a forged card would.
fn forge_member(home: &Home, room: RoomId, name: &str, onion: OnionAddress) -> PublicIdentity {
    let (store, profile) = Profile::unlock(home.dir.path(), PASSWORD).unwrap();
    let mut book = RoomBook::load(&store).unwrap();
    let den = book.get_mut(&room).unwrap();
    let id = Identity::generate();
    let mut card = RoomKeys::generate().card(nick(name));
    card.onion = onion.to_bytes();
    let (_, key_package) = RoomGroup::start_join(&id, card, room).unwrap();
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
    id.public()
}

/// The key `home` holds for its contact `who`, and that contact's address.
fn reach_key(home: &Home, who: &PublicIdentity) -> (OnionAddress, ClientAuthPublic) {
    let book = ContactBook::load(&home.store()).unwrap();
    let contact = book.get(who).unwrap();
    (contact.onion, contact.reach_key.public())
}

#[tokio::test(start_paused = true)]
async fn a_member_card_never_takes_the_key_kept_for_a_contact() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Home::new(&net, "kenji", clock.clone()).start();
    let room = kenji.create_room("#den").await;
    let noor = Home::new(&net, "noor", clock.clone());
    let noor_onion = OnionKeys::load_or_create(&noor.store())
        .unwrap()
        .service
        .address();
    // yuki shows noor's address in #den, before noor is a contact.
    let home = kenji.quit().await;
    let yuki = forge_member(&home, room, "yuki", noor_onion);
    let mut kenji = home.start();
    kenji.room(room, "yuki in", |r| r.members.len() == 2).await;
    let mut noor = noor.start();
    exchange(&mut kenji, &mut noor, None).await;
    // yuki gone, the room takes back no key it does not hold.
    kenji
        .send(Command::ChangeRoom {
            room,
            op: RoomOp::Kick(yuki),
        })
        .await;
    kenji.room(room, "yuki kicked", |r| without(r, yuki)).await;
    let home = kenji.quit().await;
    let (onion, key) = reach_key(&home, &noor.me());
    assert_eq!(onion, noor_onion);
    assert_eq!(home.transport.client_key(&noor_onion), Some(key));
    // orin shows it once noor is a contact: the room never takes the key.
    let orin = forge_member(&home, room, "orin", noor_onion);
    let mut kenji = home.start();
    let view = kenji.room(room, "orin in", |r| !without(r, orin)).await;
    assert_eq!(view.members.len(), 2);
    assert_eq!(kenji.home.transport.client_key(&noor_onion), Some(key));
}

/// Three profiles on the real Tor network: a room passphrase, an invitation,
/// one message from each, then a `/kick`.
/// `cargo test -p akiba-core --test room_runtime -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn three_runtimes_in_a_room_over_real_tor() {
    let clock = SystemClock::new();
    let start = std::time::Instant::now();
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let [kenji, lina, noor] =
        [&dirs[0], &dirs[1], &dirs[2]].map(|dir| ArtiTransport::start(dir.path(), None));
    let (kenji, lina, noor) = tokio::join!(kenji, lina, noor);
    let mut kenji = Home::with(kenji.unwrap(), "kenji", clock).start();
    let mut lina = Home::with(lina.unwrap(), "lina", clock).start();
    let mut noor = Home::with(noor.unwrap(), "noor", clock).start();
    println!("three runtimes after {:?}", start.elapsed());

    let room = kenji.create_room("#den").await;
    // A room passphrase: lina becomes a contact and a member.
    let shown = exchange(&mut kenji, &mut lina, Some(room)).await;
    assert_eq!(shown, Some(RoomName::parse("den").unwrap()));
    let view = lina.linked(room, &[kenji.me()]).await;
    let lina_there = view.members.iter().find(|m| m.identity == lina.me());
    assert!(lina_there.is_some_and(|m| m.by_phrase));
    kenji.linked(room, &[lina.me()]).await;
    println!("lina in the room after {:?}", start.elapsed());
    // A contact passphrase, then an invitation: noor.
    assert_eq!(exchange(&mut kenji, &mut noor, None).await, None);
    bring_in(&mut kenji, &mut noor, room).await;
    let everyone = [kenji.me(), lina.me(), noor.me()];
    for node in [&mut kenji, &mut lina, &mut noor] {
        let others: Vec<_> = everyone.into_iter().filter(|o| *o != node.me()).collect();
        node.linked(room, &others).await;
    }
    println!("noor in the room after {:?}", start.elapsed());

    // One message from each, seen by the two others.
    let words = [
        "kenji-over-tor-6120",
        "lina-over-tor-6120",
        "noor-over-tor-6120",
    ];
    // Each message waited for by both others at once: the delay from the
    // send to each reception is one hop over Tor (the hop of the mesh bench).
    let modes = [
        MessageMode::Permanent,
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageMode::Permanent,
    ];
    let mut nodes = [kenji, lina, noor];
    for (j, said) in words.iter().enumerate() {
        let sent = std::time::Instant::now();
        nodes[j].say_in(room, modes[j], said).await;
        let [a, b, c] = &mut nodes;
        let (x, y) = match j {
            0 => (b, c),
            1 => (a, c),
            _ => (a, b),
        };
        let timed = async |node: &mut Node<ArtiTransport, SystemClock>| {
            let author = node.message_in(room, said).await.author;
            (author, sent.elapsed())
        };
        let (one, two) = tokio::join!(timed(x), timed(y));
        for (author, delay) in [one, two] {
            assert_eq!(author, everyone[j]);
            println!("hop: message {j} received after {delay:?}");
        }
    }
    let [mut kenji, mut lina, mut noor] = nodes;
    println!("messages after {:?}", start.elapsed());

    // kenji removes noor: noor is told, lina sees it, noor reads nothing more.
    let op = RoomOp::Kick(noor.me());
    kenji.send(Command::ChangeRoom { room, op }).await;
    let removed = RoomStatus::Removed {
        by: Some(kenji.me()),
        banned: false,
    };
    let view = noor.room(room, "told", |r| r.status == removed).await;
    assert_eq!(view.my_role, None);
    let me_noor = noor.me();
    kenji.room(room, "noor out", |r| without(r, me_noor)).await;
    lina.room(room, "noor out", |r| without(r, me_noor)).await;
    println!("kick after {:?}", start.elapsed());
    let after = "after-the-kick-6120";
    lina.say_in(room, MessageMode::Permanent, after).await;
    kenji.message_in(room, after).await;
    let reached = noor
        .within(s(60), |e| match e {
            Event::Message(view) if text(&view.body) == after => Some(()),
            _ => None,
        })
        .await;
    assert!(reached.is_empty(), "a message reached the kicked member");
    println!("done after {:?}", start.elapsed());
}
