//! Links to the public service of a session: without I/O, then through whole
//! runtimes over the in-memory network. Tokio's clock is paused.

use std::time::Duration;

use akiba_core::events::{Command, Event};
use akiba_core::framing::{read_frame, write_frame};
use akiba_core::public_link::{
    PUBLIC_FRAME_LIMIT, PUBLIC_MESSAGE_LIMIT, PublicAuthStep, PublicClientAuth, PublicLink,
    PublicServerAuth,
};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_core::session::CloseReason;
use akiba_messages::clock::Clock;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::ListingId;
use akiba_proto::message::{
    Body, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::pow::{ProfileWork, WORK_BYTES, Work};
use akiba_proto::public::{
    MAX_PUBLIC_FRAME_BYTES, PublicBody, PublicItem, PublicMessage, Purpose, SealedRequest,
    decode_body, encode_body, encode_opening,
};
use akiba_proto::request::MAX_ADMISSION_PIECES;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{IsolationToken, OnionAddress, OnionIdentity, Transport};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::io::DuplexStream;
use tokio::time::{Instant, timeout};

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn onion() -> OnionAddress {
    OnionIdentity::generate().address()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Access must not be asked before the caller proved who it is.
fn never(_: &ListingId, _: &PublicIdentity) -> bool {
    panic!("access asked before a proof")
}

/// The side called takes part in every room.
fn hosts(_: &ListingId) -> bool {
    true
}

/// Only a room opening asks which rooms the side called takes part in.
fn unasked(_: &ListingId) -> bool {
    panic!("rooms asked about without a room opening")
}

#[test]
fn a_directory_link_shows_no_identity() {
    let lina = Identity::generate();
    let at = onion();
    for purpose in [Purpose::Directory, Purpose::Request] {
        let (mut caller, opening) = PublicLink::call(purpose).unwrap();
        assert_eq!(caller.peer(), None);
        let mut server = PublicServerAuth::new(at);
        let PublicAuthStep { send, link } =
            server.on_frame(&lina, &opening, unasked, never).unwrap();
        // The side called says nothing of itself either.
        assert!(send.is_none());
        let mut called = link.unwrap();
        assert_eq!(called.peer(), None);
        assert_eq!(called.purpose(), purpose);
        assert!(!contains(&opening, &lina.public().to_bytes()));

        let frame = caller.seal(&PublicBody::PeersWanted).unwrap();
        assert_eq!(called.open(s(0), &frame), Ok(PublicBody::PeersWanted));
        let frame = called.seal(&PublicBody::Busy).unwrap();
        assert_eq!(caller.open(s(0), &frame), Ok(PublicBody::Busy));
        // What is not a body closes the link.
        assert_eq!(called.open(s(0), b"\x04\xff"), Err(CloseReason::Protocol));
    }
    // A room link is never anonymous.
    assert!(PublicLink::call(Purpose::Room(ListingId([1; 32]))).is_none());
}

/// The five frames between `caller` and the service of `callee` at `at`: the
/// caller's opening and hello, the callee's hello, then their proofs.
fn link_room(
    caller: &Identity,
    callee: &Identity,
    room: ListingId,
    at: OnionAddress,
) -> (PublicLink, PublicLink) {
    let (mut client, frames) = PublicClientAuth::room(caller, room, at);
    assert_eq!(frames.len(), 2);
    let mut server = PublicServerAuth::new(at);
    let step = server.on_frame(callee, &frames[0], hosts, never).unwrap();
    assert!(step.send.is_none() && step.link.is_none());
    let step = server.on_frame(callee, &frames[1], hosts, never).unwrap();
    assert!(step.link.is_none());
    let hello = step.send.unwrap();
    let step = client.on_frame(caller, &hello).unwrap();
    assert!(step.link.is_none());
    let proof = step.send.unwrap();
    let mut asked = None;
    let step = server
        .on_frame(callee, &proof, hosts, |r, who| {
            asked = Some((*r, *who));
            true
        })
        .unwrap();
    assert_eq!(asked, Some((room, caller.public())));
    let answer = step.send.unwrap();
    let server_link = step.link.unwrap();
    let step = client.on_frame(caller, &answer).unwrap();
    assert!(step.send.is_none());
    (step.link.unwrap(), server_link)
}

#[test]
fn a_room_link_proves_the_identity_and_the_called_address() {
    let (kenji, lina, mika) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let room = ListingId([3; 32]);
    let at = onion();
    let (mut client, mut server) = link_room(&kenji, &lina, room, at);
    assert_eq!(client.peer(), Some(lina.public()));
    assert_eq!(server.peer(), Some(kenji.public()));
    assert_eq!(server.purpose(), Purpose::Room(room));
    let frame = client.seal(&PublicBody::PeersWanted).unwrap();
    assert_eq!(server.open(s(0), &frame), Ok(PublicBody::PeersWanted));
    let frame = server.seal(&PublicBody::Busy).unwrap();
    assert_eq!(client.open(s(0), &frame), Ok(PublicBody::Busy));

    // mika answers at `at` and passes kenji on to lina's service elsewhere:
    // kenji's proof names the address he called, and lina refuses it.
    let (mut client, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(onion());
    server.on_frame(&lina, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&lina, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    let proof = client.on_frame(&kenji, &hello).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina, &proof, hosts, never).err(),
        Some(CloseReason::Refused)
    );

    // mika sends kenji's opening and hello, as seen elsewhere, then a proof
    // that only mika can sign.
    let (_, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    server.on_frame(&lina, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&lina, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    let mut mika_side = PublicClientAuth::room(&mika, room, at).0;
    let forged = mika_side.on_frame(&mika, &hello).unwrap().send.unwrap();
    assert_eq!(
        server.on_frame(&lina, &forged, hosts, never).err(),
        Some(CloseReason::Refused)
    );

    // A proof of the side called is good for its own link only.
    let (mut first, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    server.on_frame(&lina, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&lina, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    let proof = first.on_frame(&kenji, &hello).unwrap().send.unwrap();
    let old_answer = server
        .on_frame(&lina, &proof, hosts, |_, _| true)
        .unwrap()
        .send
        .unwrap();
    let (mut second, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    server.on_frame(&lina, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&lina, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    second.on_frame(&kenji, &hello).unwrap();
    assert_eq!(
        second.on_frame(&kenji, &old_answer).err(),
        Some(CloseReason::Refused)
    );

    // Refused once proven: no proof goes back.
    let (mut client, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    server.on_frame(&lina, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&lina, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    let proof = client.on_frame(&kenji, &hello).unwrap().send.unwrap();
    let refused = server.on_frame(&lina, &proof, hosts, |_, _| false);
    assert_eq!(refused.err(), Some(CloseReason::Refused));

    // A room the side called is not in: refused before anything is sent, so
    // the caller never learns who holds the address.
    let (_, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    let mut asked = None;
    let step = server.on_frame(
        &lina,
        &frames[0],
        |r| {
            asked = Some(*r);
            false
        },
        never,
    );
    assert_eq!(step.err(), Some(CloseReason::Refused));
    assert_eq!(asked, Some(room));
    // Nothing goes on after it.
    let after = server.on_frame(&lina, &frames[1], unasked, never);
    assert_eq!(after.err(), Some(CloseReason::Protocol));

    // Nobody links to itself.
    let (mut client, frames) = PublicClientAuth::room(&kenji, room, at);
    let mut server = PublicServerAuth::new(at);
    server.on_frame(&kenji, &frames[0], hosts, never).unwrap();
    let hello = server
        .on_frame(&kenji, &frames[1], hosts, never)
        .unwrap()
        .send
        .unwrap();
    assert_eq!(
        client.on_frame(&kenji, &hello).err(),
        Some(CloseReason::Refused)
    );
}

#[test]
fn a_public_link_counts_frames_and_messages() {
    let (caller, opening) = PublicLink::call(Purpose::Directory).unwrap();
    let mut server = PublicServerAuth::new(onion());
    let mut link = server
        .on_frame(&Identity::generate(), &opening, unasked, never)
        .unwrap()
        .link
        .unwrap();
    let ping = caller.seal(&PublicBody::PeersWanted).unwrap();
    for _ in 0..PUBLIC_FRAME_LIMIT {
        assert!(link.open(s(1), &ping).is_ok());
    }
    assert_eq!(link.open(s(5), &ping), Err(CloseReason::RateLimited));
    // A new period, and messages besides.
    let (caller, opening) = PublicLink::call(Purpose::Directory).unwrap();
    let mut server = PublicServerAuth::new(onion());
    let mut link = server
        .on_frame(&Identity::generate(), &opening, unasked, never)
        .unwrap()
        .link
        .unwrap();
    let live = caller.seal(&live(1)).unwrap();
    for _ in 0..PUBLIC_MESSAGE_LIMIT {
        assert!(link.open(s(1), &live).is_ok());
    }
    assert_eq!(link.open(s(10), &live), Err(CloseReason::RateLimited));

    // The messages of the catch-up count as well, each of them.
    let open = || {
        let (caller, opening) = PublicLink::call(Purpose::Directory).unwrap();
        let mut server = PublicServerAuth::new(onion());
        let step = server.on_frame(&Identity::generate(), &opening, unasked, never);
        (caller, step.unwrap().link.unwrap())
    };
    // A hundred public messages do not fit in one frame: halves.
    let items = |n: usize| PublicBody::Items(vec![unworked_item(1); n]);
    let half = PUBLIC_MESSAGE_LIMIT / 2;
    let (caller, mut link) = open();
    let full = caller.seal(&items(half)).unwrap();
    assert!(link.open(s(1), &full).is_ok());
    assert!(link.open(s(1), &full).is_ok());
    assert_eq!(link.open(s(2), &live), Err(CloseReason::RateLimited));
    let (caller, mut link) = open();
    assert!(link.open(s(1), &caller.seal(&items(60)).unwrap()).is_ok());
    let over = caller.seal(&items(41)).unwrap();
    assert_eq!(link.open(s(2), &over), Err(CloseReason::RateLimited));
    // An empty answer counts as a frame only.
    let (caller, mut link) = open();
    assert!(link.open(s(1), &full).is_ok());
    assert!(link.open(s(1), &full).is_ok());
    assert!(link.open(s(2), &caller.seal(&items(0)).unwrap()).is_ok());
}

/// A public message whose work proves nothing: the link never checks it.
fn unworked(n: u8) -> PublicMessage {
    let author = Identity::from_secret_bytes(&[n; 32]);
    let room = RoomId::public(&ListingId([n; 32]));
    let body = Body::Text("x".into());
    let msg = SignedMessage::sign(&author, room, Timestamp(0), MessageMode::Permanent, body);
    PublicMessage {
        msg: msg.unwrap(),
        work: Work::from_bytes(&[n; WORK_BYTES]),
    }
}

fn unworked_item(n: u8) -> PublicItem {
    PublicItem {
        message: unworked(n),
        profile_work: ProfileWork::from_bytes(&[n; WORK_BYTES]),
    }
}

fn live(n: u8) -> PublicBody {
    PublicBody::Live {
        key: MessageKey {
            author: Identity::from_secret_bytes(&[n; 32]).public(),
            id: MessageId([n; 16]),
        },
        msg: Box::new(unworked(n)),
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

fn clock() -> TokioClock {
    TokioClock(Instant::now())
}

/// A profile, closed, and the address of its private service.
struct Home {
    dir: TempDir,
    transport: MemTransport,
    private: OnionAddress,
}

impl Home {
    fn new(transport: MemTransport, name: &str) -> Home {
        akiba_proto::pow::fast_profile_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let nick = Nick::parse(name).unwrap();
        let (store, profile) = Profile::create(dir.path(), nick, PASSWORD, FAST).unwrap();
        // With its proof of work: none is computed in the background, which
        // would hold the profile open past a quit.
        let work = akiba_proto::pow::ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work).unwrap();
        let keys = akiba_core::contacts::OnionKeys::load_or_create(&store).unwrap();
        Home {
            dir,
            transport,
            private: keys.service.address(),
        }
    }

    /// Running, once its public service is up.
    async fn start(self) -> Node {
        let profile = Runtime::open(self.dir.path(), PASSWORD).unwrap();
        let handle = profile
            .start_with(self.transport.clone(), clock(), FAST)
            .unwrap();
        let mut node = Node {
            home: self,
            handle,
            public: None,
        };
        let public = node.public_address().await;
        node.public = Some(public);
        node
    }
}

struct Node {
    home: Home,
    handle: RuntimeHandle,
    public: Option<OnionAddress>,
}

impl Node {
    async fn public_address(&mut self) -> OnionAddress {
        let wait = async {
            loop {
                match self.handle.events.recv().await.expect("runtime stopped") {
                    Event::PublicAddress(address) => return address,
                    _ => continue,
                }
            }
        };
        timeout(s(60), wait).await.expect("no public address")
    }

    fn public(&self) -> OnionAddress {
        self.public.unwrap()
    }

    async fn quit(mut self) -> Home {
        self.handle.commands.send(Command::Quit).await.unwrap();
        while self.handle.events.recv().await.is_some() {}
        self.home
    }
}

/// A stranger's connection to `address`, opened for `purpose`.
async fn open(net: &MemNetwork, address: &OnionAddress, purpose: Purpose) -> DuplexStream {
    let transport = net.transport();
    let mut stream = transport
        .connect_once(address, IsolationToken::fresh(), s(30))
        .await
        .unwrap();
    write_frame(&mut stream, &encode_opening(purpose))
        .await
        .unwrap();
    stream
}

/// Nothing comes back but answers to `PeersWanted` (an empty `Peers`, a
/// directory link's answer once a minute since task 11), and the connection
/// stays open for `time`.
async fn stays_open(stream: &mut DuplexStream, time: Duration) -> bool {
    let end = Instant::now() + time;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match timeout(left, read_frame(stream)).await {
            Err(_) => return true,
            Ok(Ok(frame)) if matches!(decode_body(&frame), Ok(PublicBody::Peers(_))) => {}
            Ok(_) => return false,
        }
    }
}

/// The connection is closed within a second.
async fn is_cut(stream: &mut DuplexStream) -> bool {
    cut_within(stream, s(1)).await
}

/// The connection is closed within `time`, nothing received before.
async fn cut_within(stream: &mut DuplexStream, time: Duration) -> bool {
    matches!(timeout(time, read_frame(stream)).await, Ok(Err(_)))
}

#[tokio::test(start_paused = true)]
async fn the_public_address_changes_every_session() {
    let net = MemNetwork::new();
    let node = Home::new(net.transport(), "kenji").start().await;
    let first = node.public();
    assert_ne!(first, node.home.private);
    // Anyone reaches it, with no key.
    let mut stream = open(&net, &first, Purpose::Directory).await;
    assert!(stays_open(&mut stream, s(5)).await);

    let home = node.quit().await;
    let stranger = net.transport();
    let gone = stranger.connect_once(&first, IsolationToken::fresh(), s(30));
    assert!(gone.await.is_err());

    let node = home.start().await;
    let second = node.public();
    assert_ne!(second, first);
    assert_ne!(second, node.home.private);
    let mut stream = open(&net, &second, Purpose::Request).await;
    assert!(stays_open(&mut stream, s(5)).await);
}

#[tokio::test(start_paused = true)]
async fn a_flooding_public_link_is_cut() {
    let net = MemNetwork::new();
    let node = Home::new(net.transport(), "kenji").start().await;
    let address = node.public();

    // As many frames as a period takes, then as many again in the next.
    let ping = encode_body(&PublicBody::PeersWanted).unwrap();
    let mut stream = open(&net, &address, Purpose::Directory).await;
    for _ in 0..PUBLIC_FRAME_LIMIT {
        write_frame(&mut stream, &ping).await.unwrap();
    }
    assert!(stays_open(&mut stream, s(11)).await);
    for _ in 0..PUBLIC_FRAME_LIMIT {
        write_frame(&mut stream, &ping).await.unwrap();
    }
    assert!(stays_open(&mut stream, s(1)).await);
    // One more within the period.
    let _ = write_frame(&mut stream, &ping).await;
    assert!(is_cut(&mut stream).await);

    // A request link takes requests only (task 15): anything else is cut at
    // once, and no more requests than a knock and an admission need.
    let mut stream = open(&net, &address, Purpose::Request).await;
    write_frame(&mut stream, &encode_body(&live(0)).unwrap())
        .await
        .unwrap();
    assert!(is_cut(&mut stream).await);
    let mut stream = open(&net, &address, Purpose::Request).await;
    let items = PublicBody::Items(vec![unworked_item(1); 2]);
    write_frame(&mut stream, &encode_body(&items).unwrap())
        .await
        .unwrap();
    assert!(is_cut(&mut stream).await);
    let junk = encode_body(&PublicBody::Request(SealedRequest(vec![7; 64]))).unwrap();
    let mut stream = open(&net, &address, Purpose::Request).await;
    for _ in 0..=MAX_ADMISSION_PIECES {
        write_frame(&mut stream, &junk).await.unwrap();
    }
    assert!(stays_open(&mut stream, s(1)).await);
    let _ = write_frame(&mut stream, &junk).await;
    assert!(is_cut(&mut stream).await);

    // A frame over its bound is refused before it is read.
    let mut stream = open(&net, &address, Purpose::Directory).await;
    let len = u32::try_from(MAX_PUBLIC_FRAME_BYTES + 1).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    assert!(is_cut(&mut stream).await);
    // The service still takes others.
    let mut stream = open(&net, &address, Purpose::Directory).await;
    assert!(stays_open(&mut stream, s(1)).await);
    node.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_room_opening_is_refused_without_a_word() {
    let net = MemNetwork::new();
    let node = Home::new(net.transport(), "kenji").start().await;
    let sam = Identity::generate();
    // No public room yet: whatever the room, nothing comes back, not even the
    // identity of the node.
    let (_, frames) = PublicClientAuth::room(&sam, ListingId([8; 32]), node.public());
    let transport = net.transport();
    let mut stream = transport
        .connect_once(&node.public(), IsolationToken::fresh(), s(30))
        .await
        .unwrap();
    for frame in &frames {
        let _ = write_frame(&mut stream, frame).await;
    }
    assert!(is_cut(&mut stream).await);
    node.quit().await;
}

#[tokio::test(start_paused = true)]
async fn an_idle_public_link_is_cut_after_3_min() {
    let net = MemNetwork::new();
    let node = Home::new(net.transport(), "kenji").start().await;
    let ping = encode_body(&PublicBody::PeersWanted).unwrap();
    let mut busy = open(&net, &node.public(), Purpose::Directory).await;
    let mut idle = open(&net, &node.public(), Purpose::Directory).await;
    // Silent for 2 min 50 s: still there, then gone at 3 min.
    assert!(stays_open(&mut idle, s(170)).await);
    write_frame(&mut busy, &ping).await.unwrap();
    assert!(cut_within(&mut idle, s(15)).await);
    // Each frame gives a link 3 min more: the busy one, last heard at 2 min
    // 50 s, is there at 5 min 40 s, and long after.
    for _ in 0..2 {
        assert!(stays_open(&mut busy, s(160)).await);
        write_frame(&mut busy, &ping).await.unwrap();
    }
    assert!(stays_open(&mut busy, s(160)).await);
    assert!(cut_within(&mut busy, s(30)).await);
    node.quit().await;
}
