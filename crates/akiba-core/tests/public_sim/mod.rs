//! The simulator of `public_bench.rs`: the nodes, their overlays and the
//! search for the ids of the private rooms.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use crate::bench_model::{HopModel, Model, Report, secs};
use akiba_core::directory::{Directory, Offer};
use akiba_core::mesh::{Admit, AuthorRates, LinkInfo, Neighbours, Rules, Seen, admit};
use akiba_core::public_room::{Arrival, ProfileWorks, PublicChain, PublicLive, Taken};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{Beacon, Listing, ListingId, ListingKind, SignedBeacon, SignedListing};
use akiba_proto::message::{Body, Lifetime, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::pow::{
    ProfileWork, Work, fast_message_work_for_tests, fast_profile_work_for_tests,
    fast_request_work_for_tests,
};
use akiba_proto::presence::{Attendance, SignedAttendance};
use akiba_proto::public::{
    MAX_PEERS, OnionKey, PublicBody, PublicMessage, XWING_PUBLIC_LEN, XWingPublic, encode_body,
};
use akiba_proto::room::{RoomName, RoomState, Topic};
use akiba_tor::OnionIdentity;

/// The wall clock at the start of a run.
pub const T: u64 = 1_800_000_000_000;
/// A mesh plans again this often until the traffic starts.
pub const REPLAN: Duration = secs(15);
pub const RETRY: Duration = secs(15);
/// Listings are published and messages sent from here: the meshes are up.
pub const TRAFFIC: Duration = secs(60);
pub const END: Duration = secs(150);
/// Directory candidates a node knows, standing for its pool of peers.
pub const DIRECTORY_POOL: usize = 32;
/// Attendances sent when a link comes up (`runtime/public_rooms.rs`).
pub const LINK_ATTENDANCES: usize = 48;
/// The subject of the listings built here.
pub const SUBJECT: &str = "leaves of the morning";
pub const NICKS: [&str; 8] = [
    "kenji", "lina", "noor", "sam", "yuki", "orin", "mika", "tao",
];

pub fn wall(at: Duration) -> Timestamp {
    Timestamp(T + u64::try_from(at.as_millis()).expect("a short run"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Start {
        node: usize,
        overlay: usize,
    },
    Plan {
        node: usize,
        overlay: usize,
    },
    Up {
        caller: usize,
        callee: usize,
        overlay: usize,
    },
    Frame {
        from: usize,
        to: usize,
        overlay: usize,
        frame: usize,
    },
    Publish {
        listing: usize,
    },
    Send {
        message: usize,
    },
    /// The peers asked again once listings are out, as the runtime does
    /// after a silence.
    AskPeers,
    Flood {
        message: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    Public,
    Private,
}

impl Kind {
    pub fn rules(self) -> Rules {
        match self {
            Kind::Directory => Rules::Directory,
            Kind::Public => Rules::Public,
            Kind::Private => Rules::Private,
        }
    }
}

pub enum Content {
    Listing(Box<SignedListing>),
    Beacon(Box<SignedBeacon>),
    PeersWanted,
    Peers,
    Attendance(Box<SignedAttendance>),
    Public(usize),
    Private(usize),
}

/// What of a private room no outsider must receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Needle {
    /// The MLS group id, as drawn.
    GroupId,
    RoomId,
    /// The subject of an invisible room.
    Subject,
    /// The identity of a plain member.
    Member,
    /// The key of a member's onion service for this room.
    Service,
}

/// A needle found in the bytes of a frame.
#[derive(Clone, Copy)]
pub struct Hit {
    pub room: usize,
    pub what: Needle,
    /// The identity found, which its owner may show by its own act.
    pub member: Option<[u8; 32]>,
}

pub struct Frame {
    pub content: Content,
    /// What the node receives.
    pub bytes: Vec<u8>,
    /// The needles in `bytes`, searched at the first receipt: every needle
    /// is registered by then.
    pub hits: Option<Vec<Hit>>,
    /// Identities this frame shows by their own act.
    pub own: Vec<[u8; 32]>,
}

pub struct Public {
    pub id: ListingId,
    pub state: RoomState,
}

/// A private room: its group and who is in it.
pub struct Private {
    pub group: [u8; 32],
    pub subject: String,
    pub members: BTreeSet<usize>,
    /// The key of each member's onion service for this room, drawn for it
    /// alone, as the core does.
    pub services: BTreeMap<usize, [u8; 32]>,
}

pub struct Overlay {
    pub kind: Kind,
    pub members: Vec<usize>,
    /// The public or private room it is; 0 for the directory.
    pub room: usize,
    /// Whether attendances are said; without, every profile is known.
    pub attendance: bool,
}

/// One node in one overlay.
pub struct Peer {
    pub mesh: Option<Neighbours>,
    pub links: BTreeMap<usize, LinkInfo>,
    pub ringing: BTreeSet<usize>,
    pub not_before: HashMap<usize, Duration>,
    pub candidates: Vec<usize>,
    pub live: Option<Box<PublicLive>>,
    pub seen: Seen,
    pub authors: AuthorRates,
}

pub enum Sent {
    Public(Box<PublicMessage>),
    Private,
}

pub struct Message {
    pub overlay: usize,
    pub author: usize,
    pub body: Sent,
    pub sent_at: Duration,
    pub frame: usize,
}

#[derive(Default)]
pub struct Material {
    /// Frames and bytes received by nodes in no private room.
    pub frames: usize,
    pub bytes: usize,
    /// Needles received by a member of the room: the search finds them.
    pub member_hits: usize,
    /// Identities seen by a non-member in the member's own public acts.
    pub own_public: usize,
}

pub struct Sim {
    pub model: Model<Event>,
    pub ids: Vec<Identity>,
    pub bytes: Vec<[u8; 32]>,
    pub index: HashMap<[u8; 32], usize>,
    pub addresses: Vec<OnionKey>,
    pub overlays: Vec<Overlay>,
    pub peers: Vec<HashMap<usize, Peer>>,
    pub directories: Vec<Directory>,
    pub profiles: Vec<ProfileWorks>,
    pub publics: Vec<Public>,
    pub privates: Vec<Private>,
    /// The 32-byte strings no non-member must receive.
    pub needles: HashMap<[u8; 32], Vec<Hit>>,
    pub frames: Vec<Frame>,
    pub listings: Vec<(SignedListing, SignedBeacon)>,
    pub listing_frames: HashMap<ListingId, (usize, usize)>,
    pub attendance_frames: HashMap<(usize, PublicIdentity), usize>,
    pub messages: Vec<Message>,
    pub taken: HashMap<(usize, usize), Duration>,
    pub copies: HashMap<(usize, usize), usize>,
    /// Messages taken with leave to relay.
    pub relayed: HashSet<(usize, usize)>,
    /// When each node took each listing.
    pub listed_at: HashMap<(usize, ListingId), Duration>,
    /// What each non-member received: node, private room, needle.
    pub seen_outside: BTreeSet<(usize, usize, Needle)>,
    pub material: Material,
    /// When the last frame of each link, each way, arrives: a link is a
    /// stream, which keeps its order.
    pub arrivals: HashMap<(usize, usize, usize), Duration>,
    /// Whether each node is in a private room.
    pub in_private: Vec<bool>,
}

impl Sim {
    pub fn new(nodes: usize, seed: u8) -> Sim {
        fast_request_work_for_tests();
        fast_message_work_for_tests();
        fast_profile_work_for_tests();
        let mut sim = Sim {
            model: Model::new([seed; 32], HopModel::default()),
            ids: Vec::new(),
            bytes: Vec::new(),
            index: HashMap::new(),
            addresses: Vec::new(),
            overlays: Vec::new(),
            peers: (0..nodes).map(|_| HashMap::new()).collect(),
            directories: (0..nodes).map(|_| Directory::new()).collect(),
            profiles: (0..nodes).map(|_| ProfileWorks::new()).collect(),
            publics: Vec::new(),
            privates: Vec::new(),
            needles: HashMap::new(),
            frames: Vec::new(),
            listings: Vec::new(),
            listing_frames: HashMap::new(),
            attendance_frames: HashMap::new(),
            messages: Vec::new(),
            taken: HashMap::new(),
            copies: HashMap::new(),
            relayed: HashSet::new(),
            listed_at: HashMap::new(),
            seen_outside: BTreeSet::new(),
            material: Material::default(),
            arrivals: HashMap::new(),
            in_private: vec![false; nodes],
        };
        for node in 0..nodes {
            let identity = Identity::from_secret_bytes(&sim.model.draw());
            let bytes = identity.public().to_bytes();
            sim.index.insert(bytes, node);
            sim.bytes.push(bytes);
            sim.ids.push(identity);
            // A key of its own: an address is never an identity.
            let onion = Identity::from_secret_bytes(&sim.model.draw()).public();
            sim.addresses
                .push(OnionKey::from_bytes(&onion.to_bytes()).expect("a point"));
        }
        sim
    }

    // Overlays.

    pub fn overlay(
        &mut self,
        kind: Kind,
        members: Vec<usize>,
        room: usize,
        attendance: bool,
    ) -> usize {
        let o = self.overlays.len();
        for &node in &members {
            let others: Vec<usize> = members.iter().copied().filter(|n| *n != node).collect();
            let candidates = match kind {
                Kind::Directory => (0..DIRECTORY_POOL.min(others.len()))
                    .map(|_| others[self.model.below(others.len())])
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                _ => others,
            };
            let live =
                (kind == Kind::Public).then(|| Box::new(PublicLive::new(self.publics[room].id)));
            self.peers[node].insert(
                o,
                Peer {
                    mesh: None,
                    links: BTreeMap::new(),
                    ringing: BTreeSet::new(),
                    not_before: HashMap::new(),
                    candidates,
                    live,
                    seen: Seen::new(),
                    authors: AuthorRates::new(),
                },
            );
            let at = self.model.within(secs(10));
            self.model.at(at, Event::Start { node, overlay: o });
        }
        self.overlays.push(Overlay {
            kind,
            members,
            room,
            attendance,
        });
        o
    }

    pub fn directory(&mut self) -> usize {
        self.model.at(TRAFFIC + secs(10), Event::AskPeers);
        let all = (0..self.ids.len()).collect();
        self.overlay(Kind::Directory, all, 0, false)
    }

    /// A private room of `members`, its owner the first and its moderator the
    /// second.
    pub fn private_room(&mut self, members: Vec<usize>, listed: bool) -> usize {
        // Needles first: a frame is searched once, at its first receipt.
        debug_assert!(
            self.frames.iter().all(|f| f.hits.is_none()),
            "a private room made after a frame was received"
        );
        let room = self.privates.len();
        let group = self.model.draw();
        // 32 characters, the width of a needle.
        let subject = format!("private-room-subject-number-{room:04}");
        let services: BTreeMap<usize, [u8; 32]> = (members.iter())
            .map(|&node| {
                let service = OnionIdentity::from_seed(&self.model.draw());
                (node, service.address().to_bytes())
            })
            .collect();
        self.needle(group, room, Needle::GroupId, None);
        self.needle(RoomId::private(&group).0, room, Needle::RoomId, None);
        // A listed room's listing shows its subject.
        if !listed {
            let word = subject.as_bytes().try_into().expect("32 characters");
            self.needle(word, room, Needle::Subject, None);
        }
        for &service in services.values() {
            self.needle(service, room, Needle::Service, None);
        }
        // What a listing names is public: its owner and moderators.
        let named = if listed { 2 } else { 0 };
        for &node in members.iter().skip(named) {
            let member = self.bytes[node];
            self.needle(member, room, Needle::Member, Some(member));
        }
        for &node in &members {
            self.in_private[node] = true;
        }
        self.privates.push(Private {
            group,
            subject,
            members: members.iter().copied().collect(),
            services,
        });
        let overlay = self.overlay(Kind::Private, members.clone(), room, false);
        if listed {
            let word = word(ListingKind::Listed, room);
            self.list(ListingKind::Listed, word, SUBJECT, members[0], members[1]);
        }
        overlay
    }

    /// A public room of `members`, its owner the first, listed.
    pub fn public_room(&mut self, members: Vec<usize>, attendance: bool) -> usize {
        let room = self.publics.len();
        let (owner, moderator) = (members[0], members[1]);
        let word = word(ListingKind::Public, self.privates.len() + room);
        let listing = self.list(ListingKind::Public, word, SUBJECT, owner, moderator);
        let id = self.listings[listing].0.listing.id;
        let name = RoomName::parse(&format!("tea-house-{room}")).expect("a name");
        let genesis = RoomState::public(name, self.ids[owner].public());
        let state = PublicChain::new(id, genesis)
            .expect("a public room")
            .state()
            .clone();
        self.publics.push(Public { id, state });
        let o = self.overlay(Kind::Public, members.clone(), room, attendance);
        if attendance {
            for &node in &members {
                self.attend(o, node);
            }
        }
        o
    }

    /// A signed listing and its owner's beacon, to publish with [`TRAFFIC`].
    pub fn list(
        &mut self,
        kind: ListingKind,
        salt: [u8; 32],
        subject: &str,
        owner: usize,
        moderator: usize,
    ) -> usize {
        let number = self.listings.len();
        let by = &self.ids[owner];
        let id = ListingId::derive(&by.public(), &salt);
        let listing = SignedListing::solve_and_sign(
            by,
            Listing {
                id,
                salt,
                kind,
                name: RoomName::parse(&format!("room-{number}")).expect("a name"),
                topic: Topic::parse(subject).expect("a topic"),
                owner: by.public(),
                owner_nick: Nick::parse(NICKS[number % NICKS.len()]).expect("a nick"),
                moderators: vec![self.ids[moderator].public()],
                signed_at: wall(TRAFFIC),
                work: Work::from_bytes(&[0; 24]),
            },
        );
        let beacon = SignedBeacon::sign(
            by,
            Beacon {
                id,
                by: by.public(),
                at: wall(TRAFFIC),
                address: self.addresses[owner],
                contact_key: XWingPublic([3; XWING_PUBLIC_LEN]),
                present: (kind == ListingKind::Public).then_some(1),
            },
        );
        // Whom a listing names, it makes public, for a listed room as for a
        // public one. For the room it lists they are not needles; they may be
        // plain members of another private room.
        let own = vec![self.bytes[owner], self.bytes[moderator]];
        let l = self.frame(
            Content::Listing(Box::new(listing.clone())),
            encoded(&PublicBody::Listings(vec![listing.clone()])),
            own.clone(),
        );
        let b = self.frame(
            Content::Beacon(Box::new(beacon.clone())),
            encoded(&PublicBody::Beacons(vec![beacon.clone()])),
            own.into_iter().take(1).collect(),
        );
        self.listing_frames.insert(id, (l, b));
        let n = self.listings.len();
        self.listings.push((listing, beacon));
        let at = TRAFFIC + self.model.within(secs(1));
        self.model.at(at, Event::Publish { listing: n });
        n
    }

    pub fn attend(&mut self, o: usize, node: usize) {
        let room = self.overlays[o].room;
        let by = &self.ids[node];
        let signed = SignedAttendance::sign(
            by,
            Attendance {
                room: self.publics[room].id,
                by: by.public(),
                nick: Nick::parse(NICKS[node % NICKS.len()]).expect("a nick"),
                address: self.addresses[node],
                contact_key: XWingPublic([3; XWING_PUBLIC_LEN]),
                profile_work: ProfileWork::solve(&by.public()),
                at: wall(Duration::ZERO),
            },
        );
        let who = by.public();
        let frame = self.frame(
            Content::Attendance(Box::new(signed.clone())),
            encoded(&PublicBody::Attendance(Box::new(signed.clone()))),
            vec![self.bytes[node]],
        );
        self.attendance_frames.insert((o, who), frame);
        let peer = self.peers[node].get_mut(&o).expect("a member");
        let live = peer.live.as_mut().expect("a public room");
        live.offer_attendance(
            &signed,
            &self.publics[room].state,
            &mut self.profiles[node],
            wall(Duration::ZERO),
        )
        .expect("our own attendance");
    }

    /// A message of `author` in overlay `o`, to be sent at `at`.
    pub fn message(&mut self, o: usize, author: usize, at: Duration) -> usize {
        let n = self.messages.len();
        let (kind, room) = (self.overlays[o].kind, self.overlays[o].room);
        let (body, frame) = match kind {
            Kind::Public => {
                let signed = SignedMessage::sign(
                    &self.ids[author],
                    RoomId::public(&self.publics[room].id),
                    wall(at),
                    MessageMode::Ephemeral(Lifetime::DEFAULT),
                    Body::Text(format!("cup {n}")),
                )
                .expect("a message");
                let message = PublicMessage::solve(signed);
                let body = PublicBody::Live {
                    key: message.msg.key(),
                    msg: Box::new(message.clone()),
                };
                let own = vec![self.bytes[author]];
                let frame = self.frame(Content::Public(n), encoded(&body), own);
                let who = self.ids[author].public();
                let work = ProfileWork::solve(&who);
                if !self.overlays[o].attendance {
                    for &node in &self.overlays[o].members {
                        self.profiles[node].trust(&who, &work);
                    }
                }
                (Sent::Public(Box::new(message)), frame)
            }
            _ => {
                let private = &self.privates[room];
                let mut bytes = private.group.to_vec();
                bytes.extend(RoomId::private(&private.group).0);
                bytes.extend(private.subject.as_bytes());
                bytes.extend(private.services[&author]);
                bytes.extend(self.bytes[author]);
                // Its author shows itself to those it shares this room with, who
                // may not share its other rooms. The ids of this room stay
                // needles for all.
                let own = vec![self.bytes[author]];
                let frame = self.frame(Content::Private(n), bytes, own);
                (Sent::Private, frame)
            }
        };
        self.messages.push(Message {
            overlay: o,
            author,
            body,
            sent_at: at,
            frame,
        });
        n
    }

    /// `count` messages in `o`, 500 ms apart, each from another member.
    pub fn burst(&mut self, o: usize, count: usize) -> Vec<usize> {
        let members = self.overlays[o].members.clone();
        let first = self.model.below(members.len());
        (0..count)
            .map(|i| {
                let at = TRAFFIC + secs(5) + Duration::from_millis(500) * i as u32;
                let message = self.message(o, members[(first + i) % members.len()], at);
                self.model.at(at, Event::Send { message });
                message
            })
            .collect()
    }

    // Frames.

    pub fn needle(&mut self, word: [u8; 32], room: usize, what: Needle, member: Option<[u8; 32]>) {
        let hit = Hit { room, what, member };
        self.needles.entry(word).or_default().push(hit);
    }

    pub fn frame(&mut self, content: Content, bytes: Vec<u8>, own: Vec<[u8; 32]>) -> usize {
        self.frames.push(Frame {
            content,
            bytes,
            hits: None,
            own,
        });
        self.frames.len() - 1
    }

    pub fn send(&mut self, from: usize, to: usize, overlay: usize, frame: usize) {
        let at = self.model.now + self.model.hop();
        let last = self.arrivals.entry((from, to, overlay)).or_default();
        *last = at.max(*last);
        self.model.at(
            *last,
            Event::Frame {
                from,
                to,
                overlay,
                frame,
            },
        );
    }

    pub fn relay(&mut self, node: usize, o: usize, frame: usize, but: Option<usize>) {
        let links: Vec<usize> = self.peers[node][&o].links.keys().copied().collect();
        for to in links {
            if Some(to) != but {
                self.send(node, to, o, frame);
            }
        }
    }

    /// What a node sees of the private rooms in a frame it receives.
    pub fn observe(&mut self, node: usize, frame: usize) {
        let frame = &mut self.frames[frame];
        if !self.in_private[node] {
            self.material.frames += 1;
            self.material.bytes += frame.bytes.len();
        }
        let hits = frame.hits.get_or_insert_with(|| {
            (frame.bytes.windows(32))
                .filter_map(|w| self.needles.get(w))
                .flatten()
                .copied()
                .collect()
        });
        for hit in hits.iter() {
            if self.privates[hit.room].members.contains(&node) {
                self.material.member_hits += 1;
            } else if hit.member.is_some_and(|m| frame.own.contains(&m)) {
                self.material.own_public += 1;
            } else {
                self.seen_outside.insert((node, hit.room, hit.what));
            }
        }
    }

    // Events.

    pub fn run(&mut self, until: Duration) {
        while let Some(event) = self.model.next(until) {
            self.step(event);
        }
    }

    pub fn step(&mut self, event: Event) {
        match event {
            Event::Start { node, overlay } => {
                let seed = self.model.draw();
                let now = self.model.now;
                let peer = self.peers[node].get_mut(&overlay).expect("a member");
                peer.mesh = Some(Neighbours::new(seed, now));
                self.plan(node, overlay);
                self.model.after(REPLAN, Event::Plan { node, overlay });
            }
            Event::Plan { node, overlay } => {
                self.plan(node, overlay);
                if self.model.now + REPLAN < TRAFFIC {
                    self.model.after(REPLAN, Event::Plan { node, overlay });
                }
            }
            Event::Up {
                caller,
                callee,
                overlay,
            } => self.up(caller, callee, overlay),
            Event::Frame {
                from,
                to,
                overlay,
                frame,
            } => {
                // A link let go loses what was on its way.
                if self.peers[to][&overlay].links.contains_key(&from) {
                    self.observe(to, frame);
                    self.receive(from, to, overlay, frame);
                }
            }
            Event::Publish { listing } => {
                let (listing, beacon) = self.listings[listing].clone();
                let node = self.index[&listing.listing.owner.to_bytes()];
                let (id, now) = (listing.listing.id, self.model.now);
                let (l, b) = self.listing_frames[&id];
                let directory = &mut self.directories[node];
                assert_eq!(directory.offer_listing(listing, wall(now)), Offer::New);
                assert_eq!(directory.offer_beacon(beacon, wall(now)), Offer::New);
                self.listed_at.insert((node, id), now);
                // The directory is the first overlay.
                self.relay(node, 0, l, None);
                self.relay(node, 0, b, None);
            }
            Event::Send { message } => {
                let m = &self.messages[message];
                let (node, o, frame) = (m.author, m.overlay, m.frame);
                let mono = self.model.now;
                self.taken.insert((node, message), mono);
                let peer = self.peers[node].get_mut(&o).expect("a member");
                match &m.body {
                    Sent::Public(msg) => {
                        let live = peer.live.as_mut().expect("a public room");
                        live.take_own(msg, mono);
                    }
                    Sent::Private => peer.seen.insert(msg_key(message, self.bytes[node]), mono),
                }
                self.relay(node, o, frame, None);
            }
            Event::AskPeers => {
                for node in 0..self.ids.len() {
                    let called: Vec<usize> = (self.peers[node][&0].links.iter())
                        .filter(|(_, link)| link.called)
                        .map(|(to, _)| *to)
                        .collect();
                    for to in called {
                        self.ask_peers(node, to);
                    }
                }
            }
            Event::Flood { message } => {
                let m = &self.messages[message];
                let (node, o, frame) = (m.author, m.overlay, m.frame);
                self.relay(node, o, frame, None);
            }
        }
    }

    pub fn plan(&mut self, node: usize, o: usize) {
        let now = self.model.now;
        let seed = self.model.draw();
        let rules = self.overlays[o].kind.rules();
        let bytes = &self.bytes;
        let peer = self.peers[node].get_mut(&o).expect("a member");
        let Some(mesh) = peer.mesh.as_mut() else {
            return;
        };
        let mut members: Vec<[u8; 32]> = (peer.candidates.iter())
            .filter(|n| !peer.links.contains_key(n) && !peer.ringing.contains(n))
            .filter(|n| peer.not_before.get(n).is_none_or(|at| now >= *at))
            .map(|n| bytes[*n])
            .collect();
        let ringing: Vec<[u8; 32]> = peer.ringing.iter().map(|n| bytes[*n]).collect();
        members.extend(peer.links.keys().map(|n| bytes[*n]));
        members.extend(&ringing);
        let linked: Vec<LinkInfo> = peer.links.values().copied().collect();
        let plan = mesh.plan_with(rules, &members, &linked, &ringing, now, || seed);
        if let Some(closed) = plan.close.map(|b| self.index[&b]) {
            self.peers[node]
                .get_mut(&o)
                .expect("it")
                .links
                .remove(&closed);
            let other = self.peers[closed].get_mut(&o).expect("it");
            other.links.remove(&node);
        }
        for callee in plan.call.iter().map(|b| self.index[b]) {
            self.peers[node]
                .get_mut(&o)
                .expect("it")
                .ringing
                .insert(callee);
            let delay = self.model.hops(2);
            self.model.after(
                delay,
                Event::Up {
                    caller: node,
                    callee,
                    overlay: o,
                },
            );
        }
    }

    /// The call of `caller` reaches `callee`: taken or refused, as the
    /// runtime does for each kind.
    pub fn up(&mut self, caller: usize, callee: usize, o: usize) {
        let now = self.model.now;
        let kind = self.overlays[o].kind;
        let rules = kind.rules();
        self.peers[caller]
            .get_mut(&o)
            .expect("it")
            .ringing
            .remove(&callee);
        let them = &self.peers[callee][&o];
        if them.links.contains_key(&caller) {
            return;
        }
        let others: Vec<LinkInfo> = them.links.values().copied().collect();
        let refused = match kind {
            Kind::Private => admit(&others, false) == Admit::Refuse,
            _ => {
                let incoming = others.iter().filter(|l| !l.called).count();
                incoming >= rules.max_incoming() || !rules.accepts(others.len())
            }
        };
        if refused {
            let me = self.peers[caller].get_mut(&o).expect("it");
            me.not_before.insert(callee, now + RETRY);
            return;
        }
        for (a, b, called) in [(caller, callee, true), (callee, caller, false)] {
            let link = LinkInfo {
                peer: self.bytes[b],
                called,
                since: now,
            };
            self.peers[a].get_mut(&o).expect("it").links.insert(b, link);
        }
        match kind {
            Kind::Directory => {
                self.greet_directory(caller, callee);
                self.greet_directory(callee, caller);
                self.ask_peers(caller, callee);
            }
            Kind::Public if self.overlays[o].attendance => {
                for (from, to) in [(caller, callee), (callee, caller)] {
                    let live = self.peers[from][&o].live.as_ref().expect("a public room");
                    let frames: Vec<usize> = (live.attendances(wall(now)).into_iter())
                        .take(LINK_ATTENDANCES)
                        .map(|a| self.attendance_frames[&(o, a.attendance.by)])
                        .collect();
                    for frame in frames {
                        self.send(from, to, o, frame);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn ask_peers(&mut self, from: usize, to: usize) {
        let wanted = encoded(&PublicBody::PeersWanted);
        let frame = self.frame(Content::PeersWanted, wanted, Vec::new());
        self.send(from, to, 0, frame);
    }

    /// Every listing held, then every beacon.
    pub fn greet_directory(&mut self, from: usize, to: usize) {
        let now = wall(self.model.now);
        let directory = &self.directories[from];
        let mut frames: Vec<usize> = (directory.listing_ids().into_iter())
            .map(|id| self.listing_frames[&id].0)
            .collect();
        frames.extend(
            (directory.beacon_keys(now).into_iter()).map(|(id, _)| self.listing_frames[&id].1),
        );
        for frame in frames {
            self.send(from, to, 0, frame);
        }
    }

    pub fn receive(&mut self, from: usize, to: usize, o: usize, frame: usize) {
        let now = self.model.now;
        match &self.frames[frame].content {
            Content::Listing(listing) => {
                let id = listing.listing.id;
                let offer = self.directories[to].offer_listing((**listing).clone(), wall(now));
                assert!(!matches!(offer, Offer::Refused(_)), "{offer:?}");
                if offer == Offer::New {
                    self.listed_at.insert((to, id), now);
                    self.relay(to, o, frame, Some(from));
                }
            }
            Content::Beacon(beacon) => {
                let offer = self.directories[to].offer_beacon((**beacon).clone(), wall(now));
                if offer == Offer::New {
                    self.relay(to, o, frame, Some(from));
                }
            }
            Content::PeersWanted => {
                let peers: Vec<OnionKey> = (self.directories[to].entries(wall(now)).into_iter())
                    .flat_map(|e| e.announcers.into_iter().map(|b| b.address))
                    .take(MAX_PEERS)
                    .collect();
                let bytes = encoded(&PublicBody::Peers(peers));
                let reply = self.frame(Content::Peers, bytes, Vec::new());
                self.send(to, from, o, reply);
            }
            Content::Peers => {}
            Content::Attendance(attendance) => {
                let room = self.overlays[o].room;
                let peer = self.peers[to].get_mut(&o).expect("a member");
                let live = peer.live.as_mut().expect("a public room");
                let offer = live.offer_attendance(
                    attendance,
                    &self.publics[room].state,
                    &mut self.profiles[to],
                    wall(now),
                );
                if offer.is_ok() {
                    self.relay(to, o, frame, Some(from));
                }
            }
            &Content::Public(message) => {
                *self.copies.entry((to, message)).or_default() += 1;
                let Sent::Public(msg) = &self.messages[message].body else {
                    unreachable!("a public frame");
                };
                let room = self.overlays[o].room;
                let peer = self.peers[to].get_mut(&o).expect("a member");
                let live = peer.live.as_mut().expect("a public room");
                let taken = live.take_message(
                    &self.publics[room].state,
                    &self.profiles[to],
                    msg,
                    Arrival::live(wall(now), now),
                );
                if taken == Taken::Relay {
                    self.taken.insert((to, message), now);
                    self.relayed.insert((to, message));
                    self.relay(to, o, frame, Some(from));
                } else if taken == Taken::Keep {
                    self.taken.insert((to, message), now);
                }
            }
            &Content::Private(message) => {
                *self.copies.entry((to, message)).or_default() += 1;
                let author = self.messages[message].author;
                let who = self.ids[author].public();
                let key = msg_key(message, self.bytes[author]);
                let peer = self.peers[to].get_mut(&o).expect("a member");
                if peer.seen.contains(&key, now) {
                    return;
                }
                peer.seen.insert(key, now);
                self.taken.insert((to, message), now);
                if peer.authors.hit_under(Rules::Private, &who, now) {
                    self.relay(to, o, frame, Some(from));
                }
            }
        }
    }

    // What came of it.

    /// Over `messages`, among the members of their overlay but the author.
    pub fn report(&self, messages: &[usize]) -> Report {
        let (mut wanted, mut delays, mut copies) = (0usize, Vec::new(), 0usize);
        for &m in messages {
            let message = &self.messages[m];
            for &node in &self.overlays[message.overlay].members {
                if node == message.author {
                    continue;
                }
                wanted += 1;
                if let Some(at) = self.taken.get(&(node, m)) {
                    delays.push(at.saturating_sub(message.sent_at));
                    copies += self.copies.get(&(node, m)).copied().unwrap_or(0);
                }
            }
        }
        let mut report = Report::of(delays, wanted, copies);
        report.outsiders_reached = (self.taken.keys())
            .filter(|(node, m)| {
                !self.overlays[self.messages[*m].overlay]
                    .members
                    .contains(node)
            })
            .count();
        let pairs: BTreeSet<(usize, usize)> = (self.seen_outside.iter())
            .map(|&(node, room, _)| (node, room))
            .collect();
        report.outsider_ids_seen = pairs.len();
        report.directory_converged = self.converged();
        report
    }

    /// The longest time for a listing to reach every node; [`Duration::MAX`]
    /// if one never did.
    pub fn converged(&self) -> Duration {
        let mut worst = Duration::ZERO;
        for (listing, _) in &self.listings {
            for node in 0..self.ids.len() {
                let at = self.listed_at.get(&(node, listing.listing.id));
                let after = at.map_or(Duration::MAX, |at| at.saturating_sub(TRAFFIC));
                worst = worst.max(after);
            }
        }
        worst
    }

    pub fn print_material(&self, name: &str) {
        let m = &self.material;
        println!(
            "{name}: outside every private room {} frames, {} bytes received; \
             ids received by members {}, identities outsiders saw in their \
             owner's own acts {}",
            m.frames, m.bytes, m.member_hits, m.own_public
        );
    }
}

/// What the core writes on the wire for `body`.
pub fn encoded(body: &PublicBody) -> Vec<u8> {
    encode_body(body).expect("a bounded body")
}

/// The key under which a private message is deduplicated.
pub fn msg_key(message: usize, author: [u8; 32]) -> akiba_proto::message::MessageKey {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&(message as u64).to_le_bytes());
    akiba_proto::message::MessageKey {
        author: PublicIdentity::from_bytes(&author).expect("an identity"),
        id: akiba_proto::message::MessageId(id),
    }
}

/// The salt of the `n`th listing of its kind.
pub fn word(kind: ListingKind, n: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[..8].copy_from_slice(&(n as u64).to_le_bytes());
    word[8] = u8::from(kind == ListingKind::Listed);
    word
}
