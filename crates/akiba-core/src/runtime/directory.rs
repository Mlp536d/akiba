//! The directory in the runtime (plan 5, decisions 14 and 15): the anonymous
//! links to other sessions' public services, what goes over them, and the
//! rooms this node announces.
//!
//! - This node calls [`DIRECTORY_NEIGHBOURS`](crate::mesh::DIRECTORY_NEIGHBOURS)
//!   peers, in the order and with the rotation of the private rooms' mesh,
//!   and takes as many links that come in: 12 at most in all. It learns
//!   peers from the addresses of the beacons it holds, from `Peers` answers,
//!   from its contacts and from the person ([`peers`]).
//! - A link that opens gets, from each side, its listings then its beacons.
//!   Whatever is new afterwards goes to every other link. Each link sends at
//!   most [`DIRECTORY_FRAMES`] frames per period, two thirds of what the other
//!   side takes, so that a node never gets its own link cut.
//! - The side that called sends [`PublicBody::PeersWanted`] when the link
//!   opens, then when nothing left for [`KEEP_ALIVE`]: the side called cuts a
//!   link silent for 3 min, and answers with [`PublicBody::Peers`].
//! - The owner of a listed room signs its listing at each session and each
//!   change, its work solved beside the runtime; the owner and the moderators
//!   send a beacon every minute while the public service is up.
//!
//! Nothing of it is written to disk. Logs never hold a room, a name or an
//! address.

use std::collections::VecDeque;

use akiba_proto::identity::Fingerprint;
use akiba_proto::listing::{Beacon, Listing, ListingId, ListingKind, SignedBeacon, SignedListing};
use akiba_proto::pow::{self, Effort, Work};
use akiba_proto::presence::PRESENCE_PERIOD;
use akiba_proto::public::{
    MAX_PUBLIC_BATCH, MAX_PUBLIC_FRAME_BYTES, OnionKey, PublicBody, Purpose,
};
use akiba_proto::room::{RoomName, Topic};

use super::*;
use crate::directory::peers::{Candidates, Pooled, Source, choose};
use crate::directory::{Directory, Entry, Offer};
use crate::mesh::{LinkInfo, Neighbours, ROTATE_PERIOD, Rules};
use crate::public_link::PUBLIC_FRAME_LIMIT;
use crate::session::Rate;

/// Frames a directory link sends per period at most: the other side cuts one
/// past [`PUBLIC_FRAME_LIMIT`], and frames can arrive closer than they left.
const DIRECTORY_FRAMES: usize = PUBLIC_FRAME_LIMIT * 2 / 3;
/// Frames waiting in a link's write queue past which nothing more is put in
/// it: the circuit drains them first. The queue holds 256, and cuts past it.
const MAX_PENDING: usize = 32;
/// What a body takes besides its listings or beacons: version, kind, count.
const BODY_OVERHEAD: usize = 16;
/// The side that called keeps the link alive past this silence.
const KEEP_ALIVE: Duration = Duration::from_secs(60);
/// Calls to directory peers running at once.
const MAX_DIRECTORY_CALLS: usize = 3;
/// Before calling a peer again: after a link or a first failure, then twice
/// as long after each failure in a row, up to [`DIRECTORY_LATE`].
const DIRECTORY_SOON: Duration = Duration::from_secs(15);
const DIRECTORY_LATE: Duration = Duration::from_secs(10 * 60);
/// A peer that answered it had all the links it takes.
const DIRECTORY_BUSY: Duration = Duration::from_secs(2 * 60);
/// One attempt per call: the pauses above are the retries.
const DIRECTORY_CALL: RetryPolicy = RetryPolicy {
    attempt_timeout: Duration::from_secs(20),
    first_pause: Duration::from_secs(20),
    max_pause: Duration::from_secs(20),
    deadline: Duration::from_secs(20),
};
/// An owner signs its listing again past this age, well before others drop it.
const RESIGN_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Between two works of one listing: 3 s of work each.
const RESOLVE_PAUSE: Duration = Duration::from_secs(10 * 60);
/// Calls failed in a row past which a candidate is forgotten: an address
/// renewed with its session answers no more.
const FORGET_AFTER: u32 = 3;

mod peers;

/// What this node does for a room of the directory.
// Kept unboxed: one per room announced, a few at most.
#[allow(clippy::large_enum_variant)]
enum Role {
    /// Signs its listing: `solving` the work of this draft, if any.
    Owner {
        draft: Listing,
        solving: Option<u64>,
        /// When the last work was started.
        started: Option<Duration>,
        signed: Option<SignedListing>,
    },
    /// Only sends beacons, once the owner's listing names it.
    Moderator,
}

struct Announced {
    role: Role,
    /// The last beacon sent.
    beacon: Option<Duration>,
}

#[derive(Default)]
struct DirectoryCall {
    /// End of the last attempt or link.
    ended: Option<Duration>,
    /// Attempts failed in a row.
    failures: u32,
    not_before: Duration,
    running: Option<(u64, Task)>,
}

impl DirectoryCall {
    fn turn(&self) -> Option<Duration> {
        let pause = DIRECTORY_SOON.saturating_mul(1 << self.failures.saturating_sub(1).min(8));
        let pause = pause.min(DIRECTORY_LATE);
        self.ended.map(|ended| (ended + pause).max(self.not_before))
    }
}

/// A directory link, either way, and what it still has to send.
struct DirectoryLink {
    /// The address called; `None` for a link that came in: nobody says who.
    peer: Option<OnionAddress>,
    since: Duration,
    sent: Rate,
    last_sent: Duration,
    listings: VecDeque<ListingId>,
    beacons: VecDeque<(ListingId, PublicIdentity)>,
    queued: HashSet<(ListingId, Option<PublicIdentity>)>,
    /// This side sent `PeersWanted` and no `Peers` came since: only then is
    /// an answer taken.
    asked: bool,
    /// The last `PeersWanted` of the other side taken: one per minute.
    asked_at: Option<Duration>,
}

impl DirectoryLink {
    fn new(peer: Option<OnionAddress>, now: Duration) -> DirectoryLink {
        DirectoryLink {
            peer,
            since: now,
            sent: Rate::default(),
            last_sent: now,
            listings: VecDeque::new(),
            beacons: VecDeque::new(),
            queued: HashSet::new(),
            asked: false,
            asked_at: None,
        }
    }

    fn queue_listing(&mut self, id: ListingId) {
        if self.queued.insert((id, None)) {
            self.listings.push_back(id);
        }
    }

    fn queue_beacon(&mut self, id: ListingId, by: PublicIdentity) {
        if self.queued.insert((id, Some(by))) {
            self.beacons.push_back((id, by));
        }
    }

    /// The next frame's body, from what is queued: listings before beacons,
    /// as many as one frame takes.
    fn next_body(&mut self, book: &Directory) -> Option<PublicBody> {
        let room = MAX_PUBLIC_FRAME_BYTES - BODY_OVERHEAD;
        let mut size = 0;
        let mut listings = Vec::new();
        while let Some(id) = self.listings.front().copied() {
            let Some(listing) = book.listing(&id) else {
                self.listings.pop_front();
                self.queued.remove(&(id, None));
                continue;
            };
            let len = listing.encode().len();
            if listings.len() >= MAX_PUBLIC_BATCH || size + len > room {
                break;
            }
            size += len;
            listings.push(listing.clone());
            self.listings.pop_front();
            self.queued.remove(&(id, None));
        }
        if !listings.is_empty() {
            return Some(PublicBody::Listings(listings));
        }
        let mut beacons = Vec::new();
        while let Some((id, by)) = self.beacons.front().copied() {
            let Some(beacon) = book.beacon(&id, &by) else {
                self.beacons.pop_front();
                self.queued.remove(&(id, Some(by)));
                continue;
            };
            let len = beacon.encode().len();
            if beacons.len() >= MAX_PUBLIC_BATCH || size + len > room {
                break;
            }
            size += len;
            beacons.push(beacon.clone());
            self.beacons.pop_front();
            self.queued.remove(&(id, Some(by)));
        }
        (!beacons.is_empty()).then_some(PublicBody::Beacons(beacons))
    }
}

/// The address the person pasted last, and its link once open: it counts as
/// answered only once a body of the directory comes on it.
struct Pasted {
    address: OnionAddress,
    link: Option<u64>,
    since: Duration,
}

/// The directory and its links, for the session.
pub(super) struct DirectoryRun {
    book: Directory,
    announced: HashMap<ListingId, Announced>,
    /// Peers learnt, besides those the beacons give.
    candidates: Candidates,
    /// The address the person pasted last, until it answers or fails.
    pasted: Option<Pasted>,
    calls: HashMap<OnionAddress, DirectoryCall>,
    /// By connection.
    links: HashMap<u64, DirectoryLink>,
    mesh: Neighbours,
    next_solve: u64,
    /// When a link that came in last went for another: once per
    /// [`ROTATE_PERIOD`] at most, so a burst of callers takes one place only.
    rotated: Option<Duration>,
}

impl DirectoryRun {
    /// What this node knows of the directory.
    pub(super) fn book(&self) -> &Directory {
        &self.book
    }

    pub(super) fn new(now: Duration) -> DirectoryRun {
        DirectoryRun {
            book: Directory::new(),
            announced: HashMap::new(),
            candidates: Candidates::new(),
            pasted: None,
            calls: HashMap::new(),
            links: HashMap::new(),
            mesh: Neighbours::new(*crate::random::<32>(), now),
            next_solve: 0,
            rotated: None,
        }
    }

    fn incoming(&self) -> usize {
        self.links.values().filter(|l| l.peer.is_none()).count()
    }

    /// The addresses of the links this node called: its neighbours.
    fn neighbours(&self) -> Vec<OnionAddress> {
        self.links.values().filter_map(|l| l.peer).collect()
    }

    /// Linked or called now: never forgotten for another.
    fn busy(&self) -> HashSet<OnionAddress> {
        let mut busy: HashSet<OnionAddress> = self.neighbours().into_iter().collect();
        let calls = self.calls.iter().filter(|(_, c)| c.running.is_some());
        busy.extend(calls.map(|(peer, _)| *peer));
        busy
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Rooms announced here.

    /// Lists a room this node owns, or lists it again after a change: its
    /// listing is signed once its work is solved, beside the runtime. `salt`
    /// is drawn once, when the room is first listed, and kept with it: the
    /// identifier returned is made from it and this node's identity. Public
    /// and listed rooms call it (tasks 12 and 15).
    pub(super) fn list_room(
        &mut self,
        salt: [u8; 32],
        kind: ListingKind,
        name: RoomName,
        topic: Topic,
        moderators: Vec<PublicIdentity>,
    ) -> ListingId {
        let me = self.local.me();
        let id = ListingId::derive(&me, &salt);
        let mut seen = HashSet::from([me]);
        let mut moderators = moderators;
        moderators.retain(|m| seen.insert(*m));
        moderators.truncate(akiba_proto::listing::MAX_MODERATORS);
        // The same draft already: its work goes on, not started again.
        if let Some(Announced {
            role: Role::Owner { draft, .. },
            ..
        }) = self.directory.announced.get(&id)
            && draft.kind == kind
            && draft.name == name
            && draft.topic == topic
            && draft.moderators == moderators
        {
            return id;
        }
        let draft = Listing {
            id,
            salt,
            kind,
            name,
            topic,
            owner: me,
            owner_nick: self.local.profile.nick.clone(),
            moderators,
            signed_at: self.local.clock.wall(),
            work: Work::from_bytes(&[0u8; pow::WORK_BYTES]),
        };
        // What others would not read is never sent: a nick saved under the
        // rules of plan 2 may not pass those of a received one.
        let check = SignedListing::sign(&self.local.profile.identity, draft.clone());
        if SignedListing::decode(&check.encode()).is_err() {
            warn!("room not listed: its listing would not read");
            return id;
        }
        let (signed, beacon) = match self.directory.announced.remove(&id) {
            Some(Announced {
                role: Role::Owner { signed, .. },
                beacon,
            }) => (signed, beacon),
            _ => (None, None),
        };
        let role = Role::Owner {
            draft,
            solving: None,
            started: None,
            signed,
        };
        self.directory
            .announced
            .insert(id, Announced { role, beacon });
        // A copy heard before this node listed it: its own from now on.
        self.directory.book.follow(&id);
        self.solve_listing(id);
        id
    }

    /// The one room of this kind the directory shows by this name; `owner`:
    /// the fingerprint of its owner, when several bear it.
    pub(super) fn entry_named(
        &self,
        kind: ListingKind,
        name: &RoomName,
        owner: Option<Fingerprint>,
    ) -> Result<Entry, UserError> {
        let mut entries: Vec<_> = (self.directory.book().entries(self.local.clock.wall()))
            .into_iter()
            .filter(|e| e.listing.kind == kind && e.listing.name == *name)
            .filter(|e| owner.is_none_or(|f| e.listing.owner.fingerprint() == f))
            .collect();
        match entries.len() {
            0 => Err(UserError::NoSuchRoom),
            1 => Ok(entries.remove(0)),
            _ => Err(UserError::AmbiguousRoom(entries)),
        }
    }

    /// The room of this kind the directory shows under the listing `id`.
    pub(super) fn entry_of(&self, kind: ListingKind, id: ListingId) -> Result<Entry, UserError> {
        (self
            .directory
            .book()
            .entries(self.local.clock.wall())
            .into_iter())
        .find(|e| e.listing.kind == kind && e.listing.id == id)
        .ok_or(UserError::NoSuchRoom)
    }

    /// Announces a room this node moderates, once its owner's listing names
    /// it.
    pub(super) fn announce_room(&mut self, id: ListingId) {
        let announced = Announced {
            role: Role::Moderator,
            beacon: None,
        };
        self.directory.announced.entry(id).or_insert(announced);
    }

    /// Whether a listing of this node is still being solved.
    pub(super) fn listing_pending(&self, id: &ListingId) -> bool {
        matches!(
            self.directory.announced.get(id),
            Some(Announced {
                role: Role::Owner {
                    solving: Some(_),
                    ..
                },
                ..
            })
        )
    }

    /// No longer announces this room: what others hold of it ends with time.
    pub(super) fn unlist_room(&mut self, id: &ListingId) {
        let removed = self.directory.announced.remove(id);
        // Its own listing is followed no more, unless the room still is.
        if matches!(
            removed,
            Some(Announced {
                role: Role::Owner { .. },
                ..
            })
        ) && !self.public_rooms.follows(id)
        {
            self.directory.book.unfollow(id);
        }
    }

    /// Solves the work of the draft of `id` beside the runtime, dated now.
    fn solve_listing(&mut self, id: ListingId) {
        let number = self.directory.next_solve;
        self.directory.next_solve += 1;
        let (now, wall) = (self.now(), self.local.clock.wall());
        let Some(Announced {
            role:
                Role::Owner {
                    draft,
                    solving,
                    started,
                    ..
                },
            ..
        }) = self.directory.announced.get_mut(&id)
        else {
            return;
        };
        draft.signed_at = wall;
        *solving = Some(number);
        *started = Some(now);
        let challenge = draft.challenge(akiba_proto::PROTOCOL_VERSION);
        let inbox = self.inbox.clone();
        tokio::task::spawn_blocking(move || {
            let work = pow::solve(&challenge, Effort::Request);
            let _ = inbox.blocking_send(Inbox::ListingWork(id, number, work));
        });
    }

    pub(super) fn on_listing_work(&mut self, id: ListingId, number: u64, work: Work) {
        let identity = &self.local.profile.identity;
        let Some(Announced {
            role:
                Role::Owner {
                    draft,
                    solving,
                    signed,
                    ..
                },
            beacon,
        }) = self.directory.announced.get_mut(&id)
        else {
            return;
        };
        // A later change is being solved: this one is stale.
        if *solving != Some(number) {
            return;
        }
        *solving = None;
        let mut listing = draft.clone();
        listing.work = work;
        let listing = SignedListing::sign(identity, listing);
        *signed = Some(listing.clone());
        // Announced again at once, with the listing.
        *beacon = None;
        let wall = self.local.clock.wall();
        // On the followed path: no flood keeps it out of this node's book.
        match self.directory.book.offer_followed(listing.clone(), wall) {
            Offer::New => {
                debug!("own listing signed");
                self.relay(None, &[id], &[]);
            }
            offer => warn!(?offer, "own listing not taken"),
        }
        self.public_listing_signed(&listing);
        self.send_beacons();
    }

    /// The room of `listing` is followed from now on: its entry is marked so,
    /// offered if none is held.
    pub(super) fn follow_listing(&mut self, listing: SignedListing) {
        if !self.directory.book.follow(&listing.listing.id) {
            self.offer_kept_listing(listing);
        }
    }

    /// The room of `id` is followed no more.
    pub(super) fn unfollow_listing(&mut self, id: &ListingId) {
        self.directory.book.unfollow(id);
    }

    /// A listing kept with a room followed, offered to this node's own
    /// directory, as one received: checked again, dropped past its
    /// 30 days. So a moderator that restarts while the owner is away still
    /// announces the room.
    pub(super) fn offer_kept_listing(&mut self, listing: SignedListing) {
        let wall = self.local.clock.wall();
        let offer = self.directory.book.offer_followed(listing, wall);
        if offer != Offer::New {
            debug!(?offer, "kept listing not taken");
        }
    }

    /// The beacons due, of every room announced here, while the public
    /// service is up.
    fn send_beacons(&mut self) {
        if !self.public.is_up() {
            return;
        }
        let Some(address) = OnionKey::from_bytes(&self.public.address().to_bytes()) else {
            return;
        };
        let (now, wall, me) = (self.now(), self.local.clock.wall(), self.local.me());
        let present = self.public_rooms.present_counts(wall, &me);
        let mut sent = Vec::new();
        let run = &mut self.directory;
        for (id, announced) in &mut run.announced {
            if announced
                .beacon
                .is_some_and(|last| now < last + PRESENCE_PERIOD)
            {
                continue;
            }
            let Some(listing) = run.book.listing(id) else {
                continue;
            };
            let listing = &listing.listing;
            if listing.owner != me && !listing.moderators.contains(&me) {
                continue;
            }
            // Who listed a public room and holds no role in it any more
            // still signs its listing, and is not present for it.
            if listing.kind == ListingKind::Public
                && listing.owner == me
                && !self.public_rooms.staffs(id, &me)
            {
                continue;
            }
            let present = match listing.kind {
                ListingKind::Public => Some(present.get(id).copied().unwrap_or(1)),
                ListingKind::Listed => None,
            };
            let beacon = Beacon {
                id: *id,
                by: me,
                at: wall,
                address,
                contact_key: self.public.contact_public().clone(),
                present,
            };
            let beacon = SignedBeacon::sign(&self.local.profile.identity, beacon);
            announced.beacon = Some(now);
            if run.book.offer_beacon(beacon, wall) == Offer::New {
                sent.push((*id, me));
            }
        }
        if !sent.is_empty() {
            self.relay(None, &[], &sent);
        }
    }

    /// Owners sign again a listing grown old, or dropped from this node's
    /// own directory by newer ones: not more than once per [`RESOLVE_PAUSE`].
    fn resign_listings(&mut self) {
        let (now, wall) = (self.now(), self.local.clock.wall());
        let ms = u64::try_from(RESIGN_AFTER.as_millis()).unwrap_or(u64::MAX);
        let book = &self.directory.book;
        let due: Vec<ListingId> = (self.directory.announced.iter())
            .filter_map(|(id, announced)| match &announced.role {
                Role::Owner {
                    solving: None,
                    started,
                    signed: Some(signed),
                    ..
                } => {
                    let old = wall.0.saturating_sub(signed.listing.signed_at.0) >= ms;
                    let paused = started.is_some_and(|at| now < at + RESOLVE_PAUSE);
                    ((old || book.listing(id).is_none()) && !paused).then_some(*id)
                }
                _ => None,
            })
            .collect();
        for id in due {
            self.solve_listing(id);
        }
    }

    // Links.

    /// Whether a directory link that came in is taken: places are kept for
    /// the links this node calls. With all the places for links that came in
    /// taken, the oldest one goes for it once it is [`ROTATE_PERIOD`] old, one
    /// per [`ROTATE_PERIOD`] at most, as in the private rooms' mesh: callers
    /// that keep their links alive cannot hold the places for good, and a
    /// burst of callers cannot take them all at once.
    pub(super) fn admit_directory_link(&mut self) -> bool {
        if self.directory.incoming() < Rules::Directory.max_incoming() {
            return true;
        }
        let now = self.now();
        if (self.directory.rotated).is_some_and(|at| now < at + ROTATE_PERIOD) {
            return false;
        }
        let oldest = (self.directory.links.iter())
            .filter(|(_, l)| l.peer.is_none())
            .min_by_key(|(id, l)| (l.since, **id))
            .map(|(id, l)| (*id, l.since));
        match oldest {
            Some((id, since)) if now >= since + ROTATE_PERIOD => {
                debug!("directory link that came in let go for another");
                self.directory.rotated = Some(now);
                self.cut_directory_link(id);
                true
            }
            _ => false,
        }
    }

    /// A directory link is open, `peer` the address called if this side
    /// called: it gets the listings, then the beacons.
    pub(super) fn directory_opened(&mut self, id: u64, peer: Option<OnionAddress>) {
        let (now, wall) = (self.now(), self.local.clock.wall());
        let run = &mut self.directory;
        let mut link = DirectoryLink::new(peer, now);
        for listing in run.book.listing_ids() {
            link.queue_listing(listing);
        }
        for (listing, by) in run.book.beacon_keys(wall) {
            link.queue_beacon(listing, by);
        }
        run.links.insert(id, link);
        debug!(
            connection = id,
            called = peer.is_some(),
            "directory link up"
        );
        if let Some(peer) = peer {
            run.candidates.answered(peer);
            if let Some(pasted) = run.pasted.as_mut().filter(|p| p.address == peer) {
                pasted.link = Some(id);
                pasted.since = now;
            }
            // What the other side knows, at once: then at each keep-alive.
            if !self.ask_peers(id) {
                return self.cut_directory_link(id);
            }
        }
        self.flush_directory(id);
    }

    /// Whether this side called the link `id`: the side called cuts it when
    /// silent, this one keeps it alive.
    pub(super) fn called_directory(&self, id: u64) -> bool {
        (self.directory.links.get(&id)).is_some_and(|l| l.peer.is_some())
    }

    /// The link `id` is gone, or let go.
    pub(super) fn directory_link_over(&mut self, id: u64) {
        let now = self.now();
        let Some(link) = self.directory.links.remove(&id) else {
            return;
        };
        // Closed before it said anything of the directory.
        if self.pasted_link(id) {
            self.pasted_unreachable();
        }
        if let Some(peer) = link.peer {
            let call = self.directory.calls.entry(peer).or_default();
            call.ended = Some(now);
        }
    }

    fn cut_directory_link(&mut self, id: u64) {
        self.connections.remove(&id);
        self.directory_link_over(id);
    }

    /// Queues what is new for every link but `from`, and sends what each
    /// may.
    fn relay(
        &mut self,
        from: Option<u64>,
        listings: &[ListingId],
        beacons: &[(ListingId, PublicIdentity)],
    ) {
        let ids: Vec<u64> = (self.directory.links.keys())
            .copied()
            .filter(|id| Some(*id) != from)
            .collect();
        for id in ids {
            if let Some(link) = self.directory.links.get_mut(&id) {
                listings.iter().for_each(|l| link.queue_listing(*l));
                beacons
                    .iter()
                    .for_each(|(l, by)| link.queue_beacon(*l, *by));
            }
            self.flush_directory(id);
        }
    }

    /// Sends on `id` what is queued, within its share of frames and while
    /// its write queue drains.
    fn flush_directory(&mut self, id: u64) {
        let now = self.now();
        loop {
            let run = &mut self.directory;
            let Some(link) = run.links.get_mut(&id) else {
                return;
            };
            if link.sent.count(now) >= DIRECTORY_FRAMES {
                return;
            }
            // A slow circuit drains its queue first: the next tick goes on.
            let pending = self.connections.get(&id).map(|c| c.link.pending());
            if pending.is_none_or(|pending| pending >= MAX_PENDING) {
                return;
            }
            let Some(body) = link.next_body(&run.book) else {
                return;
            };
            link.sent.hit(now, DIRECTORY_FRAMES);
            link.last_sent = now;
            if !self.send_public(id, &body) {
                return self.cut_directory_link(id);
            }
        }
    }

    /// `false` if the connection is lost.
    pub(super) fn send_public(&self, id: u64, body: &PublicBody) -> bool {
        let Some(connection) = self.connections.get(&id) else {
            return false;
        };
        let Stage::PublicLinked(public_link) = &connection.stage else {
            return false;
        };
        match public_link.seal(body) {
            Ok(frame) => connection.link.send(frame),
            Err(_) => {
                debug!("directory body not sent: over its bounds");
                true
            }
        }
    }

    /// A body of the directory link `id`. Only what is new goes on; a link
    /// that passes on forged listings or beacons is cut.
    pub(super) fn on_directory_body(&mut self, id: u64, body: PublicBody) {
        self.pasted_answered(id, &body);
        let wall = self.local.clock.wall();
        let book = &mut self.directory.book;
        let (mut listings, mut beacons, mut forged) = (Vec::new(), Vec::new(), false);
        match body {
            PublicBody::Listings(received) => {
                for listing in received {
                    let key = listing.listing.id;
                    // Of a room followed or listed here: on the followed
                    // path, so no flood keeps it from coming back.
                    let followed = self.public_rooms.follows(&key)
                        || matches!(
                            self.directory.announced.get(&key),
                            Some(Announced {
                                role: Role::Owner { .. },
                                ..
                            })
                        );
                    let offer = if followed {
                        book.offer_followed(listing, wall)
                    } else {
                        book.offer_listing(listing, wall)
                    };
                    match offer {
                        Offer::New => listings.push(key),
                        Offer::Refused(reason) => forged |= reason.is_forged(),
                        Offer::Old => {}
                    }
                }
            }
            PublicBody::Beacons(received) => {
                for beacon in received {
                    let key = (beacon.beacon.id, beacon.beacon.by);
                    match book.offer_beacon(beacon, wall) {
                        Offer::New => beacons.push(key),
                        Offer::Refused(reason) => forged |= reason.is_forged(),
                        Offer::Old => {}
                    }
                }
            }
            // Also what keeps the link alive.
            PublicBody::PeersWanted => return self.answer_peers(id),
            PublicBody::Peers(peers) => return self.take_peers(id, peers),
            PublicBody::Busy => {
                let now = self.now();
                if let Some(peer) = self.directory.links.get(&id).and_then(|l| l.peer) {
                    let call = self.directory.calls.entry(peer).or_default();
                    call.not_before = now + DIRECTORY_BUSY;
                }
                return self.cut_directory_link(id);
            }
            // Not a body of the directory.
            _ => forged = true,
        }
        self.relay(Some(id), &listings, &beacons);
        self.public_listings_heard(&listings);
        if forged {
            debug!("directory link cut: it passes on what does not hold");
            self.cut_directory_link(id);
        }
    }

    // Each tick.

    pub(super) fn tick_directory(&mut self, now: Duration) {
        let wall = self.local.clock.wall();
        self.directory.book.expire(wall);
        self.resign_listings();
        self.send_beacons();
        let ids: Vec<u64> = self.directory.links.keys().copied().collect();
        for id in ids {
            let alive = (self.directory.links.get(&id))
                .is_some_and(|l| l.peer.is_none() || now < l.last_sent + KEEP_ALIVE);
            if !alive && !self.ask_peers(id) {
                self.cut_directory_link(id);
                continue;
            }
            self.flush_directory(id);
        }
        self.pasted_silent(now);
        self.place_directory_calls(now);
        if self.directory.book.take_changed() {
            let entries = self.directory.book.entries(wall);
            self.out.push_back(Event::Directory(entries));
        }
    }

    /// Calls the peers the mesh wants, among those whose turn came; lets go
    /// of the link it rotates out. Which peers the mesh may take is chosen
    /// first ([`choose`]): those that answered before the others, and not
    /// more than two from one owner of listings or one answering peer alone.
    fn place_directory_calls(&mut self, now: Duration) {
        if !self.public.is_up() {
            return;
        }
        let me = self.public.address();
        let run = &mut self.directory;
        let mut busy = run.busy();
        let mut pool = run.candidates.pool(&run.book.peer_sources(), &busy);
        pool.remove(&me);
        run.calls
            .retain(|peer, call| call.running.is_some() || pool.contains_key(peer));
        let linked: Vec<LinkInfo> = (run.links.values())
            .filter_map(|l| {
                l.peer.map(|peer| LinkInfo {
                    peer: peer.to_bytes(),
                    called: true,
                    since: l.since,
                })
            })
            .collect();
        let linked_peers: HashSet<[u8; 32]> = linked.iter().map(|l| l.peer).collect();
        let (mut targeted, mut ringing, mut callable) = (Vec::new(), Vec::new(), Vec::new());
        for pooled in pool.values() {
            let key = pooled.peer.to_bytes();
            if linked_peers.contains(&key) {
                targeted.push(pooled);
                continue;
            }
            let call = run.calls.get(&pooled.peer);
            if call.is_some_and(|c| c.running.is_some()) {
                targeted.push(pooled);
                ringing.push(key);
                continue;
            }
            if call
                .and_then(DirectoryCall::turn)
                .is_none_or(|turn| now >= turn)
            {
                callable.push(pooled);
            }
        }
        // Short of the aim, as many as it lacks; at it, one more for the
        // rotation to take.
        let want = (Rules::Directory.neighbours())
            .saturating_sub(targeted.len())
            .max(1);
        let chosen = choose(&targeted, &callable, want, |key| run.mesh.rank(key));
        let mut members: Vec<[u8; 32]> = targeted.iter().map(|p| p.peer.to_bytes()).collect();
        members.extend(chosen.iter().map(OnionAddress::to_bytes));
        let callable: HashMap<[u8; 32], OnionAddress> =
            chosen.iter().map(|p| (p.to_bytes(), *p)).collect();
        let plan = (run.mesh).plan_with(Rules::Directory, &members, &linked, &ringing, now, || {
            *crate::random::<32>()
        });
        let running = run.calls.values().filter(|c| c.running.is_some()).count();
        let free = MAX_DIRECTORY_CALLS.saturating_sub(running);
        let due: Vec<OnionAddress> = (plan.call.iter())
            .filter_map(|key| callable.get(key).copied())
            .take(free)
            .collect();
        // Linked, called or about to be: what vouched for them is kept.
        busy.extend(due.iter().copied());
        let kept = (targeted.iter().copied())
            .chain(due.iter().filter_map(|peer| pool.get(peer)))
            .cloned()
            .collect::<Vec<Pooled>>();
        for pooled in &kept {
            run.candidates.keep(pooled, &busy);
        }
        let close = plan.close.and_then(|key| {
            let mut links = run.links.iter();
            links
                .find(|(_, l)| l.peer.is_some_and(|p| p.to_bytes() == key))
                .map(|(id, _)| *id)
        });
        if let Some(id) = close {
            debug!("directory link let go for another");
            self.cut_directory_link(id);
        }
        for peer in due {
            self.call_directory(peer);
        }
    }

    fn call_directory(&mut self, peer: OnionAddress) {
        let number = self.new_id();
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &peer, &DIRECTORY_CALL).await;
            let _ = inbox
                .send(Inbox::DirectoryCalled(peer, number, stream))
                .await;
        });
        self.directory.calls.entry(peer).or_default().running = Some((number, task));
    }

    pub(super) fn on_directory_called(
        &mut self,
        peer: OnionAddress,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        let now = self.now();
        let Some(call) = self.directory.calls.get_mut(&peer) else {
            return;
        };
        if call.running.take_if(|(n, _)| *n == number).is_none() {
            return;
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(
                    reason = connect_error_kind(&e),
                    "directory peer not reached"
                );
                call.failures = call.failures.saturating_add(1);
                call.ended = Some(now);
                let failures = call.failures;
                return self.directory_call_failed(peer, failures);
            }
        };
        call.failures = 0;
        let Some((public_link, opening)) = PublicLink::call(Purpose::Directory) else {
            return;
        };
        let (id, link) = self.connect_within(stream, None, MAX_PUBLIC_FRAME_BYTES);
        if !link.send(opening) {
            return self.directory_call_failed(peer, 1);
        }
        self.keep(id, link, None, Stage::PublicLinked(Box::new(public_link)));
        self.directory_opened(id, Some(peer));
    }
}
