//! Listed private rooms and the knocks at them, at both ends (plan 5, task 15,
//! decision 21).
//!
//! - The owner lists the room by a salted identifier kept in its state, with
//!   no link to its group (decision 16); its moderators announce it. Neither
//!   the members, their count nor the group are ever listed.
//! - A knock is sealed to the contact key of an announcer, over a request link
//!   to its public service. Its owner or moderator sees one request per
//!   person; admitting adds the knocker as an invitation would, and the join
//!   info goes back sealed to the knock's reply key. A refusal sends nothing.
//!
//! Nothing of a knock is written to disk: only the salt of a listed room, with
//! the profile key. Logs name no room, person nor address.

use akiba_mls::branch::Chain;
use akiba_mls::hpke::{SessionKey, seal_request};
use akiba_mls::room::{PendingRoomJoin, RoomGroup};
use akiba_proto::chain::JoinInfo;
use akiba_proto::identity::Fingerprint;
use akiba_proto::listing::{ListingId, ListingKind};
use akiba_proto::pow::{self, Effort, Work};
use akiba_proto::public::{MAX_PUBLIC_FRAME_BYTES, OnionKey, PublicBody, Purpose, XWingPublic};
use akiba_proto::request::{AdmissionPiece, Knock, MAX_ADMISSION_PIECES, SignedKnock};
use akiba_proto::room::{Role, RoomName, RoomOp, RoomState};
use akiba_store::record::Table;

use super::*;
use crate::directory::Entry;
use crate::events::{KnockView, RequestView};
use crate::link::Task;
use crate::public_link::PublicLink;
use crate::requests::{self as pure, Assembly, Offer, Requests};
use crate::rooms::{Room, RoomKeys};

/// A call to a knocker or an announcer: one attempt window, as for the
/// directory.
const REQUEST_CALL: RetryPolicy = RetryPolicy {
    attempt_timeout: Duration::from_secs(20),
    first_pause: Duration::from_secs(20),
    max_pause: Duration::from_secs(20),
    deadline: Duration::from_secs(20),
};
/// Bodies taken from one request link: a knock, or the pieces of one
/// admission. Past it, the link is cut.
const MAX_REQUEST_BODIES: usize = MAX_ADMISSION_PIECES + 1;
/// Admissions waiting for their commit, or calls running, at once.
const MAX_CALLS: usize = 64;

/// Record key of the salt of a listed room, in [`Table::Rooms`].
fn salt_key(room: &RoomId) -> Vec<u8> {
    [b"listed-salt/".as_slice(), &room.0].concat()
}

/// Keeps the salt of a listed room of this owner, encrypted with the profile
/// key: its listing is made from it again at each start.
pub(super) fn save_salt(
    store: &EncryptedStore,
    room: &RoomId,
    salt: &[u8; 32],
) -> Result<(), UserError> {
    Ok(store.put(Table::Rooms, &salt_key(room), salt)?)
}

/// The salt of `room`, no longer needed: unlisted or forgotten.
pub(super) fn erase_salt(store: &EncryptedStore, room: &RoomId) -> Result<(), UserError> {
    store.delete(Table::Rooms, &salt_key(room))?;
    Ok(())
}

fn load_salt(store: &EncryptedStore, room: &RoomId) -> Option<[u8; 32]> {
    let bytes = store.get(Table::Rooms, &salt_key(room)).ok()??;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// An announcer of the room knocked at, as its beacon gives it.
struct Target {
    by: PublicIdentity,
    address: OnionKey,
    contact_key: XWingPublic,
}

/// A knock of this profile, in memory only.
struct OwnKnock {
    number: u64,
    listing: ListingId,
    name: RoomName,
    /// The listing's owner: the only owner of a room entered on this knock.
    owner: PublicIdentity,
    sent_at: Timestamp,
    until: Timestamp,
    /// What the admission is sealed to: wiped on drop.
    reply: SessionKey,
    join: PendingRoomJoin,
    keys: RoomKeys,
    /// Until its work is done.
    unsigned: Option<Knock>,
    signed: Option<SignedKnock>,
    /// Still to try, in order: the owner first.
    targets: Vec<Target>,
    /// The announcer it reached: the only one whose Welcome is taken.
    inviter: Option<PublicIdentity>,
    assembly: Assembly,
}

/// A knocker let in, until its join info is sent.
struct Admitted {
    reply_to: OnionKey,
    reply_key: XWingPublic,
    listing: ListingId,
    until: Timestamp,
}

enum Call {
    Knock,
    Admission(Vec<PublicBody>),
}

/// What this node holds of the knocks, in memory only.
#[derive(Default)]
pub(super) struct RequestRun {
    pending: Requests,
    shown: Vec<RequestView>,
    admitted: HashMap<(RoomId, PublicIdentity), Admitted>,
    knocks: Vec<OwnKnock>,
    shown_knocks: Vec<KnockView>,
    /// Bodies taken, per request link.
    links: HashMap<u64, usize>,
    calls: HashMap<u64, (Call, Option<Task>)>,
    /// The salt of each listed room owned here, once read.
    salts: HashMap<RoomId, Option<[u8; 32]>>,
    /// The identifiers this node lists or announces for its private rooms.
    listed: HashSet<ListingId>,
}

/// Whether `me` runs a room of this state: its owner or a moderator.
fn is_staff(state: &RoomState, me: &PublicIdentity) -> bool {
    matches!(state.role(me), Some(Role::Owner | Role::Moderator))
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Listing.

    /// Lists again the private room `room` under a fresh identifier of this
    /// owner: whatever the interface gave is not taken. The salt is kept only
    /// once the change is taken: someone else is refused with nothing
    /// written.
    pub(super) fn list_private(&mut self, room: RoomId) -> Result<(), UserError> {
        let salt = *crate::random::<32>();
        let id = ListingId::derive(&self.local.me(), &salt);
        self.change_room(room, RoomOp::Listed(Some(id)))?;
        save_salt(&self.local.store, &room, &salt)?;
        self.requests.salts.insert(room, Some(salt));
        // Shown listed only once the salt is there.
        self.show_rooms();
        Ok(())
    }

    /// Withdraws the listing of `room`: its salt is erased once the change
    /// is taken, and a later listing draws a fresh one.
    pub(super) fn unlist_private(&mut self, room: RoomId) -> Result<(), UserError> {
        self.change_room(room, RoomOp::Listed(None))?;
        self.forget_salt(&room)
    }

    /// Erases the salt of `room`, on disk and in memory.
    pub(super) fn forget_salt(&mut self, room: &RoomId) -> Result<(), UserError> {
        self.requests.salts.remove(room);
        erase_salt(&self.local.store, room)
    }

    /// Whether the current owner of `room` is the lister of `id`: by its salt
    /// kept here, or by the listing this node holds.
    fn listed_by_owner(&self, room: &RoomId, state: &RoomState, id: &ListingId) -> bool {
        let own = self.requests.salts.get(room).copied().flatten();
        let held = (self.directory.book().listing(id)).map(|s| s.listing.salt);
        (own.into_iter().chain(held)).any(|salt| pure::is_listed_by_owner(state, id, &salt))
    }

    /// [`crate::events::RoomView::on_lobby`].
    pub(super) fn shows_listed(&self, room: &RoomId, state: &RoomState) -> bool {
        let Some(id) = state.settings.listed else {
            return false;
        };
        let me = self.local.me();
        if state.owner != Some(me) {
            return true;
        }
        let salt = (self.requests.salts.get(room).copied())
            .unwrap_or_else(|| load_salt(&self.local.store, room));
        salt.is_some_and(|salt| ListingId::derive(&me, &salt) == id)
    }

    /// Lists the listed rooms owned here, announces those moderated here
    /// while their owner lists them, and lets the others go: at each tick,
    /// after any change of their states. A salt kept here for a room owned by
    /// someone else now, after a transfer, is erased: only the current owner
    /// lists (rule 4), and the room stays offline until it lists it again.
    fn sync_listed_rooms(&mut self) {
        let me = self.local.me();
        let rooms: Vec<(RoomId, RoomState)> = (self.active_states())
            .filter(|(_, state)| state.settings.listed.is_some())
            .map(|(room, state)| (room, state.clone()))
            .collect();
        let mut listed = HashSet::new();
        for (room, state) in rooms {
            let Some(id) = state.settings.listed else {
                continue;
            };
            let store = &self.local.store;
            let salt = *(self.requests.salts)
                .entry(room)
                .or_insert_with(|| load_salt(store, &room));
            let mine = salt.filter(|salt| ListingId::derive(&me, salt) == id);
            let owner = state.owner == Some(me);
            if mine.is_some() && !owner && self.forget_salt(&room).is_err() {
                debug!("salt of a former listing not erased");
            }
            if !is_staff(&state, &me) {
                continue;
            }
            match mine {
                Some(salt) if owner => {
                    listed.insert(id);
                    let staff = pure::listed_staff(&state, &me);
                    let (name, topic) = (state.name, state.topic);
                    self.list_room(salt, ListingKind::Listed, name, topic, staff);
                }
                // Listed by its owner: this node announces what it signs.
                _ if self.listed_by_owner(&room, &state, &id) => {
                    listed.insert(id);
                    self.announce_room(id);
                }
                _ => {}
            }
        }
        let gone: Vec<ListingId> = (self.requests.listed)
            .difference(&listed)
            .copied()
            .collect();
        for id in gone {
            self.unlist_room(&id);
        }
        self.requests.listed = listed;
    }

    // The knocker's side.

    /// Knocks at the listed room `name` of the directory.
    pub(super) fn knock(
        &mut self,
        name: RoomName,
        owner: Option<Fingerprint>,
    ) -> Result<(), UserError> {
        let entry = self.entry_named(ListingKind::Listed, &name, owner)?;
        self.knock_at(entry)
    }

    /// Knocks at the listed room of the listing `id` of the directory.
    pub(super) fn knock_listing(&mut self, id: ListingId) -> Result<(), UserError> {
        let entry = self.entry_of(ListingKind::Listed, id)?;
        self.knock_at(entry)
    }

    fn knock_at(&mut self, entry: Entry) -> Result<(), UserError> {
        let profile_work = self.work.get().ok_or(UserError::ProfileWorkPending)?;
        let wall = self.local.clock.wall();
        let id = entry.listing.id;
        let me = self.local.me();
        if (self.active_states()).any(|(_, s)| s.settings.listed == Some(id)) {
            return Err(UserError::AlreadyInRoom);
        }
        if !entry.online || entry.announcers.is_empty() {
            return Err(UserError::RoomClosed);
        }
        if !pure::may_knock(self.requests.knocks.iter().map(|k| &k.listing), &id) {
            return Err(UserError::TooManyKnocks);
        }
        let address = self.public.address().to_bytes();
        let reply_to = OnionKey::from_bytes(&address).ok_or(UserError::Internal)?;
        let keys = RoomKeys::generate();
        let nick = self.local.profile.nick.clone();
        let identity = &self.local.profile.identity;
        let (join, key_package) =
            RoomGroup::start_join(identity, keys.card(nick.clone()), RoomId::listed(&id))?;
        let (reply, reply_key) = SessionKey::generate()?;
        let knock = Knock {
            room: id,
            from: me,
            nick,
            key_package,
            reply_to,
            reply_key,
            at: wall,
            profile_work,
            work: Work::from_bytes(&[0u8; pow::WORK_BYTES]),
        };
        // What the other side would not read is never sent.
        if !SignedKnock::sign(identity, knock.clone()).is_bounded() {
            return Err(UserError::Internal);
        }
        let targets = (entry.announcers.iter())
            .map(|b| Target {
                by: b.by,
                address: b.address,
                contact_key: b.contact_key.clone(),
            })
            .collect();
        let number = self.new_id();
        let challenge = knock.challenge(akiba_proto::PROTOCOL_VERSION);
        let inbox = self.inbox.clone();
        tokio::task::spawn_blocking(move || {
            let work = pow::solve(&challenge, Effort::Request);
            let _ = inbox.blocking_send(Inbox::KnockWork(number, work));
        });
        self.requests.knocks.push(OwnKnock {
            number,
            listing: id,
            name: entry.listing.name,
            owner: entry.listing.owner,
            sent_at: wall,
            until: pure::expiry(wall, wall),
            reply,
            join,
            keys,
            unsigned: Some(knock),
            signed: None,
            targets,
            inviter: None,
            assembly: Assembly::new(),
        });
        debug!("knock started");
        self.show_knocks();
        Ok(())
    }

    pub(super) fn on_knock_work(&mut self, number: u64, work: Work) {
        let identity = &self.local.profile.identity;
        let Some(own) = self.requests.knocks.iter_mut().find(|k| k.number == number) else {
            return;
        };
        let Some(mut knock) = own.unsigned.take() else {
            return;
        };
        knock.work = work;
        own.signed = Some(SignedKnock::sign(identity, knock));
        self.knock_next(number);
    }

    /// Calls the next announcer of the knock `number`; none left, it is over.
    fn knock_next(&mut self, number: u64) {
        let Some(at) = self.requests.knocks.iter().position(|k| k.number == number) else {
            return;
        };
        match self.requests.knocks[at].targets.first() {
            Some(target) => {
                let address = target.address;
                self.call_request(number, Call::Knock, &address);
            }
            None => {
                self.requests.knocks.remove(at);
                debug!("knock not delivered");
                self.out.push_back(Event::Error(UserError::RoomClosed));
                self.show_knocks();
            }
        }
    }

    fn call_request(&mut self, number: u64, call: Call, address: &OnionKey) {
        let Ok(peer) = OnionAddress::from_bytes(&address.to_bytes()) else {
            return self.request_not_reached(number, call);
        };
        if self.requests.calls.len() >= MAX_CALLS {
            return self.request_not_reached(number, call);
        }
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &peer, &REQUEST_CALL).await;
            let _ = inbox.send(Inbox::RequestCalled(number, stream)).await;
        });
        self.requests.calls.insert(number, (call, Some(task)));
    }

    fn request_not_reached(&mut self, number: u64, call: Call) {
        match call {
            Call::Knock => {
                if let Some(own) = self.requests.knocks.iter_mut().find(|k| k.number == number)
                    && !own.targets.is_empty()
                {
                    own.targets.remove(0);
                }
                self.knock_next(number);
            }
            Call::Admission(_) => debug!("admitted knocker not reached"),
        }
    }

    pub(super) fn on_request_called(
        &mut self,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        let Some((call, _task)) = self.requests.calls.remove(&number) else {
            return;
        };
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(reason = connect_error_kind(&e), "request peer not reached");
                return self.request_not_reached(number, call);
            }
        };
        let bodies = match &call {
            Call::Admission(bodies) => bodies.clone(),
            Call::Knock => {
                let Some(own) = self.requests.knocks.iter().find(|k| k.number == number) else {
                    return;
                };
                let (Some(signed), Some(target)) = (&own.signed, own.targets.first()) else {
                    return;
                };
                match seal_request(&target.contact_key, &signed.encode()) {
                    Ok(sealed) => vec![PublicBody::Request(sealed)],
                    Err(_) => return self.request_not_reached(number, call),
                }
            }
        };
        if !self.send_request(stream, &bodies) {
            return self.request_not_reached(number, call);
        }
        if let Call::Knock = call
            && let Some(own) = self.requests.knocks.iter_mut().find(|k| k.number == number)
        {
            own.inviter = own.targets.first().map(|t| t.by);
            own.targets.clear();
            debug!("knock sent");
        }
    }

    /// Opens a request link over `stream` and sends `bodies`: the link is let
    /// go at once, what is queued still written.
    fn send_request(&mut self, stream: T::Stream, bodies: &[PublicBody]) -> bool {
        let Some((public_link, opening)) = PublicLink::call(Purpose::Request) else {
            return false;
        };
        let (_, link) = self.connect_within(stream, None, MAX_PUBLIC_FRAME_BYTES);
        if !link.send(opening) {
            return false;
        }
        bodies
            .iter()
            .all(|body| public_link.seal(body).is_ok_and(|frame| link.send(frame)))
    }

    /// A piece of an admission, if one of the own knocks' reply keys opens it.
    fn on_admission_piece(&mut self, sealed: &akiba_proto::public::SealedRequest) {
        let Some((at, bytes)) = (self.requests.knocks.iter().enumerate())
            .filter(|(_, k)| k.inviter.is_some())
            .find_map(|(at, k)| Some((at, k.reply.open_request(sealed).ok()?)))
        else {
            return;
        };
        let Ok(piece) = AdmissionPiece::decode(&bytes) else {
            return;
        };
        let own = &mut self.requests.knocks[at];
        let Some(info) = own.assembly.add(&own.listing.clone(), piece) else {
            return;
        };
        let own = self.requests.knocks.remove(at);
        self.show_knocks();
        if let Err(e) = self.enter_knocked(own, &info) {
            debug!("admission not taken");
            self.out.push_back(Event::Error(e));
        }
    }

    fn enter_knocked(&mut self, own: OwnKnock, bytes: &[u8]) -> Result<(), UserError> {
        let inviter = own.inviter.ok_or(UserError::Internal)?;
        let info = JoinInfo::decode(bytes).map_err(|_| UserError::Internal)?;
        let identity = &self.local.profile.identity;
        let group = own.join.finish(identity, &info.welcome, inviter)?;
        // Another room under this listing, or one not of its owner: refused
        // without a word, nothing sent, the join dropped.
        if !pure::is_room_knocked_at(group.state(), &own.listing, &own.owner) {
            debug!("admission not into the room knocked at");
            return Ok(());
        }
        let chain = Chain::from_join(group.room(), info.certs, info.authorities)
            .map_err(|_| UserError::Internal)?;
        let room = Room::new(own.keys, group, chain, self.local.clock.wall())?;
        self.enter_by_knock(room)
    }

    // The side of the owner and the moderators.

    pub(super) fn request_link_opened(&mut self, id: u64) {
        self.requests.links.insert(id, 0);
    }

    pub(super) fn request_link_over(&mut self, id: u64) {
        self.requests.links.remove(&id);
    }

    /// A body of the request link `id`: a knock sealed to this session's
    /// contact key, or a piece of an admission sealed to a reply key. Anything
    /// else, or past [`MAX_REQUEST_BODIES`], cuts the link; what does not open
    /// or does not hold is dropped without a word.
    pub(super) fn on_request_body(&mut self, id: u64, body: PublicBody) {
        let taken = self.requests.links.entry(id).or_insert(0);
        *taken += 1;
        let PublicBody::Request(sealed) = body else {
            return self.cut_request_link(id);
        };
        if *taken > MAX_REQUEST_BODIES {
            return self.cut_request_link(id);
        }
        let me = self.local.me();
        let runs_listed =
            (self.active_states()).any(|(_, s)| s.settings.listed.is_some() && is_staff(s, &me));
        if runs_listed {
            let (wall, key) = (self.local.clock.wall(), self.public.contact_key());
            let works = self.public_rooms.profiles();
            if let Some(knock) = pure::read_knock(key, &sealed, works, wall) {
                return self.on_knock(knock);
            }
        }
        self.on_admission_piece(&sealed);
    }

    fn cut_request_link(&mut self, id: u64) {
        debug!("request link cut");
        self.connections.remove(&id);
        self.request_link_over(id);
    }

    /// A knock read and checked: kept if this node runs its room, the knocker
    /// neither in it, banned from it nor ignored.
    fn on_knock(&mut self, knock: Knock) {
        let me = self.local.me();
        let who = knock.from;
        let takes = (self.active_states()).any(|(_, s)| {
            s.settings.listed == Some(knock.room)
                && is_staff(s, &me)
                && !s.members.iter().any(|m| m.who == who)
                && !s.bans.iter().any(|b| b.who == who)
        });
        if !takes || self.local.ignored.contains(&who) {
            return;
        }
        match self.requests.pending.offer(knock, self.local.clock.wall()) {
            Offer::New | Offer::Replaced => self.show_requests(),
            offer => debug!(?offer, "knock not kept"),
        }
    }

    /// The listing of `room`, if this node runs it: owner or moderator.
    fn runs_listed(&self, room: &RoomId) -> Option<ListingId> {
        let me = self.local.me();
        (self.active_states())
            .find(|(id, s)| id == room && is_staff(s, &me))
            .and_then(|(_, s)| s.settings.listed)
    }

    /// Lets in the author of the request of `who` for `room`.
    pub(super) fn admit(&mut self, room: RoomId, who: PublicIdentity) -> Result<(), UserError> {
        let listing = self.runs_listed(&room).ok_or(UserError::NoSuchRequest)?;
        if self.requests.admitted.len() >= MAX_CALLS {
            return Err(UserError::TooManyAdmissions);
        }
        let knock = self.requests.pending.take(&listing, &who);
        self.show_requests();
        let knock = knock.ok_or(UserError::NoSuchRequest)?;
        // The knocker takes only a room of the listing's owner: after a
        // transfer, the Add would leave a member who never comes in. The
        // request is dropped, as by a denial, and nothing is sent.
        let state = (self.active_states())
            .find(|(id, _)| *id == room)
            .map(|(_, state)| state.clone())
            .ok_or(UserError::NoSuchRequest)?;
        if !self.listed_by_owner(&room, &state, &listing) {
            return Err(UserError::NotListedByOwner);
        }
        let admitted = Admitted {
            reply_to: knock.reply_to,
            reply_key: knock.reply_key,
            listing: knock.room,
            until: pure::expiry(knock.at, self.local.clock.wall()),
        };
        self.requests.admitted.insert((room, who), admitted);
        let added = self.add_by_knock(room, who, knock.key_package);
        if added.is_err() {
            self.requests.admitted.remove(&(room, who));
        }
        added
    }

    /// Drops the request of `who` for `room`: nothing is sent, and it stays
    /// counted against the knocks of `who` at this room for the hour.
    pub(super) fn deny(&mut self, room: RoomId, who: PublicIdentity) -> Result<(), UserError> {
        let listing = self.runs_listed(&room).ok_or(UserError::NoSuchRequest)?;
        let knock = self.requests.pending.take(&listing, &who);
        self.show_requests();
        knock.map(|_| ()).ok_or(UserError::NoSuchRequest)
    }

    /// `who`, admitted here, is in: its join info goes to its reply address,
    /// sealed piece by piece to its reply key.
    pub(super) fn admitted_joined(&mut self, room: RoomId, who: PublicIdentity, info: &JoinInfo) {
        let Some(admitted) = self.requests.admitted.remove(&(room, who)) else {
            return;
        };
        let Some(pieces) = AdmissionPiece::split(admitted.listing, &info.encode()) else {
            return;
        };
        let bodies: Option<Vec<PublicBody>> = (pieces.iter())
            .map(|piece| seal_request(&admitted.reply_key, &piece.encode()).ok())
            .map(|sealed| sealed.map(PublicBody::Request))
            .collect();
        let Some(bodies) = bodies else {
            return;
        };
        let number = self.new_id();
        self.call_request(number, Call::Admission(bodies), &admitted.reply_to);
    }

    /// The commit adding `who` was lost with its branch: the knock must be
    /// made again.
    pub(super) fn admission_lost(&mut self, room: RoomId, who: PublicIdentity) {
        self.requests.admitted.remove(&(room, who));
    }

    pub(super) fn tick_requests(&mut self) {
        let wall = self.local.clock.wall();
        let me = self.local.me();
        let runs: HashSet<ListingId> = (self.active_states())
            .filter(|(_, s)| is_staff(s, &me))
            .filter_map(|(_, s)| s.settings.listed)
            .collect();
        let expired = self.requests.pending.expire(wall);
        let orphans = (self.requests.pending).retain(|p| runs.contains(&p.knock.room));
        if expired || orphans {
            self.show_requests();
        }
        self.requests.admitted.retain(|_, a| a.until.0 > wall.0);
        let before = self.requests.knocks.len();
        self.requests.knocks.retain(|k| k.until.0 > wall.0);
        if self.requests.knocks.len() != before {
            self.show_knocks();
        }
        let connections = &self.connections;
        (self.requests.links).retain(|id, _| connections.contains_key(id));
        self.sync_listed_rooms();
    }

    fn show_requests(&mut self) {
        let views: Vec<RequestView> = (self.requests.pending.iter())
            .filter_map(|p| {
                let (room, _) = (self.active_states())
                    .find(|(_, s)| s.settings.listed == Some(p.knock.room))?;
                Some(RequestView {
                    room,
                    who: p.knock.from,
                    nick: p.knock.nick.clone(),
                    at: p.knock.at,
                })
            })
            .collect();
        if views != self.requests.shown {
            self.requests.shown = views.clone();
            self.out.push_back(Event::Requests(views));
        }
    }

    fn show_knocks(&mut self) {
        let views: Vec<KnockView> = (self.requests.knocks.iter())
            .map(|k| KnockView {
                listing: k.listing,
                name: k.name.clone(),
                sent_at: k.sent_at,
            })
            .collect();
        if views != self.requests.shown_knocks {
            self.requests.shown_knocks = views.clone();
            self.out.push_back(Event::Knocks(views));
        }
    }
}
