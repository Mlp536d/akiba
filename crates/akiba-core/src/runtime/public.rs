//! The public service of the session (plan 5, decision 15): launched at every
//! start with an address drawn for the session, never written to disk, open to
//! anyone. It carries the directory, the public rooms and the requests.
//!
//! What its links bring is checked here: the bound of a frame before it is
//! read, the opening, the proof of a room link, the limits of each link. Each
//! body then goes to [`Core::on_public_body`], which the directory, the public
//! rooms and the requests fill in (tasks 10 to 15).

use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_mls::hpke::SessionKey;
use akiba_proto::public::{MAX_PUBLIC_FRAME_BYTES, PublicBody, Purpose, XWingPublic};
use akiba_tor::{OnionAddress, OnionIdentity, OnionService, Transport};
use tracing::{debug, info, warn};

use super::{AUTH_TIMEOUT, Core, Inbox, SERVICE_RETRY, Stage};
use crate::events::{Event, UserError};
use crate::link::{Link, Task};
use crate::public_link::{PublicAuthStep, PublicLink, PublicServerAuth};

/// Callers that have not opened their link yet: past it, the oldest is closed.
const MAX_PUBLIC_CALLERS: usize = 32;
/// Links open at a time: past it, a new one is told [`PublicBody::Busy`].
const MAX_PUBLIC_LINKS: usize = 64;
/// An open link that sends nothing for this long is cut: silent links would
/// otherwise keep every place taken.
pub(super) const PUBLIC_IDLE: Duration = Duration::from_secs(3 * 60);

/// The public service and what lives with it for the session, in memory only.
pub(super) struct PublicService {
    identity: OnionIdentity,
    /// Accepts on the service, and stops it when dropped; `None` until it is
    /// launched, or while it must be launched again.
    running: Option<Task>,
    retry: Duration,
    /// The contact key of the session (decision 23), wiped on drop.
    contact: (SessionKey, XWingPublic),
}

impl PublicService {
    /// A new address and contact key, for this session alone.
    pub(super) fn new() -> Result<PublicService, UserError> {
        Ok(PublicService {
            identity: OnionIdentity::generate(),
            running: None,
            retry: Duration::ZERO,
            contact: SessionKey::generate()?,
        })
    }

    /// The address of the service, for the session.
    pub(super) fn address(&self) -> OnionAddress {
        self.identity.address()
    }

    /// Whether the service takes callers now.
    pub(super) fn is_up(&self) -> bool {
        self.running.is_some()
    }

    /// The public half of the session's contact key, given in beacons.
    pub(super) fn contact_public(&self) -> &XWingPublic {
        &self.contact.1
    }

    /// The private half: what knocks at this session are sealed to.
    pub(super) fn contact_key(&self) -> &SessionKey {
        &self.contact.0
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    /// Launches the public service, and says at which address. On failure it is
    /// tried again at a later tick.
    pub(super) fn launch_public(&mut self, now: Duration) {
        self.public.retry = now + SERVICE_RETRY;
        let mut service = match self.transport.launch(&self.public.identity, None) {
            Ok(service) => service,
            Err(e) => return self.out.push_back(Event::Error(e.into())),
        };
        let inbox = self.inbox.clone();
        let task = Task::spawn(async move {
            loop {
                let message = match service.accept().await {
                    Some(stream) => Inbox::PublicCaller(stream),
                    None => Inbox::PublicServiceDown,
                };
                let down = matches!(message, Inbox::PublicServiceDown);
                if inbox.send(message).await.is_err() || down {
                    return;
                }
            }
        });
        self.public.running = Some(task);
        info!("public service up");
        let address = self.public.identity.address();
        self.out.push_back(Event::PublicAddress(address));
    }

    pub(super) fn tick_public(&mut self, now: Duration) {
        if self.public.running.is_none() && now >= self.public.retry {
            self.launch_public(now);
        }
    }

    pub(super) fn on_public_service_down(&mut self) {
        warn!("the public service stopped");
        self.public.running = None;
    }

    fn count(&self, stage: impl Fn(&Stage) -> bool) -> (usize, Option<u64>) {
        let ids = (self.connections.iter())
            .filter(|(_, c)| stage(&c.stage))
            .map(|(id, _)| *id);
        ids.fold((0, None), |(count, oldest), id| {
            (count + 1, Some(oldest.map_or(id, |o: u64| o.min(id))))
        })
    }

    /// Someone reached the public service: anyone at all.
    pub(super) fn on_public_caller(&mut self, stream: T::Stream) {
        if self.public.running.is_none() {
            return;
        }
        let (count, oldest) = self.count(|s| matches!(s, Stage::PublicIncoming(_)));
        if let Some(oldest) = oldest.filter(|_| count >= MAX_PUBLIC_CALLERS) {
            debug!("too many public callers: the oldest is closed");
            self.connections.remove(&oldest);
        }
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect_within(stream, None, MAX_PUBLIC_FRAME_BYTES);
        let auth = PublicServerAuth::new(self.public.identity.address());
        self.keep(
            id,
            link,
            Some(deadline),
            Stage::PublicIncoming(Box::new(auth)),
        );
    }

    pub(super) fn on_public_incoming(
        &mut self,
        id: u64,
        link: Link,
        deadline: Option<Duration>,
        mut auth: Box<PublicServerAuth>,
        frame: Option<Vec<u8>>,
    ) {
        let Some(frame) = frame else {
            return;
        };
        // Only the rooms followed here, and not to those banned from them:
        // refused before anything is sent.
        let me = &self.local.profile.identity;
        let rooms = &self.public_rooms;
        let step = auth.on_frame(
            me,
            &frame,
            |id| rooms.hosts(id),
            |id, who| rooms.admits(id, who),
        );
        match step {
            Ok(PublicAuthStep { send, link: opened }) => {
                if !send.is_none_or(|frame| link.send(frame)) {
                    return;
                }
                match opened {
                    Some(public_link) => self.public_linked(id, link, public_link),
                    None => self.keep(id, link, deadline, Stage::PublicIncoming(auth)),
                }
            }
            Err(reason) => debug!(?reason, "public caller refused"),
        }
    }

    fn public_linked(&mut self, id: u64, link: Link, public_link: PublicLink) {
        let (count, _) = self.count(|s| matches!(s, Stage::PublicLinked(_)));
        let directory = public_link.purpose() == Purpose::Directory;
        if count >= MAX_PUBLIC_LINKS || (directory && !self.admit_directory_link()) {
            debug!("public link refused: all links taken");
            if let Ok(frame) = public_link.seal(&PublicBody::Busy) {
                link.send(frame);
            }
            return;
        }
        debug!(connection = id, link = ?public_link, "public link up");
        let idle = Some(self.now() + PUBLIC_IDLE);
        let purpose = public_link.purpose();
        let peer = public_link.peer();
        self.keep(id, link, idle, Stage::PublicLinked(Box::new(public_link)));
        match purpose {
            Purpose::Directory => self.directory_opened(id, None),
            Purpose::Room(room) => {
                if !self.admit_room_link(id, room, peer) {
                    self.connections.remove(&id);
                }
            }
            Purpose::Request => self.request_link_opened(id),
        }
    }

    pub(super) fn on_public_frame(
        &mut self,
        id: u64,
        link: Link,
        mut public_link: Box<PublicLink>,
        frame: Option<Vec<u8>>,
    ) {
        let Some(frame) = frame else {
            self.public_room_link_over(id);
            self.request_link_over(id);
            return self.directory_link_over(id);
        };
        match public_link.open(self.now(), &frame) {
            Ok(body) => {
                // The side that called a directory peer keeps its link alive
                // itself: only the side called cuts one that is silent.
                let called = self.called_directory(id);
                let idle = (!called).then(|| self.now() + PUBLIC_IDLE);
                let purpose = public_link.purpose();
                self.keep(id, link, idle, Stage::PublicLinked(public_link));
                self.on_public_body(id, purpose, body);
            }
            Err(reason) => {
                debug!(?reason, "public link cut");
                self.directory_link_over(id);
                self.public_room_link_over(id);
                self.request_link_over(id);
            }
        }
    }

    /// A body of the open public link `id`, bounded, read and within the
    /// link's limits.
    fn on_public_body(&mut self, id: u64, purpose: Purpose, body: PublicBody) {
        match purpose {
            Purpose::Directory => self.on_directory_body(id, body),
            Purpose::Room(room) => self.on_room_body(id, room, body),
            Purpose::Request => self.on_request_body(id, body),
        }
    }
}
