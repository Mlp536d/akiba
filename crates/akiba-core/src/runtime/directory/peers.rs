//! How a node gets into the directory and finds its peers (plan 5, decision
//! 15 and task 11): `PeersWanted` and `Peers` on the directory links, the
//! addresses a contact gives in the conversation, and the address the person
//! pastes. What each gives is only a candidate, chosen as
//! [`crate::directory::peers`] says.
//!
//! Logs never hold an address.

use akiba_proto::public::MAX_PEERS;
use akiba_proto::session::MAX_LOBBY_PEERS;
use sha2::{Digest, Sha256};

use super::*;
use crate::directory::peers::{LobbyStep, addresses, lobby_peers_due, relayed};
use crate::events::PastedAddress;

/// One `PeersWanted` of a link answered per period at most.
const PEERS_PERIOD: Duration = Duration::from_secs(60);
/// A pasted address whose link says nothing of the directory for this long
/// is no Akiba session: the person is told. An Akiba session answers the
/// `PeersWanted` sent as the link opens within a few seconds over Tor.
const PASTED_ANSWER: Duration = Duration::from_secs(30);

fn key(address: &OnionAddress) -> Option<OnionKey> {
    OnionKey::from_bytes(&address.to_bytes())
}

/// An order drawn for one answer: two answers do not give the same peers.
fn shuffled() -> impl Fn(&[u8; 32]) -> [u8; 32] {
    let seed = *crate::random::<32>();
    move |peer| {
        let mut hash = Sha256::new();
        hash.update(seed);
        hash.update(peer);
        hash.finalize().into()
    }
}

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // On the directory links.

    /// Sends `PeersWanted` on `id`, past the share of its frames: it also
    /// keeps the link alive. `false` if the connection is lost.
    pub(super) fn ask_peers(&mut self, id: u64) -> bool {
        let now = self.now();
        if let Some(link) = self.directory.links.get_mut(&id) {
            link.sent.hit(now, usize::MAX);
            link.last_sent = now;
            link.asked = true;
        }
        self.send_public(id, &PublicBody::PeersWanted)
    }

    /// The addresses of the neighbours and of the beacons held, but this
    /// node's and the asker's: once per [`PEERS_PERIOD`] and link, within its
    /// share of frames, even when there are none, so that a node that pasted
    /// this address learns it reached a session. Asked sooner, it answers
    /// nothing, and the link stays.
    pub(super) fn answer_peers(&mut self, id: u64) {
        let now = self.now();
        let run = &mut self.directory;
        let Some(link) = run.links.get_mut(&id) else {
            return;
        };
        if link.asked_at.is_some_and(|at| now < at + PEERS_PERIOD) {
            debug!("peers asked again within the minute: not answered");
            return;
        }
        link.asked_at = Some(now);
        let mut except: Vec<OnionKey> = link.peer.as_ref().and_then(key).into_iter().collect();
        except.extend(key(&self.public.address()));
        let neighbours: Vec<OnionKey> = run.neighbours().iter().filter_map(key).collect();
        let beacons: Vec<OnionKey> = run.book.peers().iter().filter_map(key).collect();
        let peers = addresses(None, &neighbours, &beacons, &except, MAX_PEERS, shuffled());
        let Some(link) = run.links.get_mut(&id) else {
            return;
        };
        let pending = self.connections.get(&id).map(|c| c.link.pending());
        if link.sent.count(now) >= DIRECTORY_FRAMES || pending.is_none_or(|p| p >= MAX_PENDING) {
            return;
        }
        link.sent.hit(now, DIRECTORY_FRAMES);
        link.last_sent = now;
        if !self.send_public(id, &PublicBody::Peers(peers)) {
            self.cut_directory_link(id);
        }
    }

    /// A `Peers` answer on `id`: candidates, all of one source, the peer
    /// that answered, if this side asked; dropped otherwise.
    pub(super) fn take_peers(&mut self, id: u64, peers: Vec<OnionKey>) {
        let me = self.public.address();
        let run = &mut self.directory;
        let Some(link) = run.links.get_mut(&id) else {
            return;
        };
        // Only links this side called ask: theirs has an address.
        let (true, Some(by)) = (std::mem::take(&mut link.asked), link.peer) else {
            debug!("peers nobody asked for: dropped");
            return;
        };
        let source = Source::Answer(by);
        let busy = run.busy();
        for peer in peers {
            match OnionAddress::from_bytes(&peer.to_bytes()) {
                Ok(peer) if peer != me => {
                    run.candidates.learn(peer, source, &busy);
                }
                _ => {}
            }
        }
    }

    /// A call to `peer` failed for the `failures`th time in a row. An address
    /// the person pasted, and nothing else gave, is not called again; nor one
    /// failed [`FORGET_AFTER`] times. If it was the last one pasted, the
    /// person is told.
    pub(super) fn directory_call_failed(&mut self, peer: OnionAddress, failures: u32) {
        let run = &mut self.directory;
        let pasted_only =
            (run.candidates.get(&peer)).is_some_and(|p| p.sole() == Some(Source::Pasted));
        run.candidates.failed(&peer);
        if pasted_only || failures >= FORGET_AFTER {
            run.candidates.forget(&peer);
        }
        if run.pasted.as_ref().is_some_and(|p| p.address == peer) {
            self.pasted_unreachable();
        }
    }

    /// Whether `id` is the link to the address pasted last.
    pub(super) fn pasted_link(&self, id: u64) -> bool {
        (self.directory.pasted.as_ref()).is_some_and(|p| p.link == Some(id))
    }

    /// The address pasted last answered nothing of use: the person is told,
    /// and may paste another.
    pub(super) fn pasted_unreachable(&mut self) {
        if self.directory.pasted.take().is_some() {
            debug!("pasted address not reached");
            self.out.push_back(Event::LobbyAddressUnreachable);
        }
    }

    /// A body on the link `id`: if it is the pasted address's, it answered as
    /// a session of the directory, or said it is busy.
    pub(super) fn pasted_answered(&mut self, id: u64, body: &PublicBody) {
        if !self.pasted_link(id) {
            return;
        }
        match body {
            PublicBody::Listings(_)
            | PublicBody::Beacons(_)
            | PublicBody::Peers(_)
            | PublicBody::PeersWanted => self.directory.pasted = None,
            PublicBody::Busy => {
                self.directory.pasted = None;
                debug!("pasted address busy");
                self.out.push_back(Event::LobbyAddressBusy);
            }
            // Cut as a forgery: told when the link is over.
            _ => {}
        }
    }

    /// The link to the address pasted last said nothing of the directory
    /// within [`PASTED_ANSWER`]: no Akiba session is behind it.
    pub(super) fn pasted_silent(&mut self, now: Duration) {
        let silent = (self.directory.pasted.as_ref())
            .and_then(|p| p.link.filter(|_| now >= p.since + PASTED_ANSWER));
        if let Some(id) = silent {
            self.pasted_unreachable();
            self.cut_directory_link(id);
        }
    }

    // The person.

    pub(in crate::runtime) fn copy_lobby_address(&mut self) {
        let address = self.public.address();
        self.out.push_back(Event::LobbyAddress(address));
    }

    /// Calls the address pasted at once, whatever the turn of the other
    /// calls: the person waits. It replaces the one pasted before, which is
    /// no longer reported.
    pub(in crate::runtime) fn paste_lobby_address(
        &mut self,
        text: &PastedAddress,
    ) -> Result<(), UserError> {
        let address = OnionAddress::parse(text.as_str().trim())
            .map_err(|_| UserError::InvalidLobbyAddress)?;
        if address == self.public.address() {
            return Err(UserError::OwnLobbyAddress);
        }
        let run = &mut self.directory;
        let busy = run.busy();
        run.candidates.learn(address, Source::Pasted, &busy);
        // Pasted again while it is called or watched: the watch goes on.
        if run.pasted.as_ref().is_some_and(|p| p.address == address) {
            return Ok(());
        }
        if run.links.values().any(|l| l.peer == Some(address)) {
            run.pasted = None;
            return Ok(());
        }
        run.pasted = Some(Pasted {
            address,
            link: None,
            since: self.local.clock.mono(),
        });
        let running = (run.calls.get(&address)).is_some_and(|c| c.running.is_some());
        if !running {
            debug!("pasted address called");
            self.call_directory(address);
        }
        Ok(())
    }

    // The contacts.

    /// What this node gives a contact: its own public address first, then
    /// those of its neighbours and of the beacons it holds. The contact
    /// takes the first for this node's own (see [`relayed`]): it is always
    /// there, up or not yet, or nothing is given.
    fn lobby_peers(&self) -> Vec<OnionKey> {
        let run = &self.directory;
        let Some(own) = key(&self.public.address()) else {
            return Vec::new();
        };
        let neighbours: Vec<OnionKey> = run.neighbours().iter().filter_map(key).collect();
        let beacons: Vec<OnionKey> = run.book.peers().iter().filter_map(key).collect();
        addresses(
            Some(own),
            &neighbours,
            &beacons,
            &[],
            MAX_LOBBY_PEERS,
            shuffled(),
        )
    }

    /// Sends the addresses of the directory to `contact` if they are due: see
    /// [`lobby_peers_due`].
    pub(in crate::runtime) fn offer_lobby_peers(
        &mut self,
        contact: PublicIdentity,
        step: LobbyStep,
    ) {
        let is_contact = self.local.book.get(&contact).is_some();
        let Some(session) = self.sessions.get(&contact) else {
            return;
        };
        let sent = session.session.lobby_peers_sent();
        let neighbours = self.directory.neighbours().len();
        if !lobby_peers_due(is_contact, step, neighbours, sent) {
            return;
        }
        let peers = self.lobby_peers();
        self.with_session(&contact, |session, env| {
            session.send_lobby_peers(env, peers)
        });
    }

    /// Addresses of the directory a contact gave: candidates, then this
    /// node's own, once per session.
    pub(in crate::runtime) fn on_lobby_peers(
        &mut self,
        contact: PublicIdentity,
        peers: Vec<OnionKey>,
    ) {
        if self.local.book.get(&contact).is_none() {
            return;
        }
        let me = self.public.address();
        let run = &mut self.directory;
        let busy = run.busy();
        for (peer, source) in relayed(contact, &peers) {
            if peer != me {
                run.candidates.learn(peer, source, &busy);
            }
        }
        self.offer_lobby_peers(contact, LobbyStep::Received);
    }
}
