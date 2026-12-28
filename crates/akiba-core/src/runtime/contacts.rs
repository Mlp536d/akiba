//! Calls to the contacts, their sessions, messages, contacts, erase and delete.

use super::*;
use crate::directory::peers::LobbyStep;

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Calls to the contacts.

    /// Calls the contacts without a session whose turn has come: the most overdue
    /// first, so that nobody is forgotten, then those with deletions waiting.
    pub(super) fn place_calls(&mut self, now: Duration) {
        let answering: HashSet<PublicIdentity> = self
            .connections
            .values()
            .filter_map(|c| match c.stage {
                Stage::Outgoing(_, contact) => Some(contact),
                _ => None,
            })
            .collect();
        let answering_rooms: HashSet<(RoomId, PublicIdentity)> = self
            .connections
            .values()
            .filter_map(|c| match c.stage {
                Stage::RoomOutgoing(room, _, who) => Some((room, who)),
                _ => None,
            })
            .collect();
        let ringing = self.calls.values().filter(|c| c.running.is_some()).count();
        let busy = answering.len() + answering_rooms.len() + ringing + self.ringing_rooms();
        let free = MAX_CALLS.saturating_sub(busy);
        if free == 0 {
            return;
        }
        let mut due = Vec::new();
        for contact in self.local.book.iter() {
            let id = contact.identity;
            let call = self.calls.entry(id).or_default();
            if call.running.is_some()
                || self.sessions.contains_key(&id)
                || answering.contains(&id)
                || call.ended.is_some_and(|ended| now < ended + CALL_SOON)
            {
                continue;
            }
            // Unreadable: the call will tell.
            let idle = self.local.outbox.is_empty(&self.local.store, &id);
            let waiting = !idle.unwrap_or(false);
            let soon = waiting || now < call.soon_until;
            let pause = if soon { CALL_SOON } else { CALL_LATE };
            let turn = call.ended.map(|ended| ended + pause);
            if turn.is_none_or(|turn| now >= turn) {
                due.push((turn, !waiting, rooms::Due::Contact(id, contact.onion)));
            }
        }
        let room_due = self.due_room_calls(now, &answering_rooms);
        due.extend(room_due.into_iter().map(|(turn, due)| (turn, true, due)));
        due.sort_by_key(|(turn, idle, _)| (*turn, *idle));
        for (.., due) in due.into_iter().take(free) {
            let (id, onion) = match due {
                rooms::Due::Contact(id, onion) => (id, onion),
                rooms::Due::Room(room, who, address) => {
                    self.call_member(room, who, address);
                    continue;
                }
            };
            let number = self.new_id();
            let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
            let task = Task::spawn(async move {
                let stream = connect_with_retry(&*transport, &onion, &RetryPolicy::PEER).await;
                let _ = inbox.send(Inbox::Called(id, number, stream)).await;
            });
            self.calls.entry(id).or_default().running = Some((number, task));
        }
    }

    pub(super) fn on_called(
        &mut self,
        contact: PublicIdentity,
        number: u64,
        stream: Result<T::Stream, ConnectError>,
    ) {
        // Otherwise given up since.
        let current = self
            .calls
            .get_mut(&contact)
            .and_then(|call| call.running.take_if(|(running, _)| *running == number));
        if current.is_none() {
            return;
        }
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(reason = connect_error_kind(&e), "contact not reached");
                return self.call_ended(contact);
            }
        };
        let Some((auth, hello)) = self
            .local
            .book
            .get(&contact)
            .map(|c| ClientAuth::new(&self.local.profile.identity, c))
        else {
            return;
        };
        let deadline = self.now() + AUTH_TIMEOUT;
        let (id, link) = self.connect(stream, None);
        link.send(encode_frame(&hello));
        let stage = Stage::Outgoing(Box::new(auth), contact);
        self.keep(id, link, Some(deadline), stage);
    }

    pub(super) fn call_ended(&mut self, contact: PublicIdentity) {
        let now = self.now();
        self.calls.entry(contact).or_default().ended = Some(now);
    }

    // Sessions.

    /// `contact` is authenticated on this connection, which `client` opened.
    pub(super) fn open_session(
        &mut self,
        id: u64,
        link: Link,
        contact: PublicIdentity,
        client: PublicIdentity,
    ) {
        let now = self.now();
        let last = self.arrivals.get(&contact).filter(|_| client == contact);
        if last.is_some_and(|last| now < *last + SESSION_INTERVAL) {
            debug!("the contact reconnects too fast");
            return send_close(&link);
        }
        let stale = |s: &Session| now >= s.opened + STALE_SESSION;
        if self.sessions.get(&contact).is_some_and(stale) {
            self.registry.release(&contact);
        }
        if self.registry.admit(&contact, client) == Admission::RejectNew {
            send_close(&link);
            if client == self.local.me() {
                self.call_ended(contact);
            }
            return;
        }
        if client == contact {
            self.arrivals.insert(contact, now);
        }
        // Its copy of the group is dropped here, before the group is loaded.
        let replaced = self.sessions.remove(&contact).map(|s| s.connection);
        if let Some(old) = replaced.and_then(|id| self.connections.remove(&id)) {
            send_close(&old.link);
        }
        self.calls.insert(contact, Call::default());

        // The store always holds the latest group: a session saves it before
        // anything made with it leaves.
        let (book, mut env) = self.local.split();
        let opened = match book.get(&contact) {
            Some(c) => DmGroup::load(env.store, &c.room.0)
                .and_then(|group| group.ok_or(MlsError::Damaged))
                .map_err(SessionError::from)
                .and_then(|group| DmSession::new(&mut env, c, group)),
            None => Err(SessionError::ContactGone),
        };
        match opened {
            Ok((session, out)) => {
                info!(connection = id, "session opened");
                let session = Session {
                    connection: id,
                    session,
                    opened: now,
                    heard: now,
                    pinged: false,
                };
                self.sessions.insert(contact, session);
                self.keep(id, link, None, Stage::Session(contact));
                if replaced.is_none() {
                    self.show_online(contact, true);
                }
                self.carry_out(&contact, out);
                self.resume_invites(contact);
                // A node short of the directory asks its contacts into it.
                self.offer_lobby_peers(contact, LobbyStep::Opened);
            }
            Err(e) => {
                send_close(&link);
                self.registry.release(&contact);
                self.call_ended(contact);
                if replaced.is_some() {
                    self.went_offline(contact);
                }
                self.session_failed(&contact, e);
            }
        }
    }

    pub(super) fn with_session(
        &mut self,
        contact: &PublicIdentity,
        f: impl FnOnce(&mut DmSession, &mut Env<'_, C>) -> Result<Vec<SessionOut>, SessionError>,
    ) {
        let Some(session) = self.sessions.get_mut(contact) else {
            return;
        };
        let (_, mut env) = self.local.split();
        match f(&mut session.session, &mut env) {
            Ok(out) => self.carry_out(contact, out),
            Err(e) => {
                self.hang_up(contact);
                self.session_failed(contact, e);
            }
        }
    }

    pub(super) fn carry_out(&mut self, contact: &PublicIdentity, out: Vec<SessionOut>) {
        let mut over = false;
        let room = self.local.book.get(contact).map(|c| c.room);
        for out in out {
            match out {
                SessionOut::Send(frame) => {
                    let connection = self
                        .sessions
                        .get(contact)
                        .and_then(|s| self.connections.get(&s.connection));
                    // What follows may still be an event: it must be shown.
                    over |= !connection.is_some_and(|c| c.link.send(encode_frame(&frame)));
                }
                SessionOut::Deliver(message) => {
                    self.show_message(view(&message, MessageState::Received));
                }
                SessionOut::Delivered(key) => self.out.push_back(Event::Delivered(key)),
                SessionOut::Refused { key, clock } => {
                    self.out.push_back(Event::Refused(key));
                    if clock {
                        self.show_clock_differs(contact);
                    }
                }
                SessionOut::ClockDiffers => self.show_clock_differs(contact),
                SessionOut::Deleted { key } => {
                    self.out
                        .extend(room.map(|room| Event::Deleted { room, key }));
                }
                SessionOut::StorageFull { theirs } => {
                    let full = room.map(|room| Event::StorageFull { room, theirs });
                    self.out.extend(full);
                }
                SessionOut::GroupRecreated => info!("conversation keys recreated"),
                SessionOut::Room(payload) => self.on_room_payload(*contact, payload),
                SessionOut::LobbyPeers(peers) => self.on_lobby_peers(*contact, peers),
                SessionOut::Close(reason) => {
                    info!(?reason, "session closed");
                    over = true;
                }
            }
        }
        if over {
            self.session_over(contact);
        }
    }

    /// Silent for [`PING_AFTER`], the contact is asked for a pong; still silent
    /// [`PONG_WITHIN`] later, the session is dead. A session can die without a word:
    /// a computer asleep, a network gone.
    pub(super) fn is_dead(&mut self, contact: &PublicIdentity, now: Duration) -> bool {
        let Some(session) = self.sessions.get_mut(contact) else {
            return false;
        };
        let silent = now.saturating_sub(session.heard);
        if silent >= PING_AFTER + PONG_WITHIN {
            return true;
        }
        if silent >= PING_AFTER && !session.pinged {
            session.pinged = true;
            let ping = encode_frame(&SessionFrame::new(SessionBody::Ping));
            let connection = self.connections.get(&session.connection);
            return !connection.is_some_and(|c| c.link.send(ping));
        }
        false
    }

    /// Once per contact and launch; someone else is not named, nor announced.
    pub(super) fn show_older(&mut self, claimed: Option<PublicIdentity>) {
        let Some(contact) = claimed.and_then(|id| self.local.book.get(&id)) else {
            return;
        };
        if self.older.insert(contact.identity) {
            let name = Some(contact.local_name.clone());
            self.out
                .push_back(Event::Error(UserError::OldVersion { name }));
        }
    }

    /// Ends the session, telling the contact.
    pub(super) fn hang_up(&mut self, contact: &PublicIdentity) {
        let connection = self
            .sessions
            .get(contact)
            .and_then(|s| self.connections.get(&s.connection));
        if let Some(connection) = connection {
            send_close(&connection.link);
        }
        self.session_over(contact);
    }

    pub(super) fn session_over(&mut self, contact: &PublicIdentity) {
        let Some(session) = self.sessions.remove(contact) else {
            return;
        };
        self.connections.remove(&session.connection);
        self.registry.release(contact);
        let now = self.now();
        let call = self.calls.entry(*contact).or_default();
        call.ended = Some(now);
        call.soon_until = now + CALL_LATE;
        self.went_offline(*contact);
    }

    /// What the contact did not acknowledge is not kept for later (ADR 0016).
    fn went_offline(&mut self, contact: PublicIdentity) {
        self.show_online(contact, false);
        let dropped = self.local.outbox.drop_waiting(&contact);
        self.out.extend(dropped.into_iter().map(Event::Refused));
    }

    /// With an open session: the one rule for showing and for writing.
    fn is_online(&self, contact: &PublicIdentity) -> bool {
        self.sessions.contains_key(contact)
    }

    /// After a local failure, messages may have been stored without being shown.
    pub(super) fn session_failed(&mut self, contact: &PublicIdentity, e: SessionError) {
        warn!("session failed: {e}");
        if !matches!(e, SessionError::ContactGone) {
            self.out.push_back(Event::Error(e.into()));
        }
        self.show_conversation(contact);
    }

    pub(super) fn hang_up_everyone(&mut self) {
        for (_, connection) in std::mem::take(&mut self.connections) {
            match connection.stage {
                Stage::Exchange(exchange) => {
                    self.abort(&connection.link, exchange, AbortReason::Cancelled);
                }
                // Room and public links have no word to close: the connection ends.
                Stage::RoomIncoming(..)
                | Stage::RoomOutgoing(..)
                | Stage::RoomLinked(..)
                | Stage::PublicIncoming(_)
                | Stage::PublicLinked(_) => {}
                _ => send_close(&connection.link),
            }
        }
        self.sessions.clear();
    }

    // Messages.

    pub(super) fn send_message(
        &mut self,
        to: PublicIdentity,
        mode: MessageMode,
        body: Body,
    ) -> Result<(), UserError> {
        let room = self.local.book.get(&to);
        let room = room.ok_or(UserError::UnknownContact)?.room;
        if !self.is_online(&to) {
            return Err(UserError::ContactOffline);
        }
        let local = &mut self.local;
        let sent_at = local.clock.wall();
        let message = SignedMessage::sign(&local.profile.identity, room, sent_at, mode, body)?;
        let view = view(&message, MessageState::Pending);
        if mode.is_ephemeral() {
            local.ephemeral.insert(message.clone())?;
        }
        local
            .outbox
            .push(&local.store, &local.clock, &to, message)?;
        self.show_message(view);
        self.with_session(&to, |session, env| session.flush(env));
        Ok(())
    }

    pub(super) fn purge(&mut self) {
        self.local.outbox.purge_expired(&self.local.clock);
        let ephemeral = &mut self.local.ephemeral;
        ephemeral.purge_expired();
        for key in self
            .shown
            .extract_if(|key| ephemeral.remaining(key).is_none())
        {
            self.out.push_back(Event::Expired(key));
        }
    }

    /// Shows `message`, unless its author is ignored.
    pub(super) fn show_message(&mut self, message: MessageView) {
        if message.author != self.local.me() && self.local.ignored.contains(&message.author) {
            return;
        }
        if message.mode.is_ephemeral() {
            self.shown.insert(message.key);
        }
        self.out.push_back(Event::Message(message));
    }

    pub(super) fn show_clock_differs(&mut self, contact: &PublicIdentity) {
        if let Some(contact) = self.local.book.get(contact)
            && self.wrong_clocks.insert(contact.identity)
        {
            let name = contact.local_name.clone();
            self.out
                .push_back(Event::Error(UserError::ClockDiffers { name }));
        }
    }

    pub(super) fn show_conversation(&mut self, contact: &PublicIdentity) {
        match self.local.conversation(contact) {
            Ok((messages, older)) => {
                messages.into_iter().for_each(|m| self.show_message(m));
                self.out.extend(older.map(Event::OlderMessages));
            }
            Err(e) => self.out.push_back(Event::Error(e)),
        }
    }

    // Contacts.

    pub(super) fn contact_view(&self, id: &PublicIdentity) -> Option<ContactView> {
        let contact = self.local.book.get(id)?;
        Some(ContactView {
            identity: *id,
            local_name: contact.local_name.clone(),
            room: contact.room,
            fingerprint: id.fingerprint(),
            online: self.is_online(id),
        })
    }

    pub(super) fn show_contacts(&mut self) {
        let contacts = self.local.book.iter();
        let contacts = contacts.filter_map(|c| self.contact_view(&c.identity));
        let event = Event::Contacts(contacts.collect());
        self.out.push_back(event);
    }

    pub(super) fn show_online(&mut self, id: PublicIdentity, online: bool) {
        self.out.push_back(Event::ContactOnline { id, online });
    }

    pub(super) fn show_everything(&mut self) {
        self.show_contacts();
        let contacts: Vec<_> = self.local.book.iter().map(|c| c.identity).collect();
        for contact in contacts {
            self.show_conversation(&contact);
        }
        self.show_rooms_at_start();
        self.show_modes();
        self.show_nick();
        self.show_ignored();
    }

    pub(super) fn show_ignored(&mut self) {
        let ignored = self.local.ignored.iter().copied().collect();
        self.out.push_back(Event::Ignored(ignored));
    }

    /// Ignores `who`: their messages are no longer shown, and in a public
    /// room no longer relayed. Those shown already stay on screen.
    pub(super) fn ignore(&mut self, who: PublicIdentity) -> Result<(), UserError> {
        if who == self.local.me() {
            return Err(UserError::CannotIgnoreYourself);
        }
        if self.local.ignored.ignore(&self.local.store, who)? {
            self.show_ignored();
        }
        Ok(())
    }

    pub(super) fn show_nick(&mut self) {
        let nick = self.local.profile.nick.clone();
        self.out.push_back(Event::Nick(nick));
    }

    /// Ends every connection and call with a contact whose keys will change.
    pub(super) fn forget_connections(&mut self, id: &PublicIdentity) {
        self.hang_up(id);
        self.connections
            .retain(|_, c| !matches!(&c.stage, Stage::Outgoing(_, contact) if contact == id));
        self.calls.remove(id);
        self.arrivals.remove(id);
    }

    pub(super) fn forget_client_key(&self, onion: &OnionAddress) {
        if self.transport.set_client_key(onion, None).is_err() {
            warn!("a client key could not be removed");
        }
    }

    pub(super) fn add_contact(&mut self, new: NewContact) -> Result<ContactView, UserError> {
        let id = new.identity;
        // Only this person learns of it: the other side is told nothing.
        let taken =
            self.local.book.iter().find(|c| {
                c.identity != id && (c.onion == new.onion || c.their_key == new.their_key)
            });
        if let Some(contact) = taken {
            let name = contact.local_name.clone();
            return Err(UserError::ContactConflict { name });
        }
        self.forget_connections(&id);
        let previous = self.local.book.get(&id).map(|c| c.onion);
        let onion = new.onion;
        let now = self.local.clock.wall();
        // Left by an older version for a contact removed since.
        let room = RoomId(new.group.key());
        let me = &self.local.profile.identity;
        if Outbox::drop_queued_by_older_version(&self.local.store, me, &id, &room, now)? {
            self.local.store.request_compaction()?;
        }
        self.local.book.upsert(&self.local.store, new, now)?;
        if let Some(previous) = previous.filter(|previous| *previous != onion) {
            self.forget_client_key(&previous);
        }
        self.sync_access();
        self.sync_rooms_keys();
        let call = Call {
            soon_until: self.now() + CALL_LATE,
            ..Call::default()
        };
        self.calls.insert(id, call);
        self.show_contacts();
        self.contact_view(&id).ok_or(UserError::Internal)
    }

    pub(super) fn remove_contact(
        &mut self,
        id: &PublicIdentity,
        erase: bool,
    ) -> Result<(), UserError> {
        let contact = self.local.book.get(id).ok_or(UserError::UnknownContact)?;
        let (onion, room) = (contact.onion, contact.room);
        // While the contact is known: an erase cut short is finished at the next start.
        if erase {
            self.erase_conversation(id)?;
        }
        self.forget_ephemeral(&room, true);
        self.forget_connections(id);
        // One already confirmed here would bring the contact back.
        self.cancel_exchanges(|e| e.peer == Some(*id));
        self.local.book.remove(&self.local.store, id)?;
        settings::forget_mode(&self.local.store, &room)?;
        self.calls.remove(id);
        self.forget_client_key(&onion);
        self.sync_access();
        self.sync_rooms_keys();
        self.show_contacts();
        Ok(())
    }

    /// The contact whose conversation is `room`.
    pub(super) fn contact_of(&self, room: &RoomId) -> Result<PublicIdentity, UserError> {
        let mut contacts = self.local.book.iter();
        let contact = contacts.find(|c| c.room == *room);
        contact.map(|c| c.identity).ok_or(UserError::UnknownContact)
    }

    /// Forgets the ephemeral messages of `room` kept in memory; `announce`: as expired.
    pub(super) fn forget_ephemeral(&mut self, room: &RoomId, announce: bool) {
        for key in self.local.ephemeral.remove_room(room) {
            if self.shown.remove(&key) && announce {
                self.out.push_back(Event::Expired(key));
            }
        }
    }

    // Erase and delete.

    /// Erases this computer's copy of the conversation, and what is on its way there.
    /// Deletions still leave: they are for the contact's copy.
    pub(super) fn erase_conversation(&mut self, contact: &PublicIdentity) -> Result<(), UserError> {
        let room = self
            .local
            .book
            .get(contact)
            .ok_or(UserError::UnknownContact)?
            .room;
        let local = &mut self.local;
        PermanentLog::new(&local.store).erase(&room, local.clock.wall())?;
        local.store.request_compaction()?;
        local.outbox.drop_waiting(contact);
        local.outbox.forget_unconfirmed(&local.store, contact)?;
        local.oldest.remove(&room);
        self.forget_ephemeral(&room, false);
        self.out.push_back(Event::Erased(room));
        // Space again: the next session takes the contact's permanent messages.
        if self
            .sessions
            .get(contact)
            .is_some_and(|s| s.session.full_here())
        {
            self.hang_up(contact);
        }
        Ok(())
    }

    pub(super) fn delete_message(
        &mut self,
        room: RoomId,
        key: MessageKey,
    ) -> Result<(), UserError> {
        let contact = self.contact_of(&room)?;
        let local = &mut self.local;
        if key.author != local.me() {
            return Err(UserError::CannotDelete);
        }
        let log = PermanentLog::new(&local.store);
        match log.get(&room, &key)? {
            Some(StoredEntry::Message { .. }) => {}
            Some(StoredEntry::Deleted { .. }) => {
                self.out.push_back(Event::Deleted { room, key });
                return Ok(());
            }
            None => return Err(UserError::CannotDelete),
        }
        let at = local.clock.wall();
        let deletion = SignedDeletion::sign(&local.profile.identity, room, key, at);
        // Queued first: after a crash between the two, it still leaves.
        if !local
            .outbox
            .push_deletion(&local.store, &contact, &deletion)?
        {
            return Err(UserError::TooManyDeletions);
        }
        log.delete_for_everyone(&deletion)?;
        local.outbox.withdraw(&contact, &key);
        self.out.push_back(Event::Deleted { room, key });
        self.with_session(&contact, |session, env| session.flush(env));
        Ok(())
    }
}
