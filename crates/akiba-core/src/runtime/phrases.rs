//! Phrases issued and typed here, and their exchanges.

use super::*;

impl<T: Transport, C: Clock + Clone + Send + 'static> Core<T, C> {
    // Phrases issued here.

    pub(super) fn derive_keys(
        &self,
        phrase: Phrase,
        wrap: impl FnOnce(Result<PhraseKeys, KdfError>) -> Inbox<T::Stream> + Send + 'static,
    ) {
        let (kdf, inbox) = (self.phrase_kdf, self.inbox.clone());
        tokio::task::spawn_blocking(move || {
            let keys = PhraseKeys::derive_with(&phrase, &kdf);
            let _ = inbox.blocking_send(wrap(keys));
        });
    }

    /// Also when the list is full: the end of the exchange decides, once it knows
    /// whether the other person is a contact already.
    /// `room`: a room phrase, which only its owner and moderators may give.
    pub(super) fn create_phrase(&mut self, room: Option<RoomId>) -> Result<(), UserError> {
        if let Some(room) = &room {
            self.phrase_room(room)?;
        }
        let (wall, mono) = (self.local.clock.wall(), self.now());
        let (id, phrase) = self.invites.issue(wall, mono);
        let ttl = u64::try_from(PHRASE_TTL.as_millis()).unwrap_or(0);
        let new = NewPhrase {
            id,
            room,
            text: PhraseText::new(phrase.canonical()),
            mono_end: mono + PHRASE_TTL,
            wall_end: Timestamp(wall.0.saturating_add(ttl)),
        };
        self.derive_keys(phrase, move |keys| Inbox::PhraseKeys(new, keys));
        Ok(())
    }

    pub(super) fn on_phrase_keys(&mut self, new: NewPhrase, keys: Result<PhraseKeys, KdfError>) {
        let id = new.id;
        let launched = keys
            .map_err(|e| UserError::from(StoreError::from(e)))
            .and_then(|keys| {
                let clients = [keys.client_auth().public()];
                let service = self.transport.launch(&keys.onion(), Some(&clients));
                Ok((service?, keys))
            });
        let (mut service, keys) = match launched {
            Ok(launched) => launched,
            Err(e) => {
                self.invites.cancel(id);
                return self.out.push_back(Event::Error(e));
            }
        };
        let inbox = self.inbox.clone();
        let service = Arc::new(Task::spawn(async move {
            while let Some(stream) = service.accept().await {
                if inbox.send(Inbox::PhraseCaller(id, stream)).await.is_err() {
                    return;
                }
            }
        }));
        let issued = Issued {
            keys,
            room: new.room,
            mono_end: new.mono_end,
            wall_end: new.wall_end,
            service,
            cut: 0,
            spent: false,
        };
        self.issued.insert(id, issued);
        self.out.push_back(Event::PhraseCreated {
            id,
            phrase: new.text,
            expires_at: new.wall_end,
        });
    }

    /// Someone who has the phrase reached its temporary service.
    pub(super) fn on_phrase_caller(&mut self, invite: InviteId, stream: T::Stream) {
        let Some(issued) = self.issued.get(&invite) else {
            return;
        };
        let (sealer, opener) = FrameKeys::issuer(issued.keys.handshake_key()).split();
        let card = self.new_card();
        let mut handshake = IssuerHandshake::new(
            &issued.keys,
            self.local.me(),
            self.local.profile.nick.clone(),
            card,
        );
        if let Some(room) = &issued.room {
            // Its rights are checked again when the invitation is made.
            match self.phrase_room(room) {
                Ok(room) => handshake = handshake.for_room(room),
                Err(_) => return,
            }
        }
        let side = Side::Issuer(handshake);
        let service = issued.service.clone();
        // The oldest silent caller leaves its place: the person the phrase is for
        // speaks at once, and must get in even if someone else holds every place.
        let silent = self.silent_callers(invite);
        let oldest = silent.iter().copied().min();
        if let Some(oldest) = oldest.filter(|_| silent.len() >= MAX_PHRASE_CALLERS) {
            self.connections.remove(&oldest);
            self.caller_cut(invite);
            if !self.issued.contains_key(&invite) {
                return;
            }
        }
        let deadline = self.now() + FIRST_FRAME_DEADLINE;
        let (id, link) = self.connect(stream, Some(service));
        let exchange = Exchange {
            id: None,
            invite: Some(invite),
            peer: None,
            sealer,
            opener,
            side,
        };
        let stage = Stage::Exchange(Box::new(exchange));
        self.keep(id, link, Some(deadline), stage);
    }

    /// The connections of the callers of this phrase that have not said hello yet.
    fn silent_callers(&self, invite: InviteId) -> Vec<u64> {
        let silent = self.connections.iter().filter(
            |(_, c)| matches!(&c.stage, Stage::Exchange(e) if e.silent_caller_of() == Some(invite)),
        );
        silent.map(|(id, _)| *id).collect()
    }

    /// A call closed without a hello: cut, hung up, or saying something else. To
    /// count once per call. On reaching
    /// [`MAX_CUT_CALLERS`] the phrase is cancelled, unless it was spent already.
    pub(super) fn caller_cut(&mut self, invite: InviteId) {
        let Some(issued) = self.issued.get_mut(&invite).filter(|i| !i.spent) else {
            return;
        };
        issued.cut += 1;
        if issued.cut < MAX_CUT_CALLERS {
            return;
        }
        // The callers left would keep its service running.
        for id in self.silent_callers(invite) {
            self.connections.remove(&id);
        }
        self.cancel_phrase(invite);
        let reason = CancelReason::Contested;
        self.out
            .push_back(Event::PhraseCancelled { invite, reason });
    }

    pub(super) fn new_card(&self) -> MyCard {
        MyCard {
            onion: self.onion.address(),
            reach_key: ClientAuthSecret::generate(),
        }
    }

    pub(super) fn cancel_phrase(&mut self, invite: InviteId) {
        self.invites.cancel(invite);
        self.cancel_exchanges(|e| e.invite == Some(invite) && e.id.is_some());
        self.issued.remove(&invite);
    }

    pub(super) fn cancel_exchanges(&mut self, which: impl Fn(&Exchange) -> bool) {
        let cancelled: Vec<Connection> = self
            .connections
            .extract_if(|_, c| matches!(&c.stage, Stage::Exchange(e) if which(e)))
            .map(|(_, connection)| connection)
            .collect();
        for Connection { link, stage, .. } in cancelled {
            if let Stage::Exchange(exchange) = stage {
                self.abort(&link, exchange, AbortReason::Cancelled);
            }
        }
    }

    /// Stops the services of expired phrases, except during their exchange.
    pub(super) fn expire_phrases(&mut self, now: Duration) {
        let wall = self.local.clock.wall();
        let connections = &self.connections;
        self.issued.retain(|invite, issued| {
            let running = |c: &Connection| {
                matches!(&c.stage, Stage::Exchange(e) if e.invite == Some(*invite) && e.id.is_some())
            };
            (now < issued.mono_end && wall < issued.wall_end)
                || connections.values().any(running)
        });
    }

    // Phrases typed here.

    /// As [`Core::create_phrase`], also when the list is full.
    pub(super) fn join(&mut self, text: &PhraseText) -> Result<(), UserError> {
        let phrase = Phrase::parse(text.as_str())?;
        self.stop_joining();
        let id = ExchangeId(self.new_id());
        self.joining = Some(Joining { id, call: None });
        self.derive_keys(phrase, move |keys| Inbox::JoinKeys(id, keys));
        Ok(())
    }

    pub(super) fn cancel_join(&mut self) {
        self.stop_joining();
        self.cancel_exchanges(|e| e.invite.is_none());
    }

    /// The keys, if the temporary service was being called.
    pub(super) fn stop_joining(&mut self) -> Option<PhraseKeys> {
        let (keys, _) = self.joining.take()?.call?;
        self.forget_client_key(&keys.onion().address());
        Some(keys)
    }

    pub(super) fn on_join_keys(&mut self, id: ExchangeId, keys: Result<PhraseKeys, KdfError>) {
        let Some(joining) = self.joining.as_mut().filter(|j| j.id == id) else {
            return;
        };
        let keys = keys
            .map_err(|e| UserError::from(StoreError::from(e)))
            .and_then(|keys| {
                let (onion, key) = (keys.onion().address(), keys.client_auth());
                self.transport.set_client_key(&onion, Some(&key))?;
                Ok(keys)
            });
        let keys = match keys {
            Ok(keys) => keys,
            Err(e) => {
                self.joining = None;
                return self.out.push_back(Event::Error(e));
            }
        };
        let onion = keys.onion().address();
        let (transport, inbox) = (self.transport.clone(), self.inbox.clone());
        // Only the connection is tried again, never the exchange: each one gives
        // someone in the middle a guess at the code.
        let task = Task::spawn(async move {
            let stream = connect_with_retry(&*transport, &onion, &RetryPolicy::PEER).await;
            let _ = inbox.send(Inbox::Joined(id, stream)).await;
        });
        joining.call = Some((keys, task));
    }

    pub(super) fn on_joined(&mut self, id: ExchangeId, stream: Result<T::Stream, ConnectError>) {
        if self.joining.as_ref().is_none_or(|j| j.id != id) {
            return;
        }
        let Some(keys) = self.stop_joining() else {
            return;
        };
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                debug!(
                    reason = connect_error_kind(&e),
                    "phrase service not reached"
                );
                return self
                    .out
                    .push_back(Event::Error(UserError::PhraseUnreachable));
            }
        };
        let (sealer, opener) = FrameKeys::joiner(keys.handshake_key()).split();
        let nick = self.local.profile.nick.clone();
        let me = &self.local.profile.identity;
        let (handshake, hello) = match JoinerHandshake::new(&keys, me, nick, self.new_card()) {
            Ok(started) => started,
            Err(e) => {
                warn!("phrase exchange not started: {e}");
                let outcome = ExchangeOutcome::Interrupted { known: false };
                return self.out.push_back(Event::ExchangeEnded { id, outcome });
            }
        };
        let exchange = Box::new(Exchange {
            id: Some(id),
            invite: None,
            peer: None,
            sealer,
            opener,
            side: Side::Joiner(handshake),
        });
        let deadline = Some(self.now() + STEP_TIMEOUT);
        let (connection, link) = self.connect(stream, None);
        let first = Outcome {
            send: vec![hello],
            event: None,
        };
        self.advance(connection, link, deadline, exchange, Ok(first));
    }

    // Exchanges, on either side.

    pub(super) fn on_exchange_frame(
        &mut self,
        id: u64,
        link: Link,
        mut deadline: Option<Duration>,
        mut exchange: Box<Exchange>,
        frame: &[u8],
    ) {
        let message = match exchange.opener.open(frame) {
            Ok(message) => message,
            Err(e) => {
                if matches!(e, FrameCryptoError::Wire(e) if is_older(e)) {
                    let older = UserError::OldVersion { name: None };
                    self.out.push_back(Event::Error(older));
                }
                let silent = exchange.silent_caller_of();
                self.abort(&link, exchange, AbortReason::Invalid);
                if let Some(invite) = silent {
                    self.caller_cut(invite);
                }
                return;
            }
        };
        if let (None, Some(invite)) = (exchange.id, exchange.invite) {
            // Only a real start spends the phrase.
            if !matches!(message, PhraseMsg::Hello { .. }) {
                return self.caller_cut(invite);
            }
            let now = self.now();
            if let Err(reason) = self.invites.admit(invite, self.local.clock.wall(), now) {
                send_sealed(&link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
                return;
            }
            if let Some(issued) = self.issued.get_mut(&invite) {
                issued.spent = true;
            }
            exchange.id = Some(ExchangeId(self.new_id()));
            deadline = Some(now + STEP_TIMEOUT);
        }
        let result = match &mut exchange.side {
            Side::Issuer(handshake) => handshake.on_msg(message),
            Side::Joiner(handshake) => handshake.on_msg(&self.local.profile.identity, message),
        };
        self.advance(id, link, deadline, exchange, result);
    }

    /// The person compared the codes.
    pub(super) fn answer(&mut self, id: ExchangeId, same: bool) {
        let connection = self.connections.iter().find_map(|(connection, c)| {
            matches!(&c.stage, Stage::Exchange(e) if e.id == Some(id)).then_some(*connection)
        });
        let Some(connection) = connection else {
            // It ended in the meantime, as its event says.
            return;
        };
        let Some(Connection {
            link,
            deadline,
            stage: Stage::Exchange(mut exchange),
        }) = self.connections.remove(&connection)
        else {
            return;
        };
        let me = &self.local.profile.identity;
        if same {
            let result = match &mut exchange.side {
                Side::Issuer(handshake) => handshake.confirm(me),
                Side::Joiner(handshake) => handshake.confirm(me),
            };
            return self.advance(connection, link, deadline, exchange, result);
        }
        let abort = match &mut exchange.side {
            Side::Issuer(handshake) => handshake.reject(),
            Side::Joiner(handshake) => handshake.reject(),
        };
        send_sealed(&link, &mut exchange.sealer, &[abort]);
        self.exchange_over(
            &exchange,
            ExchangeOutcome::Refused(AbortReason::CodeMismatch),
        );
    }

    /// Carries out one step of an exchange and keeps its connection if it goes on.
    pub(super) fn advance(
        &mut self,
        connection: u64,
        link: Link,
        mut deadline: Option<Duration>,
        mut exchange: Box<Exchange>,
        result: Result<Outcome, HandshakeError>,
    ) {
        let Outcome { send, event } = match result {
            Ok(outcome) => outcome,
            // Confirmed twice.
            Err(HandshakeError::NotReady) => Outcome {
                send: Vec::new(),
                event: None,
            },
            Err(e) => {
                warn!("phrase exchange failed: {e}");
                let reason = AbortReason::Cancelled;
                send_sealed(&link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
                let outcome = self.interrupted(&exchange);
                return self.exchange_over(&exchange, outcome);
            }
        };
        if let Some(Step::Done(new)) = event {
            let contact = new.identity;
            let shown = new.room.clone();
            let issued_room = exchange
                .invite
                .and_then(|invite| self.issued.get(&invite))
                .and_then(|issued| issued.room);
            let joiner = matches!(exchange.side, Side::Joiner(_));
            // Kept here before the other side is told it can keep us. A full list
            // refuses only someone new.
            match self.add_contact(*new) {
                Ok(view) => {
                    // Before the session opens: its invitation may come at once.
                    if joiner {
                        self.phrase_room_done(contact, shown.clone());
                    }
                    let sent = send_sealed(&link, &mut exchange.sealer, &send);
                    self.exchange_over(&exchange, ExchangeOutcome::Added(view));
                    if sent {
                        self.go_on_as_session(connection, link, exchange, contact);
                    }
                    if let (Some(room), Some(_)) = (issued_room, shown) {
                        self.invite_by_phrase(room, contact);
                    }
                }
                // Closed without a word, as if the connection were lost: a reason
                // could tell the other side who the contacts are.
                Err(e) => {
                    self.out.push_back(Event::Error(e));
                    let outcome = self.interrupted(&exchange);
                    self.exchange_over(&exchange, outcome);
                }
            }
            return;
        }
        let sent = send_sealed(&link, &mut exchange.sealer, &send);
        if let Some(Step::Aborted(reason)) = event {
            return self.exchange_over(&exchange, ExchangeOutcome::Refused(reason));
        }
        if !sent {
            let outcome = self.interrupted(&exchange);
            return self.exchange_over(&exchange, outcome);
        }
        if let (
            Some(Step::ShowCode {
                code,
                peer,
                nick,
                room,
            }),
            Some(id),
        ) = (event, exchange.id)
        {
            deadline = Some(self.now() + COMPARE_TIMEOUT);
            exchange.peer = Some(peer);
            self.out.push_back(Event::ExchangeCode {
                id,
                code,
                peer,
                nick,
                room,
            });
        }
        self.keep(connection, link, deadline, Stage::Exchange(exchange));
    }

    /// The exchange proved both identities: its connection goes on as the first
    /// session of the two contacts, without a new `Hello` and without waiting for the
    /// private services to be published. The frames stay sealed with the keys of the
    /// exchange. The one who typed the phrase is the client. On the issuer's side the
    /// temporary service lives as long as this connection, and lets nobody else in.
    pub(super) fn go_on_as_session(
        &mut self,
        connection: u64,
        mut link: Link,
        exchange: Box<Exchange>,
        contact: PublicIdentity,
    ) {
        let client = match exchange.side {
            Side::Joiner(_) => self.local.me(),
            Side::Issuer(_) => contact,
        };
        let Exchange { sealer, opener, .. } = *exchange;
        link.seal(sealer, opener);
        self.open_session(connection, link, contact, client);
    }

    /// Lost, or failed here. Between known contacts, the keys may now differ on the
    /// two sides.
    pub(super) fn interrupted(&self, exchange: &Exchange) -> ExchangeOutcome {
        let known = exchange
            .peer
            .is_some_and(|p| self.local.book.get(&p).is_some());
        ExchangeOutcome::Interrupted { known }
    }

    /// Stops an exchange from here, telling the other side.
    pub(super) fn abort(&mut self, link: &Link, mut exchange: Box<Exchange>, reason: AbortReason) {
        send_sealed(link, &mut exchange.sealer, &[PhraseMsg::Abort { reason }]);
        self.exchange_over(&exchange, ExchangeOutcome::Refused(reason));
    }

    /// The phrase is spent: its service stops once the last frame has left.
    pub(super) fn exchange_over(&mut self, exchange: &Exchange, outcome: ExchangeOutcome) {
        let Some(id) = exchange.id else {
            return;
        };
        if let Some(invite) = exchange.invite {
            self.issued.remove(&invite);
        }
        self.out.push_back(Event::ExchangeEnded { id, outcome });
    }
}
