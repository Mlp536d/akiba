//! Whole runtimes, driven by their commands and events, over the in-memory
//! network. Tokio's clock is paused: waiting an hour takes no time.

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use akiba_core::Connection;
use akiba_core::contacts::{Contact, ContactBook, MAX_CONTACTS, OnionKeys};
use akiba_core::events::{
    CancelReason, Command, ContactView, Event, ExchangeId, ExchangeOutcome, MessageState,
    MessageView, PhraseText, Target, UserError,
};
use akiba_core::framing::{FrameKeys, read_frame, write_frame};
use akiba_core::handshake::{InviteId, NewContact};
use akiba_core::outbox::Outbox;
use akiba_core::phrase::{Phrase, PhraseKeys, VerificationCode};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_core::session::{AuthStep, ClientAuth, ServerAuth};
use akiba_messages::clock::{Clock, ManualClock};
use akiba_messages::permanent::{PermanentLog, Quota, StoredEntry};
use akiba_mls::dm::DmGroup;
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{
    Body, Lifetime, MessageId, MessageKey, MessageMode, RoomId, SignedMessage, Timestamp,
};
use akiba_proto::phrase::{AbortReason, PhraseMsg};
use akiba_proto::session::{SessionBody, SessionFrame, decode_frame, encode_frame};
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::record::Table;
use akiba_store::store::EncryptedStore;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{
    ArtiTransport, BridgeConfig, BridgeError, BridgeKind, ClientAuthPublic, ClientAuthSecret,
    IsolationToken, OnionAddress, OnionService, Reachability, Transport,
};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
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
struct Home<T> {
    dir: TempDir,
    transport: T,
    me: PublicIdentity,
    onion: OnionAddress,
    probe: ClientAuthSecret,
}

impl<T: Transport + Clone> Home<T> {
    fn new(transport: T, name: &str) -> Home<T> {
        // Made with its proof of work, as by `Runtime::create_profile`, in
        // milliseconds.
        akiba_proto::pow::fast_profile_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let (store, profile) = Profile::create(dir.path(), nick(name), PASSWORD, FAST).unwrap();
        let work = akiba_proto::pow::ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work).unwrap();
        let keys = OnionKeys::load_or_create(&store).unwrap();
        Home {
            dir,
            transport,
            me: profile.identity.public(),
            onion: keys.service.address(),
            probe: keys.probe,
        }
    }

    /// The store and identity, to prepare a profile by hand.
    fn unlock(&self) -> (EncryptedStore, Identity) {
        let (store, profile) = Profile::unlock(self.dir.path(), PASSWORD).unwrap();
        (store, profile.identity)
    }

    fn start(self, clock: impl Clock + Clone + Send + 'static) -> Node<T> {
        let profile = Runtime::open(self.dir.path(), PASSWORD).unwrap();
        let handle = profile
            .start_with(self.transport.clone(), clock, FAST)
            .unwrap();
        Node {
            home: self,
            handle,
            seen: Vec::new(),
        }
    }
}

/// A running runtime.
struct Node<T> {
    home: Home<T>,
    handle: RuntimeHandle,
    /// Events received and not waited for yet.
    seen: Vec<Event>,
}

impl<T: Transport + Clone> Node<T> {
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
                match pick(&event) {
                    Some(found) => return found,
                    None => self.seen.push(event),
                }
            }
        };
        match tokio::time::timeout(s(3600), next).await {
            Ok(found) => found,
            Err(_) => panic!("no event: {what}; seen: {:?}", self.seen),
        }
    }

    /// Lets time pass, then says whether `pick` accepts an event.
    async fn within<R>(
        &mut self,
        time: Duration,
        mut pick: impl FnMut(&Event) -> Option<R>,
    ) -> Option<R> {
        tokio::time::sleep(time).await;
        while let Ok(event) = self.handle.events.try_recv() {
            self.seen.push(event);
        }
        self.seen.iter().find_map(&mut pick)
    }

    async fn create_phrase(&mut self) -> (InviteId, PhraseText) {
        self.send(Command::CreatePhrase { room: None }).await;
        self.wait("phrase", |e| match e {
            Event::PhraseCreated { id, phrase, .. } => Some((*id, copy(phrase))),
            _ => None,
        })
        .await
    }

    async fn join(&self, phrase: &PhraseText) {
        self.send(Command::JoinWithPhrase(copy(phrase))).await;
    }

    async fn code(&mut self) -> (ExchangeId, VerificationCode, PublicIdentity, Nick) {
        self.wait("code", |e| match e {
            Event::ExchangeCode {
                id,
                code,
                peer,
                nick,
                room: None,
            } => Some((*id, *code, *peer, nick.clone())),
            _ => None,
        })
        .await
    }

    async fn ended(&mut self) -> ExchangeOutcome {
        self.wait("end of the exchange", |e| match e {
            Event::ExchangeEnded { outcome, .. } => Some(outcome.clone()),
            _ => None,
        })
        .await
    }

    async fn online(&mut self, contact: PublicIdentity, wanted: bool) {
        self.wait("online or offline", |e| match e {
            Event::ContactOnline { id, online } => {
                (*id == contact && *online == wanted).then_some(())
            }
            _ => None,
        })
        .await;
    }

    async fn contacts(&mut self, number: usize) -> Vec<ContactView> {
        self.wait("contacts", |e| match e {
            Event::Contacts(list) => (list.len() == number).then(|| list.clone()),
            _ => None,
        })
        .await
    }

    async fn say(&mut self, to: PublicIdentity, mode: MessageMode, text: &str) -> MessageKey {
        self.send(Command::Send {
            to: Target::Contact(to),
            mode,
            body: Body::Text(text.into()),
        })
        .await;
        let view = self.message(text).await;
        assert_eq!(view.state, MessageState::Pending);
        assert_eq!(view.author, self.me());
        assert_eq!(view.mode, mode);
        view.key
    }

    async fn message(&mut self, text: &str) -> MessageView {
        self.wait(text, |e| match e {
            Event::Message(view) => {
                matches!(&view.body, Body::Text(t) if t == text).then(|| view.clone())
            }
            _ => None,
        })
        .await
    }

    async fn delivered(&mut self, wanted: MessageKey) {
        self.wait("delivered", |e| {
            matches!(e, Event::Delivered(key) if *key == wanted).then_some(())
        })
        .await;
    }

    async fn error(&mut self) -> UserError {
        self.wait("error", |e| match e {
            Event::Error(error) => Some(error.clone()),
            _ => None,
        })
        .await
    }

    /// Quits and waits until the profile is closed.
    async fn quit(mut self) -> Home<T> {
        self.send(Command::Quit).await;
        while self.handle.events.recv().await.is_some() {}
        self.home
    }
}

fn copy(phrase: &PhraseText) -> PhraseText {
    PhraseText::from(phrase.as_str().to_owned())
}

fn typed(text: &str) -> PhraseText {
    PhraseText::from(text.to_owned())
}

fn refused(outcome: &ExchangeOutcome) -> Option<AbortReason> {
    match outcome {
        ExchangeOutcome::Refused(reason) => Some(*reason),
        _ => None,
    }
}

/// kenji and lina, running, strangers.
fn strangers() -> (MemNetwork, Node<MemTransport>, Node<MemTransport>) {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Home::new(net.transport(), "kenji").start(clock.clone());
    let lina = Home::new(net.transport(), "lina").start(clock);
    (net, kenji, lina)
}

/// Brings both people to the comparison of the codes.
async fn exchange<T: Transport + Clone>(
    issuer: &mut Node<T>,
    joiner: &mut Node<T>,
) -> (InviteId, ExchangeId, ExchangeId) {
    let (invite, phrase) = issuer.create_phrase().await;
    joiner.join(&phrase).await;
    let (issuer_id, issuer_code, peer, _) = issuer.code().await;
    assert_eq!(peer, joiner.me());
    let (joiner_id, joiner_code, peer, _) = joiner.code().await;
    assert_eq!(peer, issuer.me());
    assert!(issuer_code == joiner_code);
    (invite, issuer_id, joiner_id)
}

async fn befriend<T: Transport + Clone>(issuer: &mut Node<T>, joiner: &mut Node<T>) {
    let (_, issuer_id, joiner_id) = exchange(issuer, joiner).await;
    issuer.send(Command::ConfirmCode(issuer_id)).await;
    joiner.send(Command::ConfirmCode(joiner_id)).await;
    let (issuer_key, joiner_key) = (issuer.me(), joiner.me());
    for (node, other) in [(issuer, joiner_key), (joiner, issuer_key)] {
        let ExchangeOutcome::Added(contact) = node.ended().await else {
            panic!("not added");
        };
        assert_eq!(contact.identity, other);
        assert_eq!(contact.fingerprint, other.fingerprint());
        node.contacts(1).await;
        node.online(other, true).await;
    }
}

async fn friends() -> (MemNetwork, Node<MemTransport>, Node<MemTransport>) {
    let (net, mut kenji, mut lina) = strangers();
    befriend(&mut kenji, &mut lina).await;
    (net, kenji, lina)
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

// The tests named in the plan.

#[tokio::test(start_paused = true)]
async fn two_people_become_contacts_by_phrase_without_lobby() {
    let (_net, mut kenji, mut lina) = strangers();
    befriend(&mut kenji, &mut lina).await;
}

async fn one_message_each_way<T: Transport + Clone>(kenji: &mut Node<T>, lina: &mut Node<T>) {
    let hello = kenji
        .say(
            lina.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "hello lina",
        )
        .await;
    let got = lina.message("hello lina").await;
    assert_eq!(got.key, hello);
    assert_eq!(got.state, MessageState::Received);
    kenji.delivered(hello).await;

    let kept = lina
        .say(kenji.me(), MessageMode::Permanent, "keep this")
        .await;
    let got = kenji.message("keep this").await;
    assert_eq!(
        (got.key, got.mode, got.author),
        (kept, MessageMode::Permanent, lina.me())
    );
    lina.delivered(kept).await;
}

#[tokio::test(start_paused = true)]
async fn ephemeral_and_permanent_messages_reach_the_contact() {
    let (_net, mut kenji, mut lina) = friends().await;
    one_message_each_way(&mut kenji, &mut lina).await;
}

#[tokio::test(start_paused = true)]
async fn permanent_survives_restart_ephemeral_does_not_and_never_hits_disk() {
    let (_net, mut kenji, mut lina) = friends().await;
    let (eph, perm) = ("ephemeral-marker-7319", "permanent-marker-7319");
    let key = kenji
        .say(lina.me(), MessageMode::Ephemeral(Lifetime::DEFAULT), eph)
        .await;
    kenji.delivered(key).await;
    let key = kenji.say(lina.me(), MessageMode::Permanent, perm).await;
    kenji.delivered(key).await;
    lina.message(eph).await;
    lina.message(perm).await;
    let homes = [kenji.quit().await, lina.quit().await];
    for home in &homes {
        assert!(!contains(home.dir.path(), eph));
        assert!(!contains(home.dir.path(), perm));
    }
    for (home, state) in homes
        .into_iter()
        .zip([MessageState::Delivered, MessageState::Received])
    {
        let mut node = home.start(TokioClock(Instant::now()));
        assert_eq!(node.message(perm).await.state, state);
        let again = node
            .within(s(60), |e| match e {
                Event::Message(view) => Some(view.key),
                _ => None,
            })
            .await;
        assert_eq!(again, None);
    }
}

#[tokio::test(start_paused = true)]
async fn purge_timer_expires_ephemeral_after_12h() {
    let net = MemNetwork::new();
    let clock = ManualClock::new(Timestamp(START));
    let mut kenji = Home::new(net.transport(), "kenji").start(clock.clone());
    let mut lina = Home::new(net.transport(), "lina").start(clock.clone());
    befriend(&mut kenji, &mut lina).await;
    let key = kenji
        .say(
            lina.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "for a while",
        )
        .await;
    kenji.delivered(key).await;
    lina.message("for a while").await;
    let expired = |e: &Event| matches!(e, Event::Expired(k) if *k == key).then_some(());
    clock.advance(s(12 * 3600 - 61));
    assert!(kenji.within(s(5), expired).await.is_none());
    assert!(lina.within(s(5), expired).await.is_none());
    clock.advance(s(61));
    kenji.wait("expired", expired).await;
    lina.wait("expired", expired).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_to_an_offline_contact_is_refused_not_queued() {
    let (_net, mut kenji, lina) = friends().await;
    let (lina_id, clock) = (lina.me(), TokioClock(Instant::now()));
    let room = RoomId::direct(&kenji.me(), &lina_id);
    let lina = lina.quit().await;
    kenji.online(lina_id, false).await;
    for mode in [
        MessageMode::Ephemeral(Lifetime::DEFAULT),
        MessageMode::Permanent,
    ] {
        kenji
            .send(Command::Send {
                to: Target::Contact(lina_id),
                mode,
                body: Body::Text("are you there".into()),
            })
            .await;
        assert_eq!(kenji.error().await, UserError::ContactOffline);
    }
    assert!(!kenji.shows(s(1), "are you there").await);

    let home = kenji.quit().await;
    {
        let (store, _) = home.unlock();
        let queued = store.get(Table::Outbox, &lina_id.to_bytes()).unwrap();
        assert!(queued.is_none());
        let kept = PermanentLog::new(&store).read(&room, 0, 10).unwrap();
        assert!(kept.is_empty());
    }
    let mut kenji = home.start(clock.clone());
    let mut lina = lina.start(clock);
    kenji.online(lina_id, true).await;
    assert!(!lina.shows(s(600), "are you there").await);
}

#[tokio::test(start_paused = true)]
async fn messages_queued_by_an_older_version_are_dropped_on_upgrade() {
    let (_net, kenji, lina) = friends().await;
    let (lina_id, clock) = (lina.me(), TokioClock(Instant::now()));
    let room = RoomId::direct(&kenji.me(), &lina_id);
    let home = kenji.quit().await;
    let lina = lina.quit().await;
    let queue = lina_id.to_bytes();
    let (queued, deleted);
    {
        // As the older version wrote them: the message in the log, its identifier
        // after a version byte under the contact's identity.
        let (store, me) = home.unlock();
        let log = PermanentLog::new(&store);
        let sign = |text: &str| {
            let body = Body::Text(text.into());
            let at = Timestamp(START);
            SignedMessage::sign(&me, room, at, MessageMode::Permanent, body).unwrap()
        };
        let (stale, regretted) = (sign("stale news"), sign("regretted"));
        log.append(&stale).unwrap();
        log.append(&regretted).unwrap();
        (queued, deleted) = (stale.key(), regretted.key());
        let record = [&[1u8][..], &queued.id.0].concat();
        store.put(Table::Outbox, &queue, &record).unwrap();
        // A deletion that waits too: it stays.
        let deletion = SignedDeletion::sign(&me, room, deleted, Timestamp(START));
        let mut outbox = Outbox::new();
        assert!(outbox.push_deletion(&store, &lina_id, &deletion).unwrap());
        log.delete_for_everyone(&deletion).unwrap();
        assert!(store.get(Table::Outbox, &queue).unwrap().is_some());
    }
    let mut kenji = home.start(clock.clone());
    kenji.contacts(1).await;
    assert!(!kenji.shows(s(1), "stale news").await);
    let mut lina = lina.start(clock);
    kenji.online(lina_id, true).await;
    lina.deleted(room, deleted).await;
    assert!(!lina.shows(s(600), "stale news").await);

    let (store, _) = kenji.quit().await.unlock();
    assert!(store.get(Table::Outbox, &queue).unwrap().is_none());
    let entry = PermanentLog::new(&store).get(&room, &queued).unwrap();
    assert!(matches!(entry, Some(StoredEntry::Deleted { .. })));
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
async fn no_message_text_or_phrase_in_logs() {
    // For the whole program, not this thread: other threads log as well.
    static LOGS: OnceLock<Captured> = OnceLock::new();
    let logs = LOGS.get_or_init(Captured::default).clone();
    tracing::subscriber::set_global_default(logs.clone()).unwrap();

    let (_net, mut kenji, mut lina) = strangers();
    let (_, phrase) = kenji.create_phrase().await;
    lina.join(&phrase).await;
    let (id, code, ..) = kenji.code().await;
    kenji.send(Command::ConfirmCode(id)).await;
    let (id, ..) = lina.code().await;
    lina.send(Command::ConfirmCode(id)).await;
    kenji.online(lina.me(), true).await;
    let text = "marker-in-a-message-5208";
    let key = kenji.say(lina.me(), MessageMode::Permanent, text).await;
    kenji.delivered(key).await;
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji.contacts(0).await;
    lina.join(&typed("wrongword-5208 b c d e f")).await;
    lina.error().await;
    let onions = [kenji.home.onion, lina.home.onion].map(|o| o.to_string());
    let code = code.to_string();
    kenji.quit().await;
    lina.quit().await;

    let logged = logs.0.lock().unwrap();
    assert!(logged.contains("session opened"), "nothing was captured");
    let secrets = [text, phrase.as_str(), &code, "5208", &onions[0], &onions[1]];
    for secret in secrets {
        assert!(!logged.contains(secret));
    }
    // Not a word of the phrase either.
    let words: Vec<&str> = logged.split(|c: char| !c.is_alphanumeric()).collect();
    let leaked = phrase.as_str().split(' ').filter(|w| words.contains(w));
    assert!(leaked.count() < 3);
}

/// `cargo test -p akiba-core --test runtime -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Tor network"]
async fn two_runtimes_over_real_tor() {
    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let clock = akiba_messages::clock::SystemClock::new();
    let start = std::time::Instant::now();
    let [kenji, lina] = [&dirs[0], &dirs[1]].map(|dir| ArtiTransport::start(dir.path(), None));
    let (kenji, lina) = (kenji.await.unwrap(), lina.await.unwrap());
    let mut kenji = Home::new(kenji, "kenji").start(clock);
    let mut lina = Home::new(lina, "lina").start(clock);
    befriend(&mut kenji, &mut lina).await;
    println!("contacts after {:?}", start.elapsed());
    one_message_each_way(&mut kenji, &mut lina).await;
    println!("messages after {:?}", start.elapsed());
}

// The phrase exchange.

#[tokio::test(start_paused = true)]
async fn a_room_phrase_needs_a_room_one_may_invite_into() {
    let (_net, mut kenji, _lina) = strangers();
    let room = akiba_proto::message::RoomId([7; 32]);
    kenji.send(Command::CreatePhrase { room: Some(room) }).await;
    assert_eq!(kenji.error().await, UserError::NotInRoom);
    assert!(
        kenji
            .within(s(5), |e| matches!(e, Event::PhraseCreated { .. })
                .then_some(()))
            .await
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn codes_that_differ_add_nobody() {
    let (_net, mut kenji, mut lina) = strangers();
    let (_, kenji_id, lina_id) = exchange(&mut kenji, &mut lina).await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    lina.send(Command::RejectCode(lina_id)).await;
    for node in [&mut kenji, &mut lina] {
        assert_eq!(
            refused(&node.ended().await),
            Some(AbortReason::CodeMismatch)
        );
        let added = |e: &Event| matches!(e, Event::Contacts(l) if !l.is_empty()).then_some(());
        assert!(node.within(s(10), added).await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn a_phrase_serves_once_even_during_the_exchange() {
    let (net, mut kenji, mut lina) = strangers();
    let mut noor = Home::new(net.transport(), "noor").start(TokioClock(Instant::now()));
    let (_, phrase) = kenji.create_phrase().await;
    lina.join(&phrase).await;
    let (id, ..) = kenji.code().await;
    noor.join(&phrase).await;
    assert_eq!(refused(&noor.ended().await), Some(AbortReason::Used));
    // The first exchange is not disturbed.
    kenji.send(Command::ConfirmCode(id)).await;
    let (id, ..) = lina.code().await;
    lina.send(Command::ConfirmCode(id)).await;
    assert!(matches!(kenji.ended().await, ExchangeOutcome::Added(_)));
    // Then nobody else gets in.
    tokio::time::sleep(s(120)).await;
    noor.join(&phrase).await;
    assert!(shut_out(&mut noor).await);
}

/// The end of an exchange with a phrase that leads nowhere any more.
async fn shut_out<T: Transport + Clone>(node: &mut Node<T>) -> bool {
    let end = node.wait("refused", |e| match e {
        Event::ExchangeEnded { outcome, .. } => Some(Ok(outcome.clone())),
        Event::Error(error) => Some(Err(error.clone())),
        _ => None,
    });
    matches!(
        end.await,
        Ok(ExchangeOutcome::Interrupted { known: false }) | Err(UserError::PhraseUnreachable)
    )
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_phrase_stops_its_exchange() {
    let (_net, mut kenji, mut lina) = strangers();
    let (invite, _, lina_id) = exchange(&mut kenji, &mut lina).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    kenji.send(Command::CancelPhrase(invite)).await;
    for node in [&mut kenji, &mut lina] {
        assert_eq!(refused(&node.ended().await), Some(AbortReason::Cancelled));
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_or_expired_phrase_leads_nowhere() {
    let (_net, mut kenji, mut lina) = strangers();
    let (invite, cancelled) = kenji.create_phrase().await;
    kenji.send(Command::CancelPhrase(invite)).await;
    let (_, expired) = kenji.create_phrase().await;
    lina.join(&cancelled).await;
    assert_eq!(lina.error().await, UserError::PhraseUnreachable);
    tokio::time::sleep(s(3600)).await;
    lina.join(&expired).await;
    assert_eq!(lina.error().await, UserError::PhraseUnreachable);
}

// Silent callers: someone who has the phrase, reaches its service and says nothing.

/// A call to the service of `phrase` that never sends a frame.
async fn silent_caller(net: &MemNetwork, phrase: &PhraseText) -> tokio::io::DuplexStream {
    let phrase = Phrase::parse(phrase.as_str()).unwrap();
    let keys = PhraseKeys::derive_with(&phrase, &FAST).unwrap();
    let transport = net.transport();
    let onion = keys.onion().address();
    transport
        .set_client_key(&onion, Some(&keys.client_auth()))
        .unwrap();
    let stream = transport
        .connect_once(&onion, IsolationToken::fresh(), s(10))
        .await
        .unwrap();
    // The runtime takes the calls in the order they were made.
    tokio::time::sleep(Duration::from_millis(10)).await;
    stream
}

/// How long until the other side closes `stream`.
async fn closed_after(mut stream: tokio::io::DuplexStream) -> Duration {
    let start = Instant::now();
    let mut rest = Vec::new();
    tokio::time::timeout(s(60), stream.read_to_end(&mut rest))
        .await
        .expect("never closed")
        .unwrap();
    start.elapsed()
}

fn contested(e: &Event) -> Option<InviteId> {
    match e {
        Event::PhraseCancelled {
            invite,
            reason: CancelReason::Contested,
        } => Some(*invite),
        _ => None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_caller_is_cut_after_15_s() {
    let (net, mut kenji, _lina) = strangers();
    let (_, phrase) = kenji.create_phrase().await;
    let caller = silent_caller(&net, &phrase).await;
    let after = closed_after(caller).await;
    assert!(after >= s(14) && after <= s(17), "{after:?}");
}

#[tokio::test(start_paused = true)]
async fn four_silent_callers_do_not_keep_the_invitee_out() {
    let (net, mut kenji, mut lina) = strangers();
    let (_, phrase) = kenji.create_phrase().await;
    let mut callers = Vec::new();
    for _ in 0..4 {
        callers.push(silent_caller(&net, &phrase).await);
    }
    // Every place is taken: the oldest silent caller leaves its own.
    lina.join(&phrase).await;
    let (kenji_id, ..) = kenji.code().await;
    let (lina_id, ..) = lina.code().await;
    for caller in callers {
        assert!(closed_after(caller).await <= s(17));
    }
    // The phrase is spent: the callers cut since then change nothing.
    assert!(kenji.within(s(5), contested).await.is_none());
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    for node in [&mut kenji, &mut lina] {
        assert!(matches!(node.ended().await, ExchangeOutcome::Added(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn the_third_cut_caller_cancels_the_phrase() {
    let (net, mut kenji, mut lina) = strangers();
    let (invite, phrase) = kenji.create_phrase().await;
    let _first = silent_caller(&net, &phrase).await;
    let _second = silent_caller(&net, &phrase).await;
    assert!(kenji.within(s(30), contested).await.is_none());
    let _third = silent_caller(&net, &phrase).await;
    assert_eq!(kenji.wait("cancelled", contested).await, invite);
    assert_eq!(
        CancelReason::Contested.to_string(),
        "Someone else is using this passphrase. It was cancelled."
    );
    lina.join(&phrase).await;
    assert_eq!(lina.error().await, UserError::PhraseUnreachable);
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_hangs_up_silent_counts_as_cut() {
    let (net, mut kenji, _lina) = strangers();
    let (invite, phrase) = kenji.create_phrase().await;
    for _ in 0..3 {
        drop(silent_caller(&net, &phrase).await);
    }
    assert_eq!(kenji.wait("cancelled", contested).await, invite);
}

#[tokio::test(start_paused = true)]
async fn a_junk_first_frame_counts_as_cut() {
    let (net, mut kenji, mut lina) = strangers();
    let (invite, phrase) = kenji.create_phrase().await;
    for _ in 0..2 {
        let mut caller = silent_caller(&net, &phrase).await;
        write_frame(&mut caller, b"junk").await.unwrap();
        assert!(closed_after(caller).await < s(1));
    }
    assert!(kenji.within(s(1), contested).await.is_none());
    // Readable, but not a start.
    let keys = PhraseKeys::derive_with(&Phrase::parse(phrase.as_str()).unwrap(), &FAST).unwrap();
    let (mut sealer, _) = FrameKeys::joiner(keys.handshake_key()).split();
    let reason = AbortReason::Cancelled;
    let frame = sealer.seal(&PhraseMsg::Abort { reason }).unwrap();
    let mut caller = silent_caller(&net, &phrase).await;
    write_frame(&mut caller, &frame).await.unwrap();
    assert_eq!(kenji.wait("cancelled", contested).await, invite);
    lina.join(&phrase).await;
    assert_eq!(lina.error().await, UserError::PhraseUnreachable);
}

#[tokio::test(start_paused = true)]
async fn an_evicted_silent_caller_counts_as_cut() {
    let (net, mut kenji, _lina) = strangers();
    let (invite, phrase) = kenji.create_phrase().await;
    let mut callers = Vec::new();
    // Four places, then three more callers.
    for _ in 0..6 {
        callers.push(silent_caller(&net, &phrase).await);
    }
    assert!(kenji.within(s(1), contested).await.is_none());
    let start = Instant::now();
    let _seventh = silent_caller(&net, &phrase).await;
    assert_eq!(kenji.wait("cancelled", contested).await, invite);
    assert!(start.elapsed() < s(5));
    // The callers still there are closed with the phrase.
    for caller in callers {
        assert!(closed_after(caller).await < s(1));
    }
}

#[tokio::test(start_paused = true)]
async fn an_exchange_nobody_answers_expires() {
    let (_net, mut kenji, mut lina) = strangers();
    exchange(&mut kenji, &mut lina).await;
    let ended = |e: &Event| matches!(e, Event::ExchangeEnded { .. }).then_some(());
    assert!(kenji.within(s(300), ended).await.is_none());
    for node in [&mut kenji, &mut lina] {
        assert_eq!(refused(&node.ended().await), Some(AbortReason::Expired));
    }
}

#[tokio::test(start_paused = true)]
async fn an_exchange_cut_in_the_middle_is_interrupted() {
    let (_net, mut kenji, mut lina) = strangers();
    exchange(&mut kenji, &mut lina).await;
    // Not a clean exit: the runtime disappears with its connections.
    let Node { home, handle, .. } = kenji;
    drop(handle);
    let outcome = lina.ended().await;
    assert!(matches!(
        outcome,
        ExchangeOutcome::Interrupted { known: false }
            | ExchangeOutcome::Refused(AbortReason::Cancelled)
    ));
    drop(home);
}

#[tokio::test(start_paused = true)]
async fn a_mistyped_phrase_is_explained_without_repeating_it() {
    let (_net, mut kenji, _lina) = strangers();
    kenji.join(&typed("one two")).await;
    let error = kenji.error().await;
    assert!(matches!(error, UserError::Phrase(_)));
    let command = Command::JoinWithPhrase(typed("ozone velcro"));
    assert!(!format!("{command:?}").contains("ozone"));
    let (id, phrase) = kenji.create_phrase().await;
    let event = Event::PhraseCreated {
        id,
        phrase: copy(&phrase),
        expires_at: Timestamp(START),
    };
    assert!(!format!("{event:?}").contains(phrase.as_str()));
}

#[tokio::test(start_paused = true)]
async fn the_same_contact_added_again_keeps_its_name_and_history() {
    let (net, mut kenji, mut lina) = friends().await;
    let key = kenji.say(lina.me(), MessageMode::Permanent, "before").await;
    kenji.delivered(key).await;
    let name = nick("lina_from_work");
    kenji
        .send(Command::RenameContact(lina.me(), name.clone()))
        .await;
    let (_, kenji_id, lina_id) = exchange(&mut lina, &mut kenji).await;
    lina.send(Command::ConfirmCode(kenji_id)).await;
    kenji.send(Command::ConfirmCode(lina_id)).await;
    let ExchangeOutcome::Added(contact) = kenji.ended().await else {
        panic!("not added");
    };
    assert_eq!(contact.local_name, name);
    assert!(matches!(lina.ended().await, ExchangeOutcome::Added(_)));
    one_message_each_way(&mut kenji, &mut lina).await;
    assert_eq!(
        net.authorized_sizes(&kenji.home.onion).last(),
        Some(&Some(2))
    );
}

// Contacts.

#[tokio::test(start_paused = true)]
async fn a_removed_contact_is_cut_off() {
    let (net, mut kenji, mut lina) = friends().await;
    assert_eq!(
        net.authorized_sizes(&kenji.home.onion).last(),
        Some(&Some(2))
    );
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji.contacts(0).await;
    lina.online(kenji.me(), false).await;
    assert_eq!(
        net.authorized_sizes(&kenji.home.onion).last(),
        Some(&Some(1))
    );
    lina.send(Command::Send {
        to: Target::Contact(kenji.me()),
        mode: MessageMode::Permanent,
        body: Body::Text("still there?".into()),
    })
    .await;
    assert_eq!(lina.error().await, UserError::ContactOffline);
    let back = |e: &Event| {
        matches!(
            e,
            Event::Delivered(_) | Event::ContactOnline { online: true, .. }
        )
        .then_some(())
    };
    assert!(lina.within(s(1800), back).await.is_none());
    kenji
        .send(Command::Send {
            to: Target::Contact(lina.me()),
            mode: MessageMode::Ephemeral(Lifetime::DEFAULT),
            body: Body::Text("nobody".into()),
        })
        .await;
    assert_eq!(kenji.error().await, UserError::UnknownContact);
}

/// A computer whose date is wrong.
#[derive(Clone)]
struct Ahead(TokioClock, Duration);

impl Clock for Ahead {
    fn wall(&self) -> Timestamp {
        Timestamp(self.0.wall().0 + u64::try_from(self.1.as_millis()).unwrap())
    }

    fn mono(&self) -> Duration {
        self.0.mono()
    }
}

#[tokio::test(start_paused = true)]
async fn messages_lost_to_a_wrong_clock_are_told_once_to_both() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Home::new(net.transport(), "kenji").start(clock.clone());
    let mut lina = Home::new(net.transport(), "lina").start(Ahead(clock, s(6 * 60)));
    befriend(&mut kenji, &mut lina).await;
    for node in [&mut kenji, &mut lina] {
        node.seen.clear();
    }
    let refused = |key| move |e: &Event| matches!(e, Event::Refused(k) if *k == key).then_some(());
    let lost = lina
        .say(
            kenji.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "lost",
        )
        .await;
    lina.wait("refused", refused(lost)).await;
    let differs = |name| UserError::ClockDiffers { name: nick(name) };
    assert_eq!(kenji.error().await, differs("lina"));
    assert_eq!(lina.error().await, differs("kenji"));
    let lost = lina
        .say(
            kenji.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "lost too",
        )
        .await;
    lina.wait("refused", refused(lost)).await;
    // Not said again, and the session does not close and open for these messages.
    let again = |e: &Event| {
        let offline = matches!(e, Event::ContactOnline { online: false, .. });
        (offline || matches!(e, Event::Error(_))).then(|| format!("{e:?}"))
    };
    assert_eq!(kenji.within(s(1800), again).await, None);
    assert_eq!(lina.within(s(0), again).await, None);
    // The others get through.
    let kept = lina.say(kenji.me(), MessageMode::Permanent, "kept").await;
    kenji.message("kept").await;
    lina.delivered(kept).await;
}

#[tokio::test(start_paused = true)]
async fn a_history_shown_in_part_says_so() {
    let (_net, kenji, lina) = friends().await;
    let (kenji_id, lina_id) = (kenji.me(), lina.me());
    let room = RoomId::direct(&kenji_id, &lina_id);
    let mut home = kenji.quit().await;
    let mut written = 0;
    for (total, cut) in [(200, false), (201, true)] {
        let (store, me) = home.unlock();
        while written < total {
            let body = Body::Text(format!("message {written}"));
            let at = Timestamp(START + written);
            let message = SignedMessage::sign(&me, room, at, MessageMode::Permanent, body);
            PermanentLog::new(&store).append(&message.unwrap()).unwrap();
            written += 1;
        }
        drop(store);
        let mut node = home.start(TokioClock(Instant::now()));
        node.message("message 199").await;
        let older = |e: &Event| matches!(e, Event::OlderMessages(r) if *r == room).then_some(());
        assert_eq!(node.within(s(1), older).await.is_some(), cut, "{total}");
        home = node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn names_and_nick_can_change() {
    let (net, mut kenji, lina) = friends().await;
    kenji
        .send(Command::RenameContact(lina.me(), nick("lina2")))
        .await;
    let list = kenji.contacts(1).await;
    assert_eq!(list[0].local_name, nick("lina2"));
    assert!(list[0].online);
    kenji.send(Command::SetNick(nick("kenji2"))).await;
    let mut noor = Home::new(net.transport(), "noor").start(TokioClock(Instant::now()));
    let (_, phrase) = kenji.create_phrase().await;
    noor.join(&phrase).await;
    assert_eq!(noor.code().await.3, nick("kenji2"));
    lina.quit().await;
}

#[tokio::test(start_paused = true)]
async fn the_nickname_is_told_after_the_history_and_after_each_change() {
    let (_net, mut kenji, mut lina) = friends().await;
    let key = kenji.say(lina.me(), MessageMode::Permanent, "kept").await;
    kenji.delivered(key).await;
    lina.message("kept").await;
    let mut kenji = kenji.quit().await.start(TokioClock(Instant::now()));
    // What comes before is the past: nothing in it is new.
    let mut before = Vec::new();
    loop {
        let next = tokio::time::timeout(s(60), kenji.handle.events.recv());
        let event = next.await.expect("no nickname").unwrap();
        if matches!(&event, Event::Nick(name) if *name == nick("kenji")) {
            break;
        }
        before.push(event);
    }
    assert!(before.iter().any(|e| matches!(e, Event::Contacts(_))));
    assert!(before.iter().any(|e| matches!(e, Event::Message(_))));
    kenji.send(Command::SetNick(nick("kenji2"))).await;
    kenji
        .wait("nick", |e| {
            matches!(e, Event::Nick(name) if *name == nick("kenji2")).then_some(())
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_contact_comes_with_the_room_of_its_messages() {
    let (_net, mut kenji, lina) = friends().await;
    kenji
        .send(Command::RenameContact(lina.me(), nick("lina2")))
        .await;
    let room = kenji.contacts(1).await[0].room;
    let key = kenji
        .say(lina.me(), MessageMode::Ephemeral(Lifetime::DEFAULT), "hi")
        .await;
    assert_eq!(key.author, kenji.me());
    assert_eq!(room, RoomId::direct(&kenji.me(), &lina.me()));
}

#[tokio::test(start_paused = true)]
async fn a_typed_phrase_can_be_given_up() {
    let (_net, mut kenji, mut lina) = strangers();
    // While calling: nobody is ever reached, and no error comes later.
    let nowhere = Phrase::generate().to_string();
    lina.join(&typed(&nowhere)).await;
    lina.send(Command::CancelJoin).await;
    let told = lina.within(s(600), |e| match e {
        Event::Error(_) | Event::ExchangeCode { .. } => Some(()),
        _ => None,
    });
    assert_eq!(told.await, None);
    // While comparing the codes: both sides are told.
    exchange(&mut kenji, &mut lina).await;
    lina.send(Command::CancelJoin).await;
    for node in [&mut kenji, &mut lina] {
        assert_eq!(refused(&node.ended().await), Some(AbortReason::Cancelled));
    }
}

#[tokio::test(start_paused = true)]
async fn giving_up_a_typed_phrase_leaves_the_issued_one() {
    let (_net, mut kenji, mut lina) = strangers();
    let (_, issuer_id, _) = exchange(&mut kenji, &mut lina).await;
    kenji.send(Command::CancelJoin).await;
    let ended = kenji.within(s(30), |e| {
        matches!(e, Event::ExchangeEnded { id, .. } if *id == issuer_id).then_some(())
    });
    assert_eq!(ended.await, None);
}

#[tokio::test(start_paused = true)]
async fn a_message_too_long_is_refused_here() {
    let (_net, mut kenji, lina) = friends().await;
    kenji
        .send(Command::Send {
            to: Target::Contact(lina.me()),
            mode: MessageMode::Permanent,
            body: Body::Text("a".repeat(4097)),
        })
        .await;
    assert_eq!(kenji.error().await, UserError::MessageTooLong);
}

/// Fills the contact list of `home` up to [`MAX_CONTACTS`], with strangers.
fn fill<T: Transport + Clone>(home: &Home<T>) {
    let (store, me) = home.unlock();
    let mut book = ContactBook::load(&store).unwrap();
    let missing = MAX_CONTACTS - book.iter().count();
    // Several threads: every group takes a while in a debug build.
    let (sender, contacts) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for thread in 0..6 {
            let (sender, me, home) = (sender.clone(), &me, home);
            scope.spawn(move || {
                for _ in (thread..missing).step_by(6) {
                    sender
                        .send(introduce(me, home, &Stranger::new()).0)
                        .unwrap();
                }
            });
        }
    });
    drop(sender);
    for contact in contacts {
        book.upsert(&store, contact, Timestamp(START)).unwrap();
    }
}

/// The list is full: the exchange decides at the end, once it knows who it is.
#[tokio::test(start_paused = true)]
async fn a_known_contact_can_exchange_again_when_the_list_is_full() {
    let (net, mut kenji, mut lina) = strangers();
    befriend(&mut kenji, &mut lina).await;
    let clock = TokioClock(Instant::now());
    let home = kenji.quit().await;
    fill(&home);
    let mut kenji = home.start(clock.clone());
    kenji.contacts(MAX_CONTACTS).await;

    let (_, kenji_id, lina_id) = exchange(&mut kenji, &mut lina).await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    for node in [&mut kenji, &mut lina] {
        assert!(matches!(node.ended().await, ExchangeOutcome::Added(_)));
    }

    let mut noor = Home::new(net.transport(), "noor").start(clock);
    let (_, kenji_id, noor_id) = exchange(&mut kenji, &mut noor).await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    noor.send(Command::ConfirmCode(noor_id)).await;
    let full = UserError::ContactsFull { max: MAX_CONTACTS };
    assert_eq!(kenji.error().await, full);
    let interrupted = ExchangeOutcome::Interrupted { known: false };
    assert_eq!(kenji.ended().await, interrupted);
}

// Connections.

#[tokio::test(start_paused = true)]
async fn the_session_comes_back_after_a_restart() {
    let (_net, mut kenji, lina) = friends().await;
    let (lina_id, clock) = (lina.me(), TokioClock(Instant::now()));
    let lina = lina.quit().await;
    kenji.online(lina_id, false).await;
    let mut lina = lina.start(clock);
    kenji.online(lina_id, true).await;
    one_message_each_way(&mut kenji, &mut lina).await;
}

/// The 6 h key renewal happens under the runtime's own ticks.
#[tokio::test(start_paused = true)]
async fn a_long_session_stays_open_and_renews_its_keys() {
    let (_net, mut kenji, mut lina) = friends().await;
    let offline = |e: &Event| matches!(e, Event::ContactOnline { online: false, .. }).then_some(());
    assert!(kenji.within(s(6 * 3600 + 600), offline).await.is_none());
    assert!(lina.within(s(0), offline).await.is_none());
    one_message_each_way(&mut kenji, &mut lina).await;
    let (kenji, lina) = (kenji.quit().await, lina.quit().await);
    let (store, me) = kenji.unlock();
    let book = ContactBook::load(&store).unwrap();
    let room = book.get(&lina.me).unwrap().room;
    let group = DmGroup::load(&store, &room.0).unwrap().unwrap();
    assert!(group.epoch() >= 3, "epoch {}", group.epoch());
    drop(me);
}

#[tokio::test(start_paused = true)]
async fn reachability_is_probed() {
    let (net, mut kenji, _lina) = strangers();
    kenji
        .wait("reachable", |e| {
            matches!(e, Event::Reachability(Reachability::Reachable { .. })).then_some(())
        })
        .await;
    net.set_down(&kenji.home.onion, true);
    kenji
        .wait("unreachable", |e| {
            matches!(e, Event::Reachability(Reachability::Unreachable { .. })).then_some(())
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_says_nothing_is_closed_after_20_s() {
    let (net, kenji, _lina) = strangers();
    let caller = net.transport();
    caller
        .set_client_key(&kenji.home.onion, Some(&kenji.home.probe))
        .unwrap();
    let mut stream = caller
        .connect_once(&kenji.home.onion, IsolationToken::fresh(), s(20))
        .await
        .unwrap();
    let start = Instant::now();
    assert!(read_frame(&mut stream).await.is_err());
    assert!((s(19)..s(23)).contains(&start.elapsed()));
}

/// A contact played by hand, to misbehave.
struct Stranger {
    id: Identity,
    onion: akiba_tor::OnionIdentity,
}

impl Stranger {
    fn new() -> Stranger {
        Stranger {
            id: Identity::generate(),
            onion: akiba_tor::OnionIdentity::generate(),
        }
    }
}

/// `home` as seen by `stranger`, once contacts.
struct Seen {
    contact: Contact,
    /// The key `home` uses to reach the stranger.
    reach: ClientAuthPublic,
    /// The stranger's side of the conversation.
    group: DmGroup,
}

fn introduce<T>(me: &Identity, home: &Home<T>, stranger: &Stranger) -> (NewContact, Seen) {
    let (pending, key_package) = DmGroup::start_join(&stranger.id).unwrap();
    let (group, welcome) = DmGroup::create(me, &key_package, None).unwrap();
    let theirs_group = pending.finish(&stranger.id, &welcome, me.public()).unwrap();
    let (ours, theirs) = (ClientAuthSecret::generate(), ClientAuthSecret::generate());
    let reach = ours.public();
    let new = NewContact {
        identity: stranger.id.public(),
        nick: nick("noor"),
        onion: stranger.onion.address(),
        their_key: theirs.public(),
        reach_key: ours,
        group,
        room: None,
    };
    let contact = Contact {
        identity: me.public(),
        local_name: nick("kenji"),
        nick_at_add: nick("kenji"),
        onion: home.onion,
        reach_key: theirs,
        their_key: reach,
        room: akiba_proto::message::RoomId::direct(&me.public(), &stranger.id.public()),
        added_at: Timestamp(START),
    };
    let seen = Seen {
        contact,
        reach,
        group: theirs_group,
    };
    (new, seen)
}

async fn send_frame(stream: &mut (impl AsyncWrite + Unpin), frame: &SessionFrame) {
    write_frame(stream, &encode_frame(frame)).await.unwrap();
}

async fn next_frame(stream: &mut (impl AsyncRead + Unpin)) -> SessionFrame {
    decode_frame(&read_frame(stream).await.unwrap()).unwrap()
}

/// Connects to `home` as `noor` and authenticates.
async fn call(
    transport: &MemTransport,
    noor: &Stranger,
    kenji: &Contact,
) -> <MemTransport as Transport>::Stream {
    let mut stream = transport
        .connect_once(&kenji.onion, IsolationToken::fresh(), s(20))
        .await
        .unwrap();
    let (mut auth, hello) = ClientAuth::new(&noor.id, kenji);
    send_frame(&mut stream, &hello).await;
    loop {
        let frame = next_frame(&mut stream).await;
        let AuthStep { send, peer } = auth.on_frame(&noor.id, frame).unwrap();
        if let Some(frame) = send {
            send_frame(&mut stream, &frame).await;
        }
        if peer.is_some() {
            return stream;
        }
    }
}

/// kenji's runtime, whose only contact is a [`Stranger`].
fn with_stranger(net: &MemNetwork) -> (Node<MemTransport>, Stranger, Seen, MemTransport) {
    let home = Home::new(net.transport(), "kenji");
    let noor = Stranger::new();
    let (store, me) = home.unlock();
    let (contact, seen) = introduce(&me, &home, &noor);
    let mut book = ContactBook::load(&store).unwrap();
    book.upsert(&store, contact, Timestamp(START)).unwrap();
    drop((store, book));
    let transport = net.transport();
    transport
        .set_client_key(&home.onion, Some(&seen.contact.reach_key))
        .unwrap();
    let node = home.start(TokioClock(Instant::now()));
    (node, noor, seen, transport)
}

/// Of two connections, the one opened by the smaller key stays; except that a
/// contact calling again later has lost it.
#[tokio::test(start_paused = true)]
async fn a_contact_that_lost_the_session_can_open_another() {
    let net = MemNetwork::new();
    // kenji's key must be the smaller one.
    let (mut kenji, noor, seen, transport) = loop {
        let (kenji, noor, seen, transport) = with_stranger(&net);
        if kenji.me().to_bytes() < noor.id.public().to_bytes() {
            break (kenji, noor, seen, transport);
        }
        kenji.quit().await;
    };
    // kenji calls first, and noor answers.
    let mut service = transport.launch(&noor.onion, Some(&[seen.reach])).unwrap();
    let mut first = service.accept().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = EncryptedStore::create(dir.path(), b"password", FAST).unwrap();
    let mut book = ContactBook::load(&store).unwrap();
    let card = NewContact {
        identity: kenji.me(),
        nick: nick("kenji"),
        onion: kenji.home.onion,
        their_key: seen.reach,
        reach_key: ClientAuthSecret::from_bytes(&seen.contact.reach_key.to_bytes()),
        group: seen.group,
        room: None,
    };
    book.upsert(&store, card, Timestamp(START)).unwrap();
    let mut auth = ServerAuth::new(noor.onion.address());
    while !matches!(auth_step(&mut auth, &noor, &book, &mut first).await, Some(p) if p == kenji.me())
    {
    }
    kenji.online(noor.id.public(), true).await;
    let sync = next_frame(&mut first).await;
    assert!(matches!(sync.body, SessionBody::Sync { .. }));
    send_frame(&mut first, &sync).await;

    let mut crossing = call(&transport, &noor, &seen.contact).await;
    assert_eq!(next_frame(&mut crossing).await.body, SessionBody::Close);
    tokio::time::sleep(s(61)).await;
    let mut again = call(&transport, &noor, &seen.contact).await;
    let answer = next_frame(&mut again).await.body;
    assert!(matches!(answer, SessionBody::Sync { .. }));
    // kenji, without a neighbour in the directory, gave the addresses it
    // knows as the session opened (plan 5, task 11).
    assert!(matches!(
        next_frame(&mut first).await.body,
        SessionBody::Mls(_)
    ));
    // Silent for 61 s, the first one was asked for a pong.
    assert_eq!(next_frame(&mut first).await.body, SessionBody::Ping);
    assert_eq!(next_frame(&mut first).await.body, SessionBody::Close);
    assert!(read_frame(&mut first).await.is_err());
}

async fn auth_step(
    auth: &mut ServerAuth,
    noor: &Stranger,
    book: &ContactBook,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Option<PublicIdentity> {
    let frame = next_frame(stream).await;
    let AuthStep { send, peer } = auth.on_frame(&noor.id, book, frame).unwrap();
    if let Some(frame) = send {
        send_frame(stream, &frame).await;
    }
    peer
}

#[tokio::test(start_paused = true)]
async fn a_contact_that_stops_answering_is_called_again() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    let mut stream = call(&transport, &noor, &seen.contact).await;
    kenji.online(noor.id.public(), true).await;
    // The same state in return: the session is ready, then noor goes silent.
    let sync = next_frame(&mut stream).await;
    send_frame(&mut stream, &sync).await;
    let start = Instant::now();
    let mut service = transport.launch(&noor.onion, Some(&[seen.reach])).unwrap();
    kenji
        .say(
            noor.id.public(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "anyone?",
        )
        .await;
    kenji.online(noor.id.public(), false).await;
    assert!((s(85)..s(100)).contains(&start.elapsed()));
    while read_frame(&mut stream).await.is_ok() {}
    // kenji calls: noor's side of the authentication answers.
    let mut back = tokio::time::timeout(s(180), service.accept())
        .await
        .unwrap()
        .unwrap();
    let mut auth = ServerAuth::new(noor.onion.address());
    let (store, _) = kenji.quit().await.unlock();
    let book = ContactBook::load(&store).unwrap();
    let hello = next_frame(&mut back).await;
    assert!(
        auth.on_frame(&noor.id, &book, hello)
            .unwrap()
            .send
            .is_some()
    );
}

/// Until noor answers it, the session is not ready: what kenji says is held.
async fn held_session(
    kenji: &mut Node<MemTransport>,
    noor: &Stranger,
    seen: &Seen,
    transport: &MemTransport,
) -> (<MemTransport as Transport>::Stream, SessionFrame) {
    let mut stream = call(transport, noor, &seen.contact).await;
    kenji.online(noor.id.public(), true).await;
    let sync = next_frame(&mut stream).await;
    (stream, sync)
}

/// No event, received or to come, shows one of `keys` as delivered.
async fn never_delivered(node: &mut Node<MemTransport>, keys: &[MessageKey]) {
    let delivered = |e: &Event| match e {
        Event::Message(view) => keys.contains(&view.key) && view.state == MessageState::Delivered,
        Event::Delivered(key) => keys.contains(key),
        _ => false,
    };
    let found = node.within(s(60), |e| delivered(e).then_some(())).await;
    assert!(found.is_none(), "shown as delivered: {:?}", node.seen);
}

async fn not_delivered(node: &mut Node<MemTransport>, key: MessageKey) {
    node.wait("refused", |e| {
        matches!(e, Event::Refused(k) if *k == key).then_some(())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_message_cut_off_before_the_ack_is_not_delivered_after_a_restart() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    let noor_id = noor.id.public();
    let (mut stream, sync) = held_session(&mut kenji, &noor, &seen, &transport).await;
    send_frame(&mut stream, &sync).await;
    let key = kenji.say(noor_id, MessageMode::Permanent, "unsure").await;
    // It leaves, and nothing answers.
    drop(stream);
    kenji.online(noor_id, false).await;
    not_delivered(&mut kenji, key).await;
    never_delivered(&mut kenji, &[key]).await;

    let mut kenji = kenji.quit().await.start(TokioClock(Instant::now()));
    assert_eq!(kenji.message("unsure").await.state, MessageState::Refused);
    never_delivered(&mut kenji, &[key]).await;
}

#[tokio::test(start_paused = true)]
async fn a_conversation_reloaded_after_a_failure_shows_nothing_as_delivered() {
    let net = MemNetwork::new();
    let (kenji, noor, seen, transport) = with_stranger(&net);
    let noor_id = noor.id.public();
    let home = kenji.quit().await;
    {
        // Sending fails on this record, and the conversation is shown again.
        let (store, _) = home.unlock();
        let key = [&noor_id.to_bytes()[..], b"deletions"].concat();
        store.put(Table::Outbox, &key, &[9]).unwrap();
    }
    let mut kenji = home.start(TokioClock(Instant::now()));
    let (mut stream, sync) = held_session(&mut kenji, &noor, &seen, &transport).await;
    let kept = kenji.say(noor_id, MessageMode::Permanent, "kept").await;
    let brief = MessageMode::Ephemeral(Lifetime::DEFAULT);
    let brief = kenji.say(noor_id, brief, "brief").await;
    send_frame(&mut stream, &sync).await;
    kenji.online(noor_id, false).await;
    not_delivered(&mut kenji, kept).await;
    not_delivered(&mut kenji, brief).await;
    for text in ["kept", "brief"] {
        assert_eq!(kenji.message(text).await.state, MessageState::Refused);
    }
    never_delivered(&mut kenji, &[kept, brief]).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_deleted_before_it_left_is_not_sent() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    let noor_id = noor.id.public();
    let room = seen.contact.room;
    let (mut stream, sync) = held_session(&mut kenji, &noor, &seen, &transport).await;
    let key = kenji.say(noor_id, MessageMode::Permanent, "oops").await;
    kenji.send(Command::DeleteMessage { room, key }).await;
    kenji.deleted(room, key).await;
    send_frame(&mut stream, &sync).await;
    let mut sealed = 0;
    while let Ok(Ok(frame)) = tokio::time::timeout(s(10), read_frame(&mut stream)).await {
        let body = decode_frame(&frame).unwrap().body;
        sealed += usize::from(matches!(body, SessionBody::Mls(_)));
    }
    // The deletion alone, besides the addresses of the directory kenji gives
    // as the session opens, without a neighbour there (plan 5, task 11).
    assert_eq!(sealed, 2);
}

// Remarks of the security review.

#[tokio::test(start_paused = true)]
async fn a_removed_contact_does_not_return_through_a_running_exchange() {
    let (net, mut kenji, mut lina) = friends().await;
    let (_, kenji_id, lina_id) = exchange(&mut kenji, &mut lina).await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji.contacts(0).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    assert_eq!(refused(&kenji.ended().await), Some(AbortReason::Cancelled));
    let back = |e: &Event| matches!(e, Event::Contacts(l) if !l.is_empty()).then_some(());
    assert!(kenji.within(s(60), back).await.is_none());
    assert_eq!(
        net.authorized_sizes(&kenji.home.onion).last(),
        Some(&Some(1))
    );
}

/// Each session counts messages from zero.
#[tokio::test(start_paused = true)]
async fn reconnecting_does_not_reset_the_rate_limit() {
    let net = MemNetwork::new();
    let (_kenji, noor, seen, transport) = with_stranger(&net);
    let mut first = call(&transport, &noor, &seen.contact).await;
    let answer = next_frame(&mut first).await.body;
    assert!(matches!(answer, SessionBody::Sync { .. }));
    let mut hurried = call(&transport, &noor, &seen.contact).await;
    assert_eq!(next_frame(&mut hurried).await.body, SessionBody::Close);
    tokio::time::sleep(s(11)).await;
    let mut later = call(&transport, &noor, &seen.contact).await;
    let answer = next_frame(&mut later).await.body;
    assert!(matches!(answer, SessionBody::Sync { .. }));
}

/// sam gives noor's address as its own, to learn whether kenji knows noor.
#[tokio::test(start_paused = true)]
async fn a_conflict_is_told_here_and_not_to_the_other_side() {
    let net = MemNetwork::new();
    let (mut kenji, noor, _seen, _transport) = with_stranger(&net);
    let sam = Home::new(net.transport(), "sam");
    let (store, _) = sam.unlock();
    let keys = [*noor.onion.seed(), *sam.probe.to_bytes()].concat();
    store.put(Table::Onion, b"private", &keys).unwrap();
    drop(store);
    let mut sam = sam.start(TokioClock(Instant::now()));
    let (_, sam_id, kenji_id) = exchange(&mut sam, &mut kenji).await;
    sam.send(Command::ConfirmCode(sam_id)).await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    let name = nick("noor");
    assert_eq!(kenji.error().await, UserError::ContactConflict { name });
    let interrupted = ExchangeOutcome::Interrupted { known: false };
    assert_eq!(kenji.ended().await, interrupted);
    // As if the connection had been lost.
    assert_eq!(sam.ended().await, interrupted);
}

#[tokio::test(start_paused = true)]
async fn silent_callers_do_not_keep_a_contact_out() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    let silent = net.transport();
    silent
        .set_client_key(&kenji.home.onion, Some(&kenji.home.probe))
        .unwrap();
    let mut callers = Vec::new();
    for _ in 0..200 {
        let connect = silent.connect_once(&kenji.home.onion, IsolationToken::fresh(), s(20));
        callers.push(connect.await.unwrap());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _stream = tokio::time::timeout(s(5), call(&transport, &noor, &seen.contact))
        .await
        .unwrap();
    kenji.online(noor.id.public(), true).await;
}

#[tokio::test(start_paused = true)]
async fn unreachable_contacts_do_not_take_every_call() {
    let net = MemNetwork::new();
    let home = Home::new(net.transport(), "kenji");
    let (store, me) = home.unlock();
    let mut book = ContactBook::load(&store).unwrap();
    let strangers: Vec<Stranger> = (0..10).map(|_| Stranger::new()).collect();
    for stranger in &strangers {
        let (contact, _) = introduce(&me, &home, stranger);
        book.upsert(&store, contact, Timestamp(START)).unwrap();
    }
    // Something waits for all of them but the first.
    let mut outbox = Outbox::new();
    for stranger in strangers.iter().skip(1) {
        let id = stranger.id.public();
        let room = RoomId::direct(&me.public(), &id);
        let target = MessageKey {
            author: me.public(),
            id: MessageId([1; 16]),
        };
        let deletion = SignedDeletion::sign(&me, room, target, Timestamp(START));
        assert!(outbox.push_deletion(&store, &id, &deletion).unwrap());
    }
    drop((store, book));
    let _kenji = home.start(TokioClock(Instant::now()));
    tokio::time::sleep(s(1800)).await;
    let quiet = strangers[0].onion.address();
    let before = net.attempts(&quiet).len();
    tokio::time::sleep(s(3600)).await;
    assert!(net.attempts(&quiet).len() > before);
}

// Opening the profile.

#[tokio::test]
async fn opening_errors_are_told_apart() {
    let start = Runtime::open;
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        start(empty.path(), PASSWORD).err(),
        Some(UserError::ProfileNotFound)
    );
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let dir = home.dir.path();
    assert_eq!(
        start(dir, "wrong password").err(),
        Some(UserError::WrongPassword)
    );
    let _open = start(dir, PASSWORD).unwrap();
    assert_eq!(start(dir, PASSWORD).err(), Some(UserError::ProfileOpen));
}

#[test]
fn a_created_profile_opens_with_its_password() {
    akiba_proto::pow::fast_profile_work_for_tests();
    let dir = tempfile::tempdir().unwrap();
    let short = Runtime::create_profile(dir.path(), nick("kenji"), "short");
    assert_eq!(short, Err(UserError::PasswordTooShort));
    assert_eq!(Runtime::profile_exists(dir.path()), Ok(false));
    Runtime::create_profile(dir.path(), nick("kenji"), PASSWORD).unwrap();
    assert_eq!(Runtime::profile_exists(dir.path()), Ok(true));
    let (_, profile) = Profile::unlock(dir.path(), PASSWORD).unwrap();
    assert_eq!(profile.nick, nick("kenji"));
}

#[test]
fn an_existing_profile_is_never_replaced() {
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let again = Runtime::create_profile(home.dir.path(), nick("sam"), PASSWORD);
    assert_eq!(again, Err(UserError::ProfileExists));
    assert_eq!(home.unlock().1.public(), home.me);
}

#[test]
fn starting_outside_tokio_is_an_error_not_a_panic() {
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let clock = ManualClock::new(Timestamp(START));
    let profile = Runtime::open(home.dir.path(), PASSWORD).unwrap();
    let handle = profile.start(home.transport.clone(), clock);
    assert_eq!(handle.err(), Some(UserError::Internal));
}

// Bridges.

fn bridges(kind: BridgeKind) -> BridgeConfig {
    let line = format!("{} 192.0.2.1:443 {:040X}", kind.name(), 7);
    BridgeConfig::pasted(kind, &line).unwrap()
}

fn bridges_shown(event: &Event) -> Option<Option<BridgeKind>> {
    match event {
        Event::Bridges(kind) => Some(*kind),
        _ => None,
    }
}

#[tokio::test(start_paused = true)]
async fn chosen_bridges_are_used_at_once_and_at_the_next_start() {
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let (dir, transport) = (home.dir.path().to_owned(), home.transport.clone());
    let clock = TokioClock(Instant::now());
    let mut node = home.start(clock.clone());
    assert_eq!(node.wait("no bridges", bridges_shown).await, None);
    for chosen in [Some(BridgeKind::WebTunnel), None, Some(BridgeKind::Obfs4)] {
        let config = chosen.map(bridges);
        node.send(Command::UseBridges(config.clone())).await;
        assert_eq!(node.wait("bridges", bridges_shown).await, chosen);
        assert_eq!(transport.bridges(), config);
    }
    let home = node.quit().await;
    let kept = Runtime::open(&dir, PASSWORD).unwrap().connection();
    let obfs4 = Connection::Bridges(bridges(BridgeKind::Obfs4));
    assert_eq!(kept, Ok(Some(obfs4)));
    let mut node = home.start(clock);
    let shown = node.wait("bridges", bridges_shown).await;
    assert_eq!(shown, Some(BridgeKind::Obfs4));
}

#[tokio::test(start_paused = true)]
async fn refused_bridges_change_nothing() {
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let (dir, transport) = (home.dir.path().to_owned(), home.transport.clone());
    let mut node = home.start(TokioClock(Instant::now()));
    transport.refuse_bridges(true);
    let config = bridges(BridgeKind::Obfs4);
    node.send(Command::UseBridges(Some(config))).await;
    let error = node.wait("error", |e| match e {
        Event::Error(e) => Some(e.clone()),
        _ => None,
    });
    assert!(matches!(
        error.await,
        UserError::Bridge(BridgeError::LyrebirdMissing(_))
    ));
    let _home = node.quit().await;
    // Never asked, and still not answered.
    let kept = Runtime::open(&dir, PASSWORD).unwrap().connection();
    assert_eq!(kept, Ok(None));
}

#[test]
fn bridges_that_cannot_be_read_are_never_taken_for_none() {
    // A direct connection could put the person at risk.
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    // No built-in WebTunnel bridges, a line refused, an unknown kind, nothing.
    for (stored, error) in [
        ("webtunnel\n", UserError::Bridge(BridgeError::Empty)),
        (
            "obfs4\nnonsense",
            UserError::Bridge(BridgeError::BadLine { line: 1 }),
        ),
        ("obfs9\n", UserError::ProfileDamaged),
        ("", UserError::ProfileDamaged),
    ] {
        let (store, _) = home.unlock();
        store
            .put(Table::Settings, b"bridges", stored.as_bytes())
            .unwrap();
        drop(store);
        let read = Runtime::open(home.dir.path(), PASSWORD)
            .unwrap()
            .connection();
        assert_eq!(read, Err(error), "{stored:?}");
    }
}

#[test]
fn builtin_bridges_are_kept_by_kind_and_follow_the_application() {
    // Only the kind is written: an update of Akiba brings the new lines.
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    for kind in [BridgeKind::Obfs4, BridgeKind::Snowflake] {
        let builtin = BridgeConfig::builtin(kind).unwrap();
        let chosen = Connection::Bridges(builtin);
        Runtime::open(home.dir.path(), PASSWORD)
            .unwrap()
            .set_connection(&chosen)
            .unwrap();
        let (store, _) = home.unlock();
        let stored = store.get(Table::Settings, b"bridges").unwrap().unwrap();
        assert_eq!(stored.as_slice(), format!("{}\n", kind.name()).as_bytes());
        drop(store);
        let read = Runtime::open(home.dir.path(), PASSWORD)
            .unwrap()
            .connection();
        assert_eq!(read, Ok(Some(chosen)));
    }
}

#[test]
fn bridges_can_be_chosen_before_tor_starts() {
    let home = Home::new(MemNetwork::new().transport(), "kenji");
    let open = || Runtime::open(home.dir.path(), PASSWORD).unwrap();
    assert_eq!(open().connection(), Ok(None));
    for chosen in [
        Connection::Bridges(bridges(BridgeKind::Snowflake)),
        Connection::Direct,
    ] {
        open().set_connection(&chosen).unwrap();
        assert_eq!(open().connection(), Ok(Some(chosen)));
    }
}

/// An older Akiba calls with a version 1 frame: said once per contact and launch.
#[tokio::test(start_paused = true)]
async fn an_older_contact_is_named_once() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    let old_hello = SessionFrame {
        version: 1,
        body: SessionBody::Hello {
            nonce: [7; 32],
            identity: noor.id.public(),
        },
    };
    for _ in 0..3 {
        let mut stream = transport
            .connect_once(&seen.contact.onion, IsolationToken::fresh(), s(20))
            .await
            .unwrap();
        send_frame(&mut stream, &old_hello).await;
        // Nothing to say in version 1: closed.
        assert!(read_frame(&mut stream).await.is_err());
    }
    let told = |e: &Event| match e {
        Event::Error(UserError::OldVersion { name }) => Some(name.clone()),
        _ => None,
    };
    assert_eq!(kenji.wait("older version", told).await, Some(nick("noor")));
    assert!(kenji.within(s(60), told).await.is_none());
    // Someone who is not a contact is not named, nor announced.
    let stranger = Identity::generate().public();
    let mut stream = transport
        .connect_once(&seen.contact.onion, IsolationToken::fresh(), s(20))
        .await
        .unwrap();
    let hello = SessionBody::Hello {
        nonce: [8; 32],
        identity: stranger,
    };
    let frame = SessionFrame {
        version: 1,
        body: hello,
    };
    send_frame(&mut stream, &frame).await;
    assert!(read_frame(&mut stream).await.is_err());
    assert!(kenji.within(s(5), told).await.is_none());
}

/// noor reads, but never answers again: no message waits, the ping finds it out.
#[tokio::test(start_paused = true)]
async fn an_idle_dead_session_goes_offline_within_90s() {
    let net = MemNetwork::new();
    let (mut kenji, noor, seen, transport) = with_stranger(&net);
    // kenji's calls back never complete.
    net.set_hanging(&noor.onion.address(), true);
    let mut stream = call(&transport, &noor, &seen.contact).await;
    kenji.online(noor.id.public(), true).await;
    let sync = next_frame(&mut stream).await;
    send_frame(&mut stream, &sync).await;
    let start = Instant::now();
    loop {
        if next_frame(&mut stream).await.body == SessionBody::Ping {
            break;
        }
    }
    assert!(
        (s(59)..s(62)).contains(&start.elapsed()),
        "{:?}",
        start.elapsed()
    );
    kenji.online(noor.id.public(), false).await;
    assert!(start.elapsed() <= s(91), "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn an_idle_live_session_stays_open_for_a_day() {
    let (_net, mut kenji, mut lina) = friends().await;
    let offline = |e: &Event| matches!(e, Event::ContactOnline { online: false, .. }).then_some(());
    assert!(kenji.within(s(24 * 3600), offline).await.is_none());
    assert!(lina.within(s(0), offline).await.is_none());
    one_message_each_way(&mut kenji, &mut lina).await;
}

/// Both private services down: only the connection of the phrase is left.
fn phrase_only(net: &MemNetwork, kenji: &Node<MemTransport>, lina: &Node<MemTransport>) {
    net.set_down(&kenji.home.onion, true);
    net.set_down(&lina.home.onion, true);
}

#[tokio::test(start_paused = true)]
async fn first_messages_arrive_within_seconds_of_the_exchange() {
    let (net, mut kenji, mut lina) = strangers();
    phrase_only(&net, &kenji, &lina);
    befriend(&mut kenji, &mut lina).await;
    let start = Instant::now();
    one_message_each_way(&mut kenji, &mut lina).await;
    assert!(start.elapsed() < s(5), "{:?}", start.elapsed());
}

#[tokio::test(start_paused = true)]
async fn the_session_survives_the_end_of_the_phrase_hour() {
    let (net, mut kenji, mut lina) = strangers();
    phrase_only(&net, &kenji, &lina);
    befriend(&mut kenji, &mut lina).await;
    let offline = |e: &Event| matches!(e, Event::ContactOnline { online: false, .. }).then_some(());
    assert!(kenji.within(s(3700), offline).await.is_none());
    assert!(lina.within(s(0), offline).await.is_none());
    one_message_each_way(&mut kenji, &mut lina).await;
}

#[tokio::test(start_paused = true)]
async fn nobody_else_enters_the_temporary_service_after_the_exchange() {
    let (net, mut kenji, mut lina) = strangers();
    phrase_only(&net, &kenji, &lina);
    let mut noor = Home::new(net.transport(), "noor").start(TokioClock(Instant::now()));
    let (_, phrase) = kenji.create_phrase().await;
    lina.join(&phrase).await;
    let (kenji_id, ..) = kenji.code().await;
    let (lina_id, ..) = lina.code().await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    for node in [&mut kenji, &mut lina] {
        assert!(matches!(node.ended().await, ExchangeOutcome::Added(_)));
    }
    kenji.online(lina.me(), true).await;
    noor.join(&phrase).await;
    assert!(shut_out(&mut noor).await);
    let code = |e: &Event| matches!(e, Event::ExchangeCode { .. }).then_some(());
    assert!(kenji.within(s(30), code).await.is_none());
    assert!(noor.within(s(0), code).await.is_none());
    // The service still carries the session.
    one_message_each_way(&mut kenji, &mut lina).await;
}

#[tokio::test(start_paused = true)]
async fn a_lost_phrase_connection_falls_back_to_calls() {
    let (net, mut kenji, mut lina) = strangers();
    let (_, phrase) = kenji.create_phrase().await;
    lina.join(&phrase).await;
    let (kenji_id, ..) = kenji.code().await;
    let (lina_id, ..) = lina.code().await;
    kenji.send(Command::ConfirmCode(kenji_id)).await;
    lina.send(Command::ConfirmCode(lina_id)).await;
    for node in [&mut kenji, &mut lina] {
        assert!(matches!(node.ended().await, ExchangeOutcome::Added(_)));
    }
    let (lina_id, clock) = (lina.me(), TokioClock(Instant::now()));
    kenji.online(lina_id, true).await;
    // The connection of the phrase ends with lina's runtime.
    let home = lina.quit().await;
    kenji.online(lina_id, false).await;
    // With it, the temporary service.
    let mut noor = Home::new(net.transport(), "noor").start(clock.clone());
    noor.join(&phrase).await;
    assert_eq!(noor.error().await, UserError::PhraseUnreachable);
    // The usual calls take over.
    let mut lina = home.start(clock);
    kenji.online(lina_id, true).await;
    one_message_each_way(&mut kenji, &mut lina).await;
}

// Storage limit, erase, delete for everyone, older messages (plan 3, task 5).

impl<T: Transport + Clone> Home<T> {
    /// With another limit for the permanent messages of each contact.
    fn start_limited(self, clock: impl Clock + Clone + Send + 'static, quota: Quota) -> Node<T> {
        let mut profile = Runtime::open(self.dir.path(), PASSWORD).unwrap();
        profile.set_contact_quota(quota);
        let handle = profile
            .start_with(self.transport.clone(), clock, FAST)
            .unwrap();
        Node {
            home: self,
            handle,
            seen: Vec::new(),
        }
    }
}

impl<T: Transport + Clone> Node<T> {
    async fn full(&mut self, room: RoomId, theirs: bool) {
        self.wait("storage full", |e| {
            matches!(e, Event::StorageFull { room: r, theirs: t } if *r == room && *t == theirs)
                .then_some(())
        })
        .await;
    }

    async fn erased(&mut self, room: RoomId) {
        self.wait("erased", |e| {
            matches!(e, Event::Erased(r) if *r == room).then_some(())
        })
        .await;
    }

    async fn deleted(&mut self, room: RoomId, key: MessageKey) {
        self.wait("deleted", |e| {
            matches!(e, Event::Deleted { room: r, key: k } if *r == room && *k == key).then_some(())
        })
        .await;
    }

    async fn history(&mut self, room: RoomId) -> (Vec<String>, bool) {
        self.send(Command::ReadOlder { room }).await;
        self.wait("history", |e| match e {
            Event::History {
                room: r,
                messages,
                more,
            } if *r == room => Some((messages.iter().map(text_of).collect(), *more)),
            _ => None,
        })
        .await
    }

    /// Whether a message with this text comes within `time`.
    async fn shows(&mut self, time: Duration, text: &str) -> bool {
        let found = self
            .within(time, |e| match e {
                Event::Message(view) => (text_of(view) == text).then_some(()),
                _ => None,
            })
            .await;
        found.is_some()
    }
}

fn text_of(view: &MessageView) -> String {
    match &view.body {
        Body::Text(text) | Body::Action(text) => text.clone(),
    }
}

/// Room for one short permanent message of a contact, not for two.
fn room_for_one() -> Quota {
    let sample = SignedMessage::sign(
        &Identity::generate(),
        RoomId([0; 32]),
        Timestamp(START),
        MessageMode::Permanent,
        Body::Text("text-1".into()),
    )
    .unwrap();
    let value = 1 + akiba_proto::wire::encode(&sample).len();
    let size = akiba_store::record::sealed_len(value).unwrap() as u64;
    Quota {
        room: None,
        author: Some(size + size / 2),
    }
}

/// kenji, and lina with room for one message of his; contacts.
async fn lina_nearly_full() -> (MemNetwork, Node<MemTransport>, Node<MemTransport>) {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Home::new(net.transport(), "kenji").start(clock.clone());
    let mut lina = Home::new(net.transport(), "lina").start_limited(clock, room_for_one());
    befriend(&mut kenji, &mut lina).await;
    let first = kenji.say(lina.me(), MessageMode::Permanent, "text-1").await;
    kenji.delivered(first).await;
    lina.message("text-1").await;
    (net, kenji, lina)
}

#[tokio::test(start_paused = true)]
async fn a_full_quota_is_told_to_both_and_messages_pass_again_after_an_erase() {
    let (_net, mut kenji, mut lina) = lina_nearly_full().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let second = kenji.say(lina.me(), MessageMode::Permanent, "text-2").await;
    kenji.full(room, true).await;
    lina.full(room, false).await;
    let delivered = |e: &Event| matches!(e, Event::Delivered(k) if *k == second).then_some(());
    assert!(kenji.within(s(600), delivered).await.is_none());
    assert!(!lina.shows(s(0), "text-2").await);
    // Said once per session, not for every message.
    let third = kenji.say(lina.me(), MessageMode::Permanent, "text-3").await;
    let again = |e: &Event| matches!(e, Event::StorageFull { .. }).then_some(());
    assert!(kenji.within(s(60), again).await.is_none());
    assert!(lina.within(s(0), again).await.is_none());

    lina.send(Command::EraseConversation(room)).await;
    lina.erased(room).await;
    // The erase ends the session: what was not taken is not sent in the next one.
    for lost in [second, third] {
        kenji
            .wait("refused", |e| {
                matches!(e, Event::Refused(k) if *k == lost).then_some(())
            })
            .await;
    }
    kenji.online(lina.me(), true).await;
    assert!(!lina.shows(s(60), "text-2").await);
    let next = kenji.say(lina.me(), MessageMode::Permanent, "text-4").await;
    lina.message("text-4").await;
    kenji.delivered(next).await;
}

#[tokio::test(start_paused = true)]
async fn ephemeral_messages_still_pass_when_the_quota_is_full() {
    let (_net, mut kenji, mut lina) = lina_nearly_full().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    kenji.say(lina.me(), MessageMode::Permanent, "text-2").await;
    kenji.full(room, true).await;
    let brief = kenji
        .say(
            lina.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "brief",
        )
        .await;
    lina.message("brief").await;
    kenji.delivered(brief).await;
    // And lina's own permanent messages still reach kenji.
    let back = lina
        .say(kenji.me(), MessageMode::Permanent, "from lina")
        .await;
    kenji.message("from lina").await;
    lina.delivered(back).await;
}

#[tokio::test(start_paused = true)]
async fn erasing_keeps_the_contact_and_the_other_copy() {
    let (_net, mut kenji, mut lina) = friends().await;
    let (kenji_id, lina_id) = (kenji.me(), lina.me());
    let room = RoomId::direct(&kenji_id, &lina_id);
    let clock = TokioClock(Instant::now());
    let kept = kenji
        .say(lina_id, MessageMode::Permanent, "both have it")
        .await;
    kenji.delivered(kept).await;
    lina.message("both have it").await;
    let theirs = lina
        .say(kenji_id, MessageMode::Permanent, "from lina")
        .await;
    kenji.message("from lina").await;
    lina.delivered(theirs).await;
    let lina = lina.quit().await;
    kenji.online(lina_id, false).await;
    kenji.send(Command::EraseConversation(room)).await;
    kenji.erased(room).await;

    let mut kenji = kenji.quit().await.start(clock.clone());
    assert_eq!(kenji.contacts(1).await[0].identity, lina_id);
    for text in ["both have it", "from lina"] {
        assert!(!kenji.shows(s(1), text).await, "{text}");
    }
    let mut lina = lina.start(clock);
    lina.message("both have it").await;
    lina.message("from lina").await;
    kenji.online(lina_id, true).await;
    // Nothing comes back either: what was delivered is not sent again.
    assert!(!kenji.shows(s(0), "from lina").await);
    one_message_each_way(&mut kenji, &mut lina).await;
}

#[tokio::test(start_paused = true)]
async fn a_deletion_for_an_offline_contact_is_still_queued() {
    let (_net, mut kenji, mut lina) = friends().await;
    let (kenji_id, lina_id) = (kenji.me(), lina.me());
    let room = RoomId::direct(&kenji_id, &lina_id);
    let clock = TokioClock(Instant::now());
    let key = kenji.say(lina_id, MessageMode::Permanent, "regret").await;
    kenji.delivered(key).await;
    lina.message("regret").await;
    let lina = lina.quit().await;
    kenji.online(lina_id, false).await;
    kenji.send(Command::DeleteMessage { room, key }).await;
    kenji.deleted(room, key).await;

    let mut lina = lina.start(clock.clone());
    lina.message("regret").await;
    lina.deleted(room, key).await;
    let mut lina = lina.quit().await.start(clock.clone());
    lina.contacts(1).await;
    assert!(!lina.shows(s(5), "regret").await);
    let mut kenji = kenji.quit().await.start(clock);
    kenji.contacts(1).await;
    assert!(!kenji.shows(s(5), "regret").await);
    // Acknowledged: not sent again.
    kenji.online(lina_id, true).await;
    let again = |e: &Event| matches!(e, Event::Deleted { .. }).then_some(());
    assert!(lina.within(s(600), again).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn only_my_own_messages_can_be_deleted_here() {
    let (_net, mut kenji, mut lina) = friends().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let theirs = lina.say(kenji.me(), MessageMode::Permanent, "lina's").await;
    kenji.message("lina's").await;
    lina.delivered(theirs).await;
    let brief = kenji
        .say(
            lina.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "brief",
        )
        .await;
    for key in [theirs, brief] {
        kenji.send(Command::DeleteMessage { room, key }).await;
        assert_eq!(kenji.error().await, UserError::CannotDelete);
    }
}

#[tokio::test(start_paused = true)]
async fn older_messages_come_by_pages_of_200() {
    let (_net, kenji, lina) = friends().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let home = kenji.quit().await;
    {
        let (store, me) = home.unlock();
        for i in 0..450 {
            let body = Body::Text(format!("message {i}"));
            let at = Timestamp(START + i);
            let message = SignedMessage::sign(&me, room, at, MessageMode::Permanent, body);
            PermanentLog::new(&store).append(&message.unwrap()).unwrap();
        }
    }
    let mut kenji = home.start(TokioClock(Instant::now()));
    kenji.message("message 449").await;
    kenji.message("message 250").await;
    assert!(!kenji.shows(s(1), "message 249").await);
    let texts = |range: std::ops::Range<u64>| range.map(|i| format!("message {i}")).collect();
    assert_eq!(kenji.history(room).await, (texts(50..250), true));
    assert_eq!(kenji.history(room).await, (texts(0..50), false));
    assert_eq!(kenji.history(room).await, (Vec::new(), false));
}

#[tokio::test(start_paused = true)]
async fn removing_a_contact_forgets_its_ephemeral_messages() {
    let (_net, mut kenji, mut lina) = friends().await;
    let key = lina
        .say(
            kenji.me(),
            MessageMode::Ephemeral(Lifetime::DEFAULT),
            "brief",
        )
        .await;
    kenji.message("brief").await;
    lina.delivered(key).await;
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji.contacts(0).await;
    kenji
        .wait("expired", |e| {
            matches!(e, Event::Expired(k) if *k == key).then_some(())
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn removing_a_contact_can_erase_the_conversation() {
    let (_net, mut kenji, mut lina) = friends().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let key = kenji
        .say(lina.me(), MessageMode::Permanent, "gone with lina")
        .await;
    kenji.delivered(key).await;
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: true,
        })
        .await;
    kenji.erased(room).await;
    let mut kenji = kenji.quit().await.start(TokioClock(Instant::now()));
    kenji.contacts(0).await;
    befriend(&mut kenji, &mut lina).await;
    assert!(!kenji.shows(s(5), "gone with lina").await);
}

/// An erase cut in the middle is finished at the next start.
#[tokio::test(start_paused = true)]
async fn an_interrupted_erase_ends_at_the_next_start() {
    let (_net, kenji, lina) = friends().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let home = kenji.quit().await;
    {
        let (store, me) = home.unlock();
        let log = PermanentLog::new(&store);
        let count = akiba_messages::permanent::ERASE_BATCH + 5;
        for i in 0..count {
            let body = Body::Text(format!("message {i}"));
            let message = SignedMessage::sign(
                &me,
                room,
                Timestamp(START + i),
                MessageMode::Permanent,
                body,
            );
            log.append(&message.unwrap()).unwrap();
        }
        assert!(!log.erase_step(&room, Timestamp(START)).unwrap());
        assert!(log.pending_erase(&room).unwrap().is_some());
    }
    let mut kenji = home.start(TokioClock(Instant::now()));
    kenji.contacts(1).await;
    assert!(
        !kenji
            .shows(
                s(1),
                &format!("message {}", akiba_messages::permanent::ERASE_BATCH + 4)
            )
            .await
    );
    let home = kenji.quit().await;
    let (store, _) = home.unlock();
    let log = PermanentLog::new(&store);
    assert!(log.pending_erase(&room).unwrap().is_none());
    assert_eq!(log.erased_until(&room).unwrap(), Some(Timestamp(START)));
}

#[tokio::test(start_paused = true)]
async fn the_mode_of_a_conversation_survives_a_restart() {
    let (_net, mut kenji, lina) = friends().await;
    let room = RoomId::direct(&kenji.me(), &lina.me());
    let four = MessageMode::Ephemeral(Lifetime::H4);
    let set = |mode| Command::SetMode {
        conversation: room,
        mode,
    };
    kenji.send(set(four)).await;
    kenji
        .send(Command::SetMode {
            conversation: RoomId([7u8; 32]),
            mode: four,
        })
        .await;
    assert_eq!(kenji.error().await, UserError::UnknownContact);
    let mode_of = |e: &Event| match e {
        Event::Mode { conversation, mode } if *conversation == room => Some(*mode),
        _ => None,
    };
    let mut kenji = kenji.quit().await.start(TokioClock(Instant::now()));
    assert_eq!(kenji.wait("mode", mode_of).await, four);

    // Gone with the contact.
    kenji
        .send(Command::RemoveContact {
            id: lina.me(),
            erase: false,
        })
        .await;
    kenji.contacts(0).await;
    let mut kenji = kenji.quit().await.start(TokioClock(Instant::now()));
    assert_eq!(kenji.within(s(60), mode_of).await, None);
}
