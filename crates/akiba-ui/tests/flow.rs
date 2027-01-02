//! From the profile to Tor, without a window: what the interface is told to show.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use akiba_core::Connection;
use akiba_core::events::{Command, Event, UserError};
use akiba_core::runtime::Runtime;
use akiba_proto::identity::Nick;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{BridgeConfig, BridgeError, BridgeKind, TransportError};
use akiba_ui::Screen;
use akiba_ui::bridge::Update;
use akiba_ui::flow::{self, Request, StartTor};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery";

/// The in-memory network instead of Tor. Bridges fail while `refused`, as they do
/// without lyrebird.
#[derive(Clone)]
struct FakeTor {
    transport: MemTransport,
    refused: Arc<Mutex<bool>>,
    /// The bridges of each start.
    starts: Arc<Mutex<Vec<Option<BridgeKind>>>>,
}

impl StartTor for FakeTor {
    type Transport = MemTransport;

    async fn start(
        &self,
        dir: &Path,
        bridges: Option<&BridgeConfig>,
    ) -> Result<MemTransport, TransportError> {
        // The open profile keeps a second Akiba out: Tor must not start before.
        let second = Runtime::open(dir, PASSWORD).err();
        assert_eq!(second, Some(UserError::ProfileOpen));
        let kind = bridges.map(BridgeConfig::kind);
        self.starts.lock().unwrap().push(kind);
        if kind.is_some() && *self.refused.lock().unwrap() {
            return Err(BridgeError::LyrebirdMissing("lyrebird".into()).into());
        }
        Ok(self.transport.clone())
    }
}

struct App {
    tor: FakeTor,
    requests: mpsc::UnboundedSender<Request>,
    updates: mpsc::UnboundedReceiver<Update>,
    task: JoinHandle<()>,
}

impl App {
    fn new(dir: &Path) -> App {
        let tor = FakeTor {
            transport: MemNetwork::new().transport(),
            refused: Arc::default(),
            starts: Arc::default(),
        };
        App::with(dir, tor)
    }

    fn with(dir: &Path, tor: FakeTor) -> App {
        let (requests, asked) = mpsc::unbounded_channel();
        let (show, updates) = mpsc::unbounded_channel();
        let flow = flow::run(dir.to_owned(), tor.clone(), asked, move |update| {
            let _ = show.send(update);
        });
        App {
            tor,
            requests,
            updates,
            task: tokio::spawn(flow),
        }
    }

    fn ask(&self, request: Request) {
        self.requests.send(request).unwrap();
    }

    fn unlock(&self, password: &str) {
        self.ask(Request::Unlock(Zeroizing::new(password.to_owned())));
    }

    async fn next(&mut self) -> Update {
        let next = tokio::time::timeout(Duration::from_secs(60), self.updates.recv());
        next.await.expect("nothing shown").expect("the flow ended")
    }

    async fn wait(&mut self, what: &str, pick: impl Fn(&Update) -> bool) {
        loop {
            let update = self.next().await;
            if pick(&update) {
                return;
            }
            assert!(
                !matches!(update, Update::Failed(_) | Update::TorFailed(_)),
                "waiting for {what}: {update:?}"
            );
        }
    }

    async fn expect_ask(&mut self, screen: Screen) {
        match self.next().await {
            Update::Ask(asked) if asked == screen => {}
            other => panic!("expected {screen:?}: {other:?}"),
        }
    }

    fn starts(&self) -> Vec<Option<BridgeKind>> {
        self.tor.starts.lock().unwrap().clone()
    }

    /// The first start of a profile: how to reach Tor.
    async fn choose(&mut self, connection: Connection) {
        self.expect_ask(Screen::Connection).await;
        self.ask(Request::Connect(connection));
        self.expect_ask(Screen::Tor).await;
    }

    async fn connected(&mut self) {
        let done =
            |u: &Update| matches!(u, Update::Event(Event::TorProgress(p)) if p.percent == 100);
        self.wait("Tor", done).await;
    }

    /// Closes the window.
    async fn close(self) {
        drop(self.requests);
        let end = tokio::time::timeout(Duration::from_secs(20), self.task);
        end.await.expect("still running").unwrap();
    }
}

/// The nick of the profile each test makes. Its proof of work, made with it,
/// then takes milliseconds.
fn nick() -> Nick {
    akiba_proto::pow::fast_profile_work_for_tests();
    Nick::parse("kenji").unwrap()
}

fn obfs4() -> BridgeConfig {
    let line = "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    BridgeConfig::pasted(BridgeKind::Obfs4, line).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_profile_is_created_then_connected() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("Akiba");
    let mut app = App::new(&dir);
    app.expect_ask(Screen::Create).await;
    app.ask(Request::Create {
        nick: nick(),
        password: Zeroizing::new(PASSWORD.to_owned()),
    });
    app.choose(Connection::Direct).await;
    app.connected().await;
    app.close().await;

    // The next start only asks for the password, as many times as needed.
    let mut app = App::new(&dir);
    app.expect_ask(Screen::Unlock).await;
    app.unlock("wrong password");
    let refused = app.next().await;
    assert!(matches!(refused, Update::Failed(UserError::WrongPassword)));
    app.unlock(PASSWORD);
    app.expect_ask(Screen::Tor).await;
    app.connected().await;
    // Closing the window closed the profile: it opens again at once.
    app.close().await;
    Runtime::open(&dir, PASSWORD).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_before_the_profile_is_open_ends_everything() {
    let home = tempfile::tempdir().unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Create).await;
    app.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_bridges_that_fail_never_become_a_direct_connection() {
    let home = tempfile::tempdir().unwrap();
    Runtime::create_profile(home.path(), nick(), PASSWORD).unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.choose(Connection::Direct).await;
    app.connected().await;
    app.ask(Request::Connect(Connection::Bridges(obfs4())));
    let used = |u: &Update| matches!(u, Update::Event(Event::Bridges(Some(BridgeKind::Obfs4))));
    app.wait("bridges", used).await;
    assert_eq!(app.tor.transport.bridges(), Some(obfs4()));
    let tor = app.tor.clone();
    app.close().await;

    // lyrebird is gone at the next start.
    tor.starts.lock().unwrap().clear();
    *tor.refused.lock().unwrap() = true;
    let mut app = App::with(home.path(), tor);
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.expect_ask(Screen::Tor).await;
    for _ in 0..2 {
        let failed = app.next().await;
        assert!(
            matches!(
                failed,
                Update::TorFailed(UserError::Bridge(BridgeError::LyrebirdMissing(_)))
            ),
            "{failed:?}"
        );
        app.ask(Request::Connect(Connection::Bridges(obfs4())));
    }
    let failed = app.next().await;
    assert!(matches!(failed, Update::TorFailed(_)));
    let starts = app.tor.starts.lock().unwrap().clone();
    assert_eq!(starts, [Some(BridgeKind::Obfs4); 3]);
    // Only the person decides to connect directly.
    app.ask(Request::Connect(Connection::Direct));
    app.connected().await;
    assert_eq!(app.tor.starts.lock().unwrap().last(), Some(&None));
    app.close().await;
    let kept = Runtime::open(home.path(), PASSWORD).unwrap().connection();
    assert_eq!(kept, Ok(Some(Connection::Direct)));
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_reach_the_core() {
    let home = tempfile::tempdir().unwrap();
    Runtime::create_profile(home.path(), nick(), PASSWORD).unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.choose(Connection::Direct).await;
    app.connected().await;
    app.ask(Request::Core(Command::SetNick(Nick::parse("sam").unwrap())));
    let told = |u: &Update| matches!(u, Update::Event(Event::Nick(n)) if n.as_str() == "sam");
    app.wait("nickname", told).await;
    app.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_starts_before_the_first_choice() {
    let home = tempfile::tempdir().unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Create).await;
    app.ask(Request::Create {
        nick: nick(),
        password: Zeroizing::new(PASSWORD.to_owned()),
    });
    app.expect_ask(Screen::Connection).await;
    // Whatever else comes, nothing starts.
    app.ask(Request::Unlock(Zeroizing::new(PASSWORD.to_owned())));
    app.ask(Request::Core(Command::SetNick(Nick::parse("sam").unwrap())));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(app.starts().is_empty());
    assert!(app.updates.try_recv().is_err(), "nothing else is shown");
    app.ask(Request::Connect(Connection::Direct));
    app.expect_ask(Screen::Tor).await;
    app.connected().await;
    assert_eq!(app.starts(), [None]);
    app.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_before_the_choice_starts_nothing_and_asks_again() {
    let home = tempfile::tempdir().unwrap();
    Runtime::create_profile(home.path(), nick(), PASSWORD).unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.expect_ask(Screen::Connection).await;
    let tor = app.tor.clone();
    app.close().await;
    assert!(tor.starts.lock().unwrap().is_empty());
    let mut app = App::with(home.path(), tor);
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.expect_ask(Screen::Connection).await;
    app.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_choice_is_asked_once() {
    let home = tempfile::tempdir().unwrap();
    // A profile of plan 2, created without the question.
    Runtime::create_profile(home.path(), nick(), PASSWORD).unwrap();
    let mut app = App::new(home.path());
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.choose(Connection::Bridges(obfs4())).await;
    app.connected().await;
    let tor = app.tor.clone();
    app.close().await;

    let mut app = App::with(home.path(), tor);
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    // Straight to Tor, with the saved choice.
    app.expect_ask(Screen::Tor).await;
    app.connected().await;
    assert_eq!(app.starts(), [Some(BridgeKind::Obfs4); 2]);
    app.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn choosing_a_bridge_first_never_connects_directly() {
    let home = tempfile::tempdir().unwrap();
    Runtime::create_profile(home.path(), nick(), PASSWORD).unwrap();
    let mut app = App::new(home.path());
    *app.tor.refused.lock().unwrap() = true;
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.choose(Connection::Bridges(obfs4())).await;
    for _ in 0..3 {
        let failed = app.next().await;
        assert!(matches!(failed, Update::TorFailed(_)), "{failed:?}");
        app.ask(Request::Connect(Connection::Bridges(obfs4())));
    }
    let failed = app.next().await;
    assert!(matches!(failed, Update::TorFailed(_)), "{failed:?}");
    assert_eq!(app.starts(), [Some(BridgeKind::Obfs4); 4]);
    let tor = app.tor.clone();
    app.close().await;

    // Nor at the next start.
    let mut app = App::with(home.path(), tor);
    app.expect_ask(Screen::Unlock).await;
    app.unlock(PASSWORD);
    app.expect_ask(Screen::Tor).await;
    let failed = app.next().await;
    assert!(matches!(failed, Update::TorFailed(_)), "{failed:?}");
    assert!(app.starts().iter().all(Option::is_some));
    app.close().await;
}
