//! The passphrase exchange, without I/O: single-use invitations and one state
//! machine per side.
//!
//! ```text
//! joiner                                 issuer
//! Hello(commitment)            ->
//!                              <-        Offer(identity, nick, nonce)
//! Reveal(nonce, KeyPackage, nick) ->
//!          both screens show the code, both people confirm
//!                              <-        Welcome, Sealed(card), Confirmed
//! Sealed(card), Confirmed      ->
//! ```
//!
//! The commitment forces someone relaying between both sides to choose its
//! values before knowing the codes they lead to: one try in 10^8. That holds
//! per exchange, so a failed exchange is never retried with the same phrase.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use akiba_mls::MlsError;
use akiba_mls::dm::{DmGroup, Opened, PendingJoin, key_package_owner};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::Timestamp;
use akiba_proto::phrase::PhraseRoom;
use akiba_proto::phrase::{AbortReason, ContactCard, PhraseMsg};
use akiba_proto::room::RoomName;
use akiba_tor::{ClientAuthPublic, ClientAuthSecret, OnionAddress};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::phrase::{PHRASE_TTL, Phrase, PhraseKeys, VerificationCode};
use crate::random;

const COMMIT_DOMAIN: &str = "akiba/phrase/v1/commit";
const TRANSCRIPT_DOMAIN: &str = "akiba/phrase/v1/transcript";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InviteId(pub u64);

enum InviteState {
    Open { mono: Duration, wall: Timestamp },
    Closed(AbortReason),
}

/// The phrases issued in this session, by the side that generated them. The
/// phrases themselves are not kept.
#[derive(Default)]
pub struct PhraseInvites {
    next: u64,
    invites: BTreeMap<InviteId, InviteState>,
}

impl PhraseInvites {
    pub fn new() -> PhraseInvites {
        PhraseInvites::default()
    }

    /// A new phrase, usable once within [`PHRASE_TTL`].
    pub fn issue(&mut self, wall: Timestamp, mono: Duration) -> (InviteId, Phrase) {
        let id = InviteId(self.next);
        self.next += 1;
        let ttl_ms = u64::try_from(PHRASE_TTL.as_millis()).unwrap_or(0);
        self.invites.insert(
            id,
            InviteState::Open {
                mono: mono.saturating_add(PHRASE_TTL),
                wall: Timestamp(wall.0.saturating_add(ttl_ms)),
            },
        );
        (id, Phrase::generate())
    }

    pub fn cancel(&mut self, id: InviteId) {
        if let Some(state @ InviteState::Open { .. }) = self.invites.get_mut(&id) {
            *state = InviteState::Closed(AbortReason::Cancelled);
        }
    }

    /// Lets one exchange start and spends the phrase, whatever happens next.
    /// It expires at whichever deadline comes first: setting the wall clock
    /// back does not extend it, and time asleep counts.
    pub fn admit(
        &mut self,
        id: InviteId,
        wall: Timestamp,
        mono: Duration,
    ) -> Result<(), AbortReason> {
        let state = self.invites.get_mut(&id).ok_or(AbortReason::Invalid)?;
        match *state {
            InviteState::Closed(reason) => Err(reason),
            InviteState::Open {
                mono: mono_end,
                wall: wall_end,
            } => {
                if mono >= mono_end || wall >= wall_end {
                    *state = InviteState::Closed(AbortReason::Expired);
                    return Err(AbortReason::Expired);
                }
                *state = InviteState::Closed(AbortReason::Used);
                Ok(())
            }
        }
    }
}

/// What this side gives the new contact: the address of its private service and
/// the key it will use to reach the contact's.
pub struct MyCard {
    pub onion: OnionAddress,
    pub reach_key: ClientAuthSecret,
}

impl MyCard {
    fn public(&self) -> ContactCard {
        ContactCard {
            onion: self.onion.to_bytes(),
            client_key: self.reach_key.public().to_bytes(),
        }
    }
}

/// A person both sides confirmed.
pub struct NewContact {
    pub identity: PublicIdentity,
    pub nick: Nick,
    /// Its private service.
    pub onion: OnionAddress,
    /// The key it uses to reach our private service.
    pub their_key: ClientAuthPublic,
    /// The key we use to reach its private service.
    pub reach_key: ClientAuthSecret,
    pub group: DmGroup,
    /// The room the phrase also brings into, as both people saw it.
    pub room: Option<PhraseRoom>,
}

impl fmt::Debug for NewContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NewContact({:?})", self.identity)
    }
}

// Kept unboxed: handled one at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Event {
    /// To compare with the other person, before `confirm` or `reject`. Show the
    /// nick and the fingerprint too: the codes also match when the phrase was
    /// passed on to someone else.
    ShowCode {
        code: VerificationCode,
        peer: PublicIdentity,
        nick: Nick,
        /// A room phrase: the room it also brings into. Show it too.
        room: Option<RoomName>,
    },
    Done(Box<NewContact>),
    /// Over, with no contact.
    Aborted(AbortReason),
}

/// What to do after a call: send `send`, in order, then handle `event`.
#[derive(Debug)]
pub struct Outcome {
    pub send: Vec<PhraseMsg>,
    pub event: Option<Event>,
}

impl Outcome {
    fn send(send: Vec<PhraseMsg>) -> Outcome {
        Outcome { send, event: None }
    }

    fn wait() -> Outcome {
        Outcome::send(Vec::new())
    }

    fn aborted_by_peer(reason: AbortReason) -> Outcome {
        Outcome {
            send: Vec::new(),
            event: Some(Event::Aborted(reason)),
        }
    }

    /// The other side did not follow the protocol.
    fn invalid() -> Outcome {
        let reason = AbortReason::Invalid;
        Outcome {
            send: vec![PhraseMsg::Abort { reason }],
            event: Some(Event::Aborted(reason)),
        }
    }
}

/// A call at the wrong time, or a local failure. What the other side does wrong
/// is an [`Event::Aborted`] instead.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("the code is not known yet, or was already confirmed")]
    NotReady,
    #[error("the exchange is over")]
    Closed,
    #[error(transparent)]
    Mls(#[from] MlsError),
}

fn digest(value: &impl serde::Serialize) -> [u8; 32] {
    // Encoding fixed-size arrays, slices and strings cannot fail.
    #[allow(clippy::expect_used)]
    let bytes = postcard::to_allocvec(value).expect("transcript encoding cannot fail");
    Sha256::digest(bytes).into()
}

/// What the joiner sends first. Every field is length-delimited.
pub fn commitment(nonce: &[u8; 32], key_package: &[u8], nick: &Nick) -> [u8; 32] {
    digest(&(COMMIT_DOMAIN, nonce, key_package, nick))
}

/// Everything both people see or rely on, as one side saw it.
struct Transcript<'a> {
    commitment: &'a [u8; 32],
    issuer: &'a PublicIdentity,
    issuer_nick: &'a Nick,
    issuer_nonce: &'a [u8; 32],
    joiner_nonce: &'a [u8; 32],
    key_package: &'a [u8],
    joiner_nick: &'a Nick,
    room: &'a Option<PhraseRoom>,
}

impl Transcript<'_> {
    fn code(&self, handshake_key: &[u8; 32]) -> VerificationCode {
        let hash = digest(&(
            TRANSCRIPT_DOMAIN,
            self.commitment,
            self.issuer,
            self.issuer_nick,
            self.issuer_nonce,
            self.joiner_nonce,
            self.key_package,
            self.joiner_nick,
            self.room,
        ));
        VerificationCode::derive(handshake_key, &hash)
    }
}

/// `None` if the card is malformed, unusable, or copies ours.
fn read_card(payload: &[u8], mine: &MyCard) -> Option<(OnionAddress, ClientAuthPublic)> {
    let card = ContactCard::from_bytes(payload)?;
    // An onion key is an Ed25519 key: same rules as an identity (no small order).
    PublicIdentity::from_bytes(&card.onion).ok()?;
    let onion = OnionAddress::from_bytes(&card.onion).ok()?;
    let key = ClientAuthPublic::from_untrusted(&card.client_key).ok()?;
    if onion == mine.onion || key == mine.reach_key.public() {
        return None;
    }
    Some((onion, key))
}

/// Opens the peer's card, the first message of its side of the group.
fn open_card(
    group: &mut DmGroup,
    mls: &[u8],
    mine: &MyCard,
) -> Option<(OnionAddress, ClientAuthPublic)> {
    match group.open(mls).ok()? {
        // `DmGroup::open` only returns messages of the expected peer.
        Opened::Application { payload, .. } => read_card(&payload, mine),
        Opened::Commit(_) => None,
    }
}

enum IssuerState {
    WaitHello,
    WaitReveal {
        commitment: [u8; 32],
        nonce: [u8; 32],
    },
    /// The code is on screen.
    Compare {
        key_package: Vec<u8>,
        nick: Nick,
    },
    /// Confirmed here; waiting for the joiner's card and confirmation.
    WaitPeer {
        group: Box<DmGroup>,
        nick: Nick,
        card: Option<(OnionAddress, ClientAuthPublic)>,
    },
    Closed,
}

/// The side that generated the phrase.
pub struct IssuerHandshake {
    handshake_key: Zeroizing<[u8; 32]>,
    me: PublicIdentity,
    nick: Nick,
    card: Option<MyCard>,
    room: Option<PhraseRoom>,
    state: IssuerState,
}

impl fmt::Debug for IssuerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuerHandshake(..)")
    }
}

impl IssuerHandshake {
    pub fn new(keys: &PhraseKeys, me: PublicIdentity, nick: Nick, card: MyCard) -> IssuerHandshake {
        IssuerHandshake {
            handshake_key: Zeroizing::new(*keys.handshake_key()),
            me,
            nick,
            card: Some(card),
            room: None,
            state: IssuerState::WaitHello,
        }
    }

    /// A room phrase: the exchange also brings into `room`. Its rights are
    /// checked by the caller, before and at the addition.
    pub fn for_room(mut self, room: PhraseRoom) -> IssuerHandshake {
        self.room = Some(room);
        self
    }

    pub fn on_msg(&mut self, msg: PhraseMsg) -> Result<Outcome, HandshakeError> {
        // Closed unless a branch below says otherwise.
        let state = std::mem::replace(&mut self.state, IssuerState::Closed);
        if matches!(state, IssuerState::Closed) {
            return Err(HandshakeError::Closed);
        }
        Ok(match (state, msg) {
            (_, PhraseMsg::Abort { reason }) => Outcome::aborted_by_peer(reason),
            (IssuerState::WaitHello, PhraseMsg::Hello { commitment }) => {
                let nonce = *random();
                self.state = IssuerState::WaitReveal { commitment, nonce };
                Outcome::send(vec![PhraseMsg::Offer {
                    issuer: self.me,
                    nick: self.nick.clone(),
                    nonce,
                    room: self.room.clone(),
                }])
            }
            (
                IssuerState::WaitReveal {
                    commitment: committed,
                    nonce: issuer_nonce,
                },
                PhraseMsg::Reveal {
                    nonce,
                    key_package,
                    nick,
                },
            ) => {
                if commitment(&nonce, &key_package, &nick) != committed {
                    return Ok(Outcome::invalid());
                }
                let peer = match key_package_owner(&key_package) {
                    Ok(owner) if owner != self.me => owner,
                    _ => return Ok(Outcome::invalid()),
                };
                let code = Transcript {
                    commitment: &committed,
                    issuer: &self.me,
                    issuer_nick: &self.nick,
                    issuer_nonce: &issuer_nonce,
                    joiner_nonce: &nonce,
                    key_package: &key_package,
                    joiner_nick: &nick,
                    room: &self.room,
                }
                .code(&self.handshake_key);
                self.state = IssuerState::Compare {
                    key_package,
                    nick: nick.clone(),
                };
                let room = self.room.as_ref().map(|r| r.name.clone());
                Outcome {
                    send: Vec::new(),
                    event: Some(Event::ShowCode {
                        code,
                        peer,
                        nick,
                        room,
                    }),
                }
            }
            (
                IssuerState::WaitPeer {
                    mut group,
                    nick,
                    card: None,
                },
                PhraseMsg::Sealed { mls },
            ) => {
                let mine = self.card.as_ref();
                let Some(card) = mine.and_then(|mine| open_card(&mut group, &mls, mine)) else {
                    return Ok(Outcome::invalid());
                };
                self.state = IssuerState::WaitPeer {
                    group,
                    nick,
                    card: Some(card),
                };
                Outcome::wait()
            }
            (
                IssuerState::WaitPeer {
                    group,
                    nick,
                    card: Some((onion, their_key)),
                },
                PhraseMsg::Confirmed,
            ) => {
                let mine = self.card.take().ok_or(HandshakeError::Closed)?;
                Outcome {
                    send: Vec::new(),
                    event: Some(Event::Done(Box::new(NewContact {
                        identity: group.peer(),
                        nick,
                        onion,
                        their_key,
                        reach_key: mine.reach_key,
                        group: *group,
                        room: self.room.clone(),
                    }))),
                }
            }
            _ => Outcome::invalid(),
        })
    }

    /// The person says the codes match: the other one is let in.
    pub fn confirm(&mut self, me: &Identity) -> Result<Outcome, HandshakeError> {
        let (key_package, nick) = match std::mem::replace(&mut self.state, IssuerState::Closed) {
            IssuerState::Closed => return Err(HandshakeError::Closed),
            IssuerState::Compare { key_package, nick } => (key_package, nick),
            other => {
                self.state = other;
                return Err(HandshakeError::NotReady);
            }
        };
        let mine = self.card.as_ref().ok_or(HandshakeError::Closed)?;
        let (mut group, welcome) = DmGroup::create(me, &key_package, None)?;
        let mls = group.seal(me, &mine.public().to_bytes())?;
        self.state = IssuerState::WaitPeer {
            group: Box::new(group),
            nick,
            card: None,
        };
        Ok(Outcome::send(vec![
            PhraseMsg::Welcome { welcome },
            PhraseMsg::Sealed { mls },
            PhraseMsg::Confirmed,
        ]))
    }

    /// The person says the codes differ. Send the result, then close.
    pub fn reject(&mut self) -> PhraseMsg {
        self.state = IssuerState::Closed;
        PhraseMsg::Abort {
            reason: AbortReason::CodeMismatch,
        }
    }
}

/// What the joiner received after the code; not opened before it confirms.
#[derive(Default)]
struct Held {
    welcome: Option<Vec<u8>>,
    sealed: Option<Vec<u8>>,
    confirmed: bool,
}

enum JoinerState {
    WaitOffer {
        commitment: [u8; 32],
        nonce: [u8; 32],
        key_package: Vec<u8>,
    },
    /// The code is on screen, or confirmed here and waiting for the issuer.
    Compare {
        issuer: PublicIdentity,
        issuer_nick: Nick,
        held: Held,
        confirmed: bool,
    },
    Closed,
}

/// The side that typed the phrase.
pub struct JoinerHandshake {
    handshake_key: Zeroizing<[u8; 32]>,
    nick: Nick,
    /// The room the issuer's offer named.
    room: Option<PhraseRoom>,
    /// Our half, used once.
    mine: Option<(PendingJoin, MyCard)>,
    state: JoinerState,
}

impl fmt::Debug for JoinerHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinerHandshake(..)")
    }
}

impl JoinerHandshake {
    /// Also returns the first message to send.
    pub fn new(
        keys: &PhraseKeys,
        me: &Identity,
        nick: Nick,
        card: MyCard,
    ) -> Result<(JoinerHandshake, PhraseMsg), HandshakeError> {
        let (pending, key_package) = DmGroup::start_join(me)?;
        let nonce = *random();
        let commitment = commitment(&nonce, &key_package, &nick);
        Ok((
            JoinerHandshake {
                handshake_key: Zeroizing::new(*keys.handshake_key()),
                nick,
                room: None,
                mine: Some((pending, card)),
                state: JoinerState::WaitOffer {
                    commitment,
                    nonce,
                    key_package,
                },
            },
            PhraseMsg::Hello { commitment },
        ))
    }

    pub fn on_msg(&mut self, me: &Identity, msg: PhraseMsg) -> Result<Outcome, HandshakeError> {
        // Closed unless a branch below says otherwise.
        let state = std::mem::replace(&mut self.state, JoinerState::Closed);
        if matches!(state, JoinerState::Closed) {
            return Err(HandshakeError::Closed);
        }
        Ok(match (state, msg) {
            (_, PhraseMsg::Abort { reason }) => Outcome::aborted_by_peer(reason),
            (
                JoinerState::WaitOffer {
                    commitment,
                    nonce,
                    key_package,
                },
                PhraseMsg::Offer {
                    issuer,
                    nick: issuer_nick,
                    nonce: issuer_nonce,
                    room,
                },
            ) => {
                if issuer == me.public() {
                    return Ok(Outcome::invalid());
                }
                let code = Transcript {
                    commitment: &commitment,
                    issuer: &issuer,
                    issuer_nick: &issuer_nick,
                    issuer_nonce: &issuer_nonce,
                    joiner_nonce: &nonce,
                    key_package: &key_package,
                    joiner_nick: &self.nick,
                    room: &room,
                }
                .code(&self.handshake_key);
                self.room = room.clone();
                let room = room.map(|r| r.name);
                self.state = JoinerState::Compare {
                    issuer,
                    issuer_nick: issuer_nick.clone(),
                    held: Held::default(),
                    confirmed: false,
                };
                Outcome {
                    send: vec![PhraseMsg::Reveal {
                        nonce,
                        key_package,
                        nick: self.nick.clone(),
                    }],
                    event: Some(Event::ShowCode {
                        code,
                        peer: issuer,
                        nick: issuer_nick,
                        room,
                    }),
                }
            }
            (
                JoinerState::Compare {
                    issuer,
                    issuer_nick,
                    mut held,
                    confirmed,
                },
                msg,
            ) => {
                // In this order only: Welcome, Sealed, Confirmed.
                match msg {
                    PhraseMsg::Welcome { welcome } if held.welcome.is_none() => {
                        held.welcome = Some(welcome);
                    }
                    PhraseMsg::Sealed { mls }
                        if held.welcome.is_some() && held.sealed.is_none() =>
                    {
                        held.sealed = Some(mls);
                    }
                    PhraseMsg::Confirmed if held.sealed.is_some() && !held.confirmed => {
                        held.confirmed = true;
                    }
                    _ => return Ok(Outcome::invalid()),
                }
                self.advance(me, issuer, issuer_nick, held, confirmed)
            }
            _ => Outcome::invalid(),
        })
    }

    /// The person says the codes match.
    pub fn confirm(&mut self, me: &Identity) -> Result<Outcome, HandshakeError> {
        match std::mem::replace(&mut self.state, JoinerState::Closed) {
            JoinerState::Closed => Err(HandshakeError::Closed),
            JoinerState::Compare {
                issuer,
                issuer_nick,
                held,
                confirmed: false,
            } => Ok(self.advance(me, issuer, issuer_nick, held, true)),
            other => {
                self.state = other;
                Err(HandshakeError::NotReady)
            }
        }
    }

    /// The person says the codes differ. Send the result, then close.
    pub fn reject(&mut self) -> PhraseMsg {
        self.state = JoinerState::Closed;
        self.mine = None;
        PhraseMsg::Abort {
            reason: AbortReason::CodeMismatch,
        }
    }

    /// Joins once this person confirmed and everything arrived; waits otherwise.
    fn advance(
        &mut self,
        me: &Identity,
        issuer: PublicIdentity,
        issuer_nick: Nick,
        held: Held,
        confirmed: bool,
    ) -> Outcome {
        match held {
            Held {
                welcome: Some(welcome),
                sealed: Some(sealed),
                confirmed: true,
            } if confirmed => self
                .join(me, issuer, issuer_nick, &welcome, &sealed)
                .unwrap_or_else(Outcome::invalid),
            held => {
                self.state = JoinerState::Compare {
                    issuer,
                    issuer_nick,
                    held,
                    confirmed,
                };
                Outcome::wait()
            }
        }
    }

    fn join(
        &mut self,
        me: &Identity,
        issuer: PublicIdentity,
        nick: Nick,
        welcome: &[u8],
        sealed: &[u8],
    ) -> Option<Outcome> {
        let (pending, mine) = self.mine.take()?;
        let mut group = pending.finish(me, welcome, issuer).ok()?;
        let (onion, their_key) = open_card(&mut group, sealed, &mine)?;
        let mls = group.seal(me, &mine.public().to_bytes()).ok()?;
        Some(Outcome {
            send: vec![PhraseMsg::Sealed { mls }, PhraseMsg::Confirmed],
            event: Some(Event::Done(Box::new(NewContact {
                identity: issuer,
                nick,
                onion,
                their_key,
                reach_key: mine.reach_key,
                group,
                room: self.room.clone(),
            }))),
        })
    }
}
