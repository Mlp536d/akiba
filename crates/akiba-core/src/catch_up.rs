//! Catch-up of a room's messages between two linked members, without network
//! I/O: what was missed live, and the history of a newcomer who may see it.
//!
//! Each side sends its [`RoomDigest`] when the link opens and every
//! [`DIGEST_PERIOD`], counted for the other: only what that one may receive
//! ([`MemberView`]), and nothing older than it said it takes. A period whose
//! sum differs is listed key by key ([`RoomBody::Keys`]); what is missing is
//! asked for by [`MAX_BATCH`] ([`RoomBody::ItemsWanted`]) and comes back in
//! bodies of at most [`ITEMS_BYTES`]. Nothing is queued for a member who is
//! away: what is missing is asked again at the next digest.
//!
//! An answer ends with a body smaller than the largest: [`MAX_KEYS`] keys, or
//! an empty `Items` when some keys asked for are not sent.
//!
//! What is received is taken only if signed by its author, for this room, by
//! someone who is, was or is banned from the room, and dated within what this
//! member takes; a deletion, if its author is that of the message, or had a role
//! in the room at an epoch known here. The relay cannot change what it relays.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use akiba_messages::clock::Clock;
use akiba_messages::digest::{MemberView, Since};
use akiba_messages::permanent::{PermanentLog, StoredEntry};
use akiba_proto::deletion::SignedDeletion;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{MessageKey, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::room::{Role, RoomState};
use akiba_proto::room_link::{
    Bucket, BucketSum, Held, KeyEntry, MAX_BATCH, MAX_BUCKETS, MAX_KEYS, RoomBody, RoomDigest,
    RoomItem,
};
use akiba_proto::wire;

use crate::rooms::RoomError;
use crate::session::{Env, Rate};

/// The digest is sent again this often.
pub const DIGEST_PERIOD: Duration = Duration::from_secs(5 * 60);
/// Largest sum of encoded items in one answer body.
pub const ITEMS_BYTES: usize = 32 * 1024;
/// Own asks per rate period: half of what the other answers.
pub const OWN_ASKS: usize = 30;
/// Periods listed for one ask.
pub const BUCKETS_PER_ASK: usize = 16;
/// Bodies of one list of keys taken as an answer: beyond, they are frames.
const KEYS_BODIES: usize = 64;
/// Keys waiting to be asked for, per link.
const MAX_WANTED: usize = 20_000;
/// Without an answer for this long, an ask is forgotten.
const ASK_TIMEOUT: Duration = Duration::from_secs(60);
/// Room per item for its place in a body.
const ITEM_OVERHEAD: usize = 8;

/// What a side may receive, as the room says: `None` for someone out.
pub(crate) fn view_of(state: &RoomState, who: &PublicIdentity) -> Option<MemberView> {
    state
        .members
        .iter()
        .find(|m| m.who == *who)
        .map(|m| MemberView {
            joined_at: m.joined_at,
            history: m.history,
        })
}

/// Someone whose messages are the room's: a member, a former one, or one banned.
pub(crate) fn known(state: &RoomState, who: &PublicIdentity) -> bool {
    state.role(who).is_some()
        || state.former.contains(who)
        || state.bans.iter().any(|b| b.who == *who)
}

/// "Ephemeral only" refuses a permanent message dated `at`.
pub(crate) fn ephemeral_only(state: &RoomState, at: Timestamp) -> bool {
    state
        .settings
        .ephemeral_since
        .is_some_and(|since| at >= since)
}

/// Whether `by` may delete a message of `author`: its own, or as the owner or a
/// moderator now. A role lost takes the right with it: a deletion made before
/// does not reach those who learn of it afterwards.
pub(crate) fn may_delete(state: &RoomState, by: &PublicIdentity, author: &PublicIdentity) -> bool {
    (by == author && known(state, author))
        || matches!(state.role(by), Some(Role::Owner | Role::Moderator))
}

/// Someone banned here: nothing of theirs is taken (design 5.7, "every relay
/// ignores the messages of the banned").
fn banned(state: &RoomState, who: &PublicIdentity) -> bool {
    state.bans.iter().any(|b| b.who == *who)
}

/// The digest sent to a member who takes `since`, saying this one takes `own`.
pub(crate) fn digest_for<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    own: Since,
) -> Result<RoomDigest, RoomError> {
    digest_within(env, room, since, own, MAX_BUCKETS)
}

/// [`digest_for`] with `max` periods at most: a public room's digest fits in
/// one of its frames.
pub(crate) fn digest_within<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    own: Since,
    max: usize,
) -> Result<RoomDigest, RoomError> {
    let max = max.min(MAX_BUCKETS);
    let mut buckets = env.ephemeral.digest(room, since.ephemeral);
    buckets.extend(PermanentLog::new(env.store).digest(room, since.permanent)?);
    // Hours first, then days: the oldest days go, then the oldest hours.
    let excess = buckets.len().saturating_sub(max);
    if excess > 0 {
        let first_day = buckets
            .iter()
            .position(|(b, _)| matches!(b, Bucket::Day(_)))
            .unwrap_or(0)
            .min(buckets.len() - excess);
        buckets.drain(first_day..first_day + excess);
    }
    Ok(RoomDigest {
        ephemeral_from: own.ephemeral,
        permanent_from: own.permanent,
        buckets,
    })
}

/// The keys of `buckets` for a member who takes `since`.
pub(crate) fn keys_for<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    buckets: &[Bucket],
) -> Result<Vec<RoomBody>, RoomError> {
    keys_within(env, room, since, buckets, MAX_KEYS)
}

/// As [`keys_for`], `chunk` keys a body at most: a public link carries
/// smaller frames (plan 5, task 13). A body of fewer ends the answer.
pub(crate) fn keys_within<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    buckets: &[Bucket],
    chunk: usize,
) -> Result<Vec<RoomBody>, RoomError> {
    let chunk = chunk.clamp(1, MAX_KEYS);
    let log = PermanentLog::new(env.store);
    let mut entries = Vec::new();
    for bucket in buckets.iter().take(BUCKETS_PER_ASK) {
        if !since.admits_bucket(*bucket) {
            continue;
        }
        match bucket {
            Bucket::Hour(hour) => entries.extend(env.ephemeral.keys(room, *hour, since.ephemeral)),
            Bucket::Day(day) => entries.extend(log.keys(room, *day, since.permanent)?),
        }
    }
    entries.truncate((KEYS_BODIES - 1) * chunk);
    let mut bodies: Vec<_> = entries
        .chunks(chunk)
        .map(|chunk| RoomBody::Keys(chunk.to_vec()))
        .collect();
    if entries.len().is_multiple_of(chunk) {
        bodies.push(RoomBody::Keys(Vec::new()));
    }
    Ok(bodies)
}

/// The items of `keys` that a member who takes `since` may receive.
pub(crate) fn items_for<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    keys: &[MessageKey],
) -> Result<Vec<RoomBody>, RoomError> {
    items_within(env, room, since, keys, ITEMS_BYTES)
}

/// As [`items_for`], `bytes` a body at most: a public link carries smaller
/// frames (plan 5, task 13).
pub(crate) fn items_within<C: Clock + Clone>(
    env: &mut Env<'_, C>,
    room: &RoomId,
    since: Since,
    keys: &[MessageKey],
    bytes: usize,
) -> Result<Vec<RoomBody>, RoomError> {
    let log = PermanentLog::new(env.store);
    let mut bodies = Vec::new();
    let (mut items, mut size, mut served) = (Vec::new(), 0, 0);
    for key in keys.iter().take(MAX_BATCH) {
        let item = match env.ephemeral.get(key) {
            Some(m) if m.message.room == *room => since
                .admits(m.message.mode, m.message.sent_at)
                .then(|| RoomItem::Message(m.clone())),
            _ => match log.get(room, key)? {
                Some(StoredEntry::Message { message, .. }) => since
                    .admits(MessageMode::Permanent, message.message.sent_at)
                    .then_some(RoomItem::Message(message)),
                // No content: whatever the date of what it deletes.
                Some(StoredEntry::Deleted {
                    deletion: Some(d), ..
                }) => Some(RoomItem::Deletion(d)),
                _ => None,
            },
        };
        let Some(item) = item else {
            continue;
        };
        let len = item_size(&item);
        if size + len > bytes && !items.is_empty() {
            bodies.push(RoomBody::Items(std::mem::take(&mut items)));
            size = 0;
        }
        size += len;
        served += 1;
        items.push(item);
    }
    if !items.is_empty() {
        bodies.push(RoomBody::Items(items));
    }
    if served < keys.len().min(MAX_BATCH) || bodies.is_empty() {
        bodies.push(RoomBody::Items(Vec::new()));
    }
    Ok(bodies)
}

/// The copy made to measure an item holds its text: it is wiped.
fn item_size(item: &RoomItem) -> usize {
    let encoded = zeroize::Zeroizing::new(match item {
        RoomItem::Message(m) => wire::encode(m),
        RoomItem::Deletion(d) => d.encode(),
    });
    ITEM_OVERHEAD + encoded.len()
}

/// The key an item answers.
pub(crate) fn item_key(item: &RoomItem) -> MessageKey {
    match item {
        RoomItem::Message(m) => m.key(),
        RoomItem::Deletion(d) => d.target,
    }
}

/// What to do with an item received.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Take,
    /// Not taken; `last` when nothing could ever change that.
    Refused {
        last: bool,
    },
    /// Not what its author signed, or not of this room: the relay lies.
    Forged,
}

/// What the room says, to judge what is received.
pub(crate) struct Judge<'a> {
    pub room: RoomId,
    pub state: &'a RoomState,
    /// What this member takes.
    pub own: Since,
}

impl Judge<'_> {
    /// A message. Its signature is checked here only when it is refused (to
    /// tell a lie from a refusal); otherwise the store checks it.
    pub(crate) fn message(&self, m: &SignedMessage) -> Verdict {
        let msg = &m.message;
        if msg.room != self.room {
            return Verdict::Forged;
        }
        let last = !self.own.admits(msg.mode, msg.sent_at)
            || (msg.mode == MessageMode::Permanent && ephemeral_only(self.state, msg.sent_at))
            || banned(self.state, &msg.author);
        if !last && known(self.state, &msg.author) {
            return Verdict::Take;
        }
        if m.verify().is_err() {
            return Verdict::Forged;
        }
        Verdict::Refused { last }
    }

    /// A deletion of a message dated `at`.
    pub(crate) fn deletion(&self, d: &SignedDeletion, at: Timestamp) -> Verdict {
        if d.room != self.room || d.verify().is_err() {
            return Verdict::Forged;
        }
        if !self.own.admits(MessageMode::Permanent, at) {
            return Verdict::Refused { last: true };
        }
        if may_delete(self.state, &d.by, &d.target.author) {
            Verdict::Take
        } else {
            Verdict::Refused { last: false }
        }
    }
}

/// What a link waits for.
enum Ask {
    Keys {
        buckets: Vec<(Bucket, BucketSum)>,
        bodies: usize,
    },
    Items(HashMap<MessageKey, KeyEntry>),
}

/// The catch-up of one link, on the side of this member.
pub(crate) struct CatchUp {
    /// What the other said it takes, in its last digest.
    said: Option<Since>,
    /// Periods to list, with the other's sum.
    buckets: VecDeque<(Bucket, BucketSum)>,
    wanted: VecDeque<KeyEntry>,
    queued: HashSet<MessageKey>,
    asked: Option<(Duration, Ask)>,
    asks: Rate,
    /// Periods listed in this link, with the other's sum then: not listed
    /// again while it stays.
    explored: HashMap<Bucket, BucketSum>,
    pub(crate) digest_at: Duration,
}

impl CatchUp {
    pub(crate) fn new(now: Duration) -> CatchUp {
        CatchUp {
            said: None,
            buckets: VecDeque::new(),
            wanted: VecDeque::new(),
            queued: HashSet::new(),
            asked: None,
            asks: Rate::default(),
            explored: HashMap::new(),
            digest_at: now,
        }
    }

    pub(crate) fn said(&self) -> Option<Since> {
        self.said
    }

    /// Whether `body` answers what this side asked: not counted as a frame.
    /// Each one takes something asked for, or ends the answer.
    pub(crate) fn awaits(&self, body: &RoomBody) -> bool {
        match (&self.asked, body) {
            (Some((_, Ask::Keys { bodies, .. })), RoomBody::Keys(_)) => *bodies < KEYS_BODIES,
            (Some((_, Ask::Items(pending))), RoomBody::Items(items)) => {
                items.is_empty() || items.iter().any(|i| pending.contains_key(&item_key(i)))
            }
            _ => false,
        }
    }

    /// The other's digest, against this side's own (`ours`, for `own`).
    pub(crate) fn on_digest(
        &mut self,
        digest: RoomDigest,
        ours: &[(Bucket, BucketSum)],
        own: Since,
    ) {
        self.said = Some(Since {
            ephemeral: digest.ephemeral_from,
            permanent: digest.permanent_from,
        });
        let ours: HashMap<_, _> = ours.iter().copied().collect();
        for (bucket, sum) in digest.buckets {
            let differs = own.admits_bucket(bucket)
                && ours.get(&bucket) != Some(&sum)
                && self.explored.get(&bucket) != Some(&sum);
            if !differs {
                continue;
            }
            if let Some(queued) = self.buckets.iter_mut().find(|(b, _)| *b == bucket) {
                queued.1 = sum;
            } else if self.buckets.len() < MAX_BUCKETS {
                self.buckets.push_back((bucket, sum));
            }
        }
    }

    /// A body of keys, if it answers this side: the entries to look at.
    pub(crate) fn take_keys(&mut self, entries: Vec<KeyEntry>) -> Option<Vec<KeyEntry>> {
        self.take_keys_within(entries, MAX_KEYS)
    }

    /// As [`CatchUp::take_keys`], from a side that sends `chunk` keys a body
    /// at most: a body of fewer ends the answer.
    pub(crate) fn take_keys_within(
        &mut self,
        entries: Vec<KeyEntry>,
        chunk: usize,
    ) -> Option<Vec<KeyEntry>> {
        let Some((_, Ask::Keys { buckets, bodies })) = &mut self.asked else {
            return None;
        };
        *bodies += 1;
        if entries.len() < chunk.clamp(1, MAX_KEYS) {
            for (bucket, sum) in std::mem::take(buckets) {
                self.explored.insert(bucket, sum);
            }
            self.asked = None;
        }
        Some(entries)
    }

    /// Keys to ask for.
    pub(crate) fn want(&mut self, entries: impl IntoIterator<Item = KeyEntry>) {
        for entry in entries {
            if self.wanted.len() >= MAX_WANTED {
                return;
            }
            if self.queued.insert(entry.key) {
                self.wanted.push_back(entry);
            }
        }
    }

    /// A body of items, if it answers this side: those asked for, each with
    /// the entry it was asked from.
    pub(crate) fn take_items(&mut self, items: Vec<RoomItem>) -> Option<Vec<(RoomItem, KeyEntry)>> {
        let Some((_, Ask::Items(pending))) = &mut self.asked else {
            return None;
        };
        let end = items.is_empty();
        let taken: Vec<_> = items
            .into_iter()
            .filter_map(|item| pending.remove(&item_key(&item)).map(|entry| (item, entry)))
            .collect();
        if end || pending.is_empty() {
            self.asked = None;
        }
        Some(taken)
    }

    /// Something taken here could be taken later: its period is listed again.
    pub(crate) fn again(&mut self, entry: &KeyEntry) {
        let mode = match entry.held {
            Held::Ephemeral => MessageMode::default(),
            Held::Permanent | Held::Deleted => MessageMode::Permanent,
        };
        self.explored.remove(&Bucket::of(mode, entry.at));
    }

    /// The next ask, within this side's pace.
    pub(crate) fn next(&mut self, now: Duration) -> Option<RoomBody> {
        self.next_within(now, MAX_BATCH)
    }

    /// As [`CatchUp::next`], `items` asked at once at most: a public link
    /// takes fewer messages per period (plan 5, task 13).
    pub(crate) fn next_within(&mut self, now: Duration, items: usize) -> Option<RoomBody> {
        let idle = self.wanted.is_empty() && self.buckets.is_empty();
        if self.asked.is_some() || idle || !self.asks.hit(now, OWN_ASKS) {
            return None;
        }
        if !self.wanted.is_empty() {
            let n = self.wanted.len().min(items.clamp(1, MAX_BATCH));
            let batch: HashMap<_, _> = self
                .wanted
                .drain(..n)
                .map(|e| {
                    self.queued.remove(&e.key);
                    (e.key, e)
                })
                .collect();
            let keys = batch.keys().copied().collect();
            self.asked = Some((now, Ask::Items(batch)));
            return Some(RoomBody::ItemsWanted(keys));
        }
        let n = self.buckets.len().min(BUCKETS_PER_ASK);
        let buckets: Vec<_> = self.buckets.drain(..n).collect();
        let wanted = buckets.iter().map(|(b, _)| *b).collect();
        self.asked = Some((now, Ask::Keys { buckets, bodies: 0 }));
        Some(RoomBody::KeysWanted(wanted))
    }

    /// An ask left unanswered is forgotten; its periods will be listed again.
    pub(crate) fn tick(&mut self, now: Duration) {
        if self
            .asked
            .as_ref()
            .is_some_and(|(since, _)| now >= *since + ASK_TIMEOUT)
            && let Some((_, Ask::Items(pending))) = self.asked.take()
        {
            for entry in pending.values() {
                self.again(entry);
            }
        }
    }
}
