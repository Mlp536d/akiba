//! The tiers against spam in a public room (plan 5, task 14; ADR 0016),
//! without I/O.
//!
//! Every node slows each author down: five messages per 10 s per author and
//! per room, the same text twice within a minute refused. A message over the
//! limit is kept but not relayed; a repeat is refused. Two overflows within
//! an hour silence the author here for 12 h, in memory only. A ban is never
//! automatic: the owner and the moderators are only told, once per silence.
//! The own app waits instead of sending what others would refuse
//! ([`Outgoing`]).
//!
//! The rate and the repeats are counted on the times the author signed, as
//! sets: the signed times of the author's live messages counted here, once
//! each, and the signed times and texts of those really kept. A message is
//! over the limit when its signed time makes six of the first within 10 s, a
//! repeat when the same text is kept signed less than a minute from it, on
//! either side; whatever the order they arrive in, the verdicts are the same.
//! A message not kept leaves no repeat behind, but its signed time counts: an
//! author who fills the bounds of what is held is still silenced. Only the author makes signed times dense: a relay can neither
//! add any nor reorder them into a burst, and an honest app never signs six
//! within 10 s. So only these overflows count toward a silence, and an honest
//! author is never silenced, whatever relays do.
//!
//! What arrives is besides relayed at five per 10 s per author at most, by
//! the time it arrives: a relay that holds messages back and lets them go
//! together costs relays, never a silence. A live message signed more than
//! [`RELAY_AGE`] ago, or dated more than [`MAX_FUTURE_SKEW`] ahead, is
//! refused: history comes through the catch-up.
//!
//! An author who spreads signed times over all that is taken live stays, in
//! the long run, at five per 10 s: the signed times are confined to the last
//! [`RELAY_AGE`] and the next [`MAX_FUTURE_SKEW`]. Only once can they burst,
//! at their direct neighbours, as many as are kept per author
//! ([`crate::public_room::MAX_AUTHOR_EPHEMERALS`]). That is accepted: links
//! are anonymous in a public room (decision 15), so no node knows which link
//! is the author's own to count it there.
//!
//! Every map is bounded by [`MAX_SLOW_AUTHORS`] authors. The slow mode makes
//! room by forgetting the author seen least lately, by the arrival clock: a
//! newcomer is always counted. An author forgotten so starts over, their
//! rate and repeats with them; pushing one out takes 1024 others seen since,
//! each with its profile work, and what they then send is still bounded by
//! the messages kept per author.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::time::Duration;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{Body, Timestamp};
use sha2::{Digest, Sha256};

use crate::mesh::MAX_PUBLIC_AUTHORS;
use crate::session::RATE_PERIOD;

/// Messages of one author per [`RATE_PERIOD`] in a public room.
pub const SLOW_MODE_LIMIT: usize = 5;
/// The same text twice within that is a repeat.
pub const REPEAT_WINDOW: Duration = Duration::from_secs(60);
/// A second overflow within that silences the author.
pub const OVERFLOW_WINDOW: Duration = Duration::from_secs(3600);
/// How long an automatic silence lasts.
pub const AUTO_MUTE: Duration = Duration::from_secs(12 * 3600);
/// Authors followed at most, per room and per map.
pub const MAX_SLOW_AUTHORS: usize = MAX_PUBLIC_AUTHORS;
/// What the own app adds to the periods of others: the time a message takes
/// to reach them varies, and one early by that much would be refused.
pub const OWN_MARGIN: Duration = Duration::from_secs(2);
/// A live message signed longer ago than that is refused: the clocks of two
/// nodes may differ by as much ([`MAX_FUTURE_SKEW`]), a shorter age would
/// stop honest relays.
pub const RELAY_AGE: Duration = MAX_FUTURE_SKEW;
/// Signed times kept per author at most, the oldest forgotten first: more
/// than an honest author signs within the times taken live.
pub const MAX_SIGNED_KEPT: usize = 128;
/// Texts the author's app remembers having planned, at most: more than five
/// per 10 s and a margin sign within a minute and the margin.
const MAX_RECENT_PLANNED: usize = 64;
/// The warning shown to an author at the limit.
pub const SLOW_DOWN: &str = "Slow down: you'll be muted for 12 h if this continues";

/// A signed time older than that, by the arrival clock, can never matter
/// again: any message still taken live is signed more than a minute after it.
const FORGOTTEN: Duration = Duration::from_secs(RELAY_AGE.as_secs() + REPEAT_WINDOW.as_secs());

const DOMAIN: &[u8] = b"akiba/slow-mode/v1";

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn plus(at: Timestamp, d: Duration) -> Timestamp {
    Timestamp(at.0.saturating_add(ms(d)))
}

fn since(now: Timestamp, then: Timestamp) -> Duration {
    Duration::from_millis(now.0.saturating_sub(then.0))
}

/// How far apart two times are, on either side.
fn gap(a: Timestamp, b: Timestamp) -> Duration {
    Duration::from_millis(a.0.abs_diff(b.0))
}

/// Whether a message signed at `sent` and arriving `now` may be taken live.
fn current(sent: Timestamp, now: Timestamp) -> bool {
    sent <= plus(now, MAX_FUTURE_SKEW) && since(now, sent) <= RELAY_AGE
}

/// What tells two texts apart, for the repeat check: never the text itself.
pub fn text_hash(body: &Body) -> [u8; 32] {
    let (tag, text) = match body {
        Body::Text(s) => (0u8, s),
        Body::Action(s) => (1u8, s),
    };
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update([tag]);
    hash.update(text.as_bytes());
    hash.finalize().into()
}

/// What the slow mode says of one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Kept and relayed.
    Pass,
    /// The same text as one kept, signed less than a minute from it: refused.
    Repeat,
    /// Six signed within 10 s, or five arrived within 10 s: kept, not
    /// relayed.
    OverLimit,
    /// Signed more than [`RELAY_AGE`] ago, or dated ahead: refused, never
    /// counted.
    Stale,
    /// The author is silenced here until then: refused.
    Muted(Timestamp),
}

/// What is kept of one author.
struct Author {
    /// The signed times, with their texts, of every live message counted,
    /// kept or not, once each, in the order of the signed times: the rate.
    /// Only the author signs them, whatever is held here.
    signed: Vec<(Timestamp, [u8; 32])>,
    /// The same, of the messages really kept only: the repeats. A message
    /// not kept leaves no repeat behind.
    kept: Vec<(Timestamp, [u8; 32])>,
    /// When the last of those kept arrived, for relays only.
    arrived: VecDeque<Timestamp>,
    /// When the last one counted arrived.
    last: Timestamp,
}

/// Puts `entry` in `set`, in the order of the signed times, once; the oldest
/// signed goes past [`MAX_SIGNED_KEPT`].
fn insert(set: &mut Vec<(Timestamp, [u8; 32])>, entry: (Timestamp, [u8; 32])) {
    if set.contains(&entry) {
        return;
    }
    let i = set.partition_point(|(at, _)| *at <= entry.0);
    set.insert(i, entry);
    if set.len() > MAX_SIGNED_KEPT {
        set.remove(0);
    }
}

impl Author {
    fn new(now: Timestamp) -> Author {
        Author {
            signed: Vec::new(),
            kept: Vec::new(),
            arrived: VecDeque::new(),
            last: now,
        }
    }

    /// Forgets the signed times that can no longer matter, and the arrivals
    /// past the period.
    fn expire(&mut self, now: Timestamp) {
        self.signed.retain(|(at, _)| since(now, *at) < FORGOTTEN);
        self.kept.retain(|(at, _)| since(now, *at) < FORGOTTEN);
        while (self.arrived.front()).is_some_and(|at| since(now, *at) >= RATE_PERIOD) {
            self.arrived.pop_front();
        }
    }

    fn repeats(&self, text_hash: [u8; 32], sent: Timestamp) -> bool {
        (self.kept.iter()).any(|(at, hash)| *hash == text_hash && gap(*at, sent) < REPEAT_WINDOW)
    }

    /// Whether `sent`, with the other signed times counted, puts more than
    /// the limit within one period: the order they came in does not matter.
    /// The same message again is not another signed time.
    fn dense(&self, sent: Timestamp, text_hash: [u8; 32]) -> bool {
        let mut near: Vec<Timestamp> = (self.signed.iter())
            .filter(|(at, hash)| (*at, *hash) != (sent, text_hash) && gap(*at, sent) < RATE_PERIOD)
            .map(|(at, _)| *at)
            .collect();
        // In the order of the signed times already.
        let i = near.partition_point(|at| *at <= sent);
        near.insert(i, sent);
        // Every run of six signed times that holds `sent`.
        (i.saturating_sub(SLOW_MODE_LIMIT)..=i).any(|first| {
            match (near.get(first), near.get(first + SLOW_MODE_LIMIT)) {
                (Some(first), Some(last)) => since(*last, *first) < RATE_PERIOD,
                _ => false,
            }
        })
    }

    fn arrivals(&self, now: Timestamp) -> usize {
        (self.arrived.iter())
            .filter(|at| since(now, **at) < RATE_PERIOD)
            .count()
    }
}

/// The slow mode of one public room, with its automatic silences.
#[derive(Default)]
pub struct SlowMode {
    authors: HashMap<PublicIdentity, Author>,
    pub(crate) mute: AutoMute,
}

impl fmt::Debug for SlowMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlowMode")
            .field("authors", &self.authors.len())
            .field("mute", &self.mute)
            .finish()
    }
}

impl SlowMode {
    pub fn new() -> SlowMode {
        SlowMode::default()
    }

    pub fn len(&self) -> usize {
        self.authors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.authors.is_empty()
    }

    /// Room for `author`: the author seen least lately, by the arrival
    /// clock, is forgotten, and starts over if they come back.
    fn make_room(&mut self, author: &PublicIdentity) {
        if self.authors.contains_key(author) || self.authors.len() < MAX_SLOW_AUTHORS {
            return;
        }
        let oldest = (self.authors.iter())
            .min_by_key(|(_, a)| a.last)
            .map(|(who, _)| *who);
        if let Some(oldest) = oldest {
            self.authors.remove(&oldest);
        }
    }

    /// The verdict on a live message of `author` signed at `sent` and
    /// arriving `now`. Its signed time counts toward the rate from now on,
    /// unless it is refused; it counts toward the repeats only once it is
    /// really kept ([`SlowMode::keep`]). Only an overflow of the signed times
    /// counts toward a silence.
    pub fn check(
        &mut self,
        author: &PublicIdentity,
        text_hash: [u8; 32],
        sent: Timestamp,
        now: Timestamp,
    ) -> Verdict {
        if let Some(until) = self.mute.until(author, now) {
            return Verdict::Muted(until);
        }
        if !current(sent, now) {
            return Verdict::Stale;
        }
        self.make_room(author);
        let entry = (self.authors.entry(*author)).or_insert_with(|| Author::new(now));
        entry.expire(now);
        if entry.repeats(text_hash, sent) {
            return Verdict::Repeat;
        }
        let dense = entry.dense(sent, text_hash);
        insert(&mut entry.signed, (sent, text_hash));
        entry.last = entry.last.max(now);
        if dense {
            return match self.mute.record(author, now) {
                Some(until) => Verdict::Muted(until),
                None => Verdict::OverLimit,
            };
        }
        // Held back by a relay, then let go together: not relayed past the
        // rate, never counted toward a silence.
        if entry.arrivals(now) >= SLOW_MODE_LIMIT {
            return Verdict::OverLimit;
        }
        Verdict::Pass
    }

    /// A live message of `author`, checked, then really kept: a later one
    /// with the same text is a repeat of it, and its arrival counts toward
    /// the relays.
    pub fn keep(
        &mut self,
        author: &PublicIdentity,
        text_hash: [u8; 32],
        sent: Timestamp,
        now: Timestamp,
    ) {
        // Forgotten since it was checked: nothing to keep.
        let Some(entry) = self.authors.get_mut(author) else {
            return;
        };
        insert(&mut entry.kept, (sent, text_hash));
        entry.arrived.push_back(now);
        while entry.arrived.len() > SLOW_MODE_LIMIT {
            entry.arrived.pop_front();
        }
    }

    /// A message kept by [`SlowMode::keep`] that could not be held after
    /// all: it leaves no repeat behind. Its signed time still counts: its
    /// author signed it.
    pub fn unkeep(
        &mut self,
        author: &PublicIdentity,
        text_hash: [u8; 32],
        sent: Timestamp,
        now: Timestamp,
    ) {
        let Some(entry) = self.authors.get_mut(author) else {
            return;
        };
        entry.kept.retain(|k| *k != (sent, text_hash));
        if let Some(i) = (entry.arrived.iter()).rposition(|at| *at == now) {
            entry.arrived.remove(i);
        }
    }

    /// Until when `author` is silenced here, if they are.
    pub fn muted(&mut self, author: &PublicIdentity, now: Timestamp) -> Option<Timestamp> {
        self.mute.until(author, now)
    }

    /// Whether to tell the owner and the moderators that `author`, silenced,
    /// still writes: once per silence.
    pub fn suggest_ban(&mut self, author: &PublicIdentity, now: Timestamp) -> bool {
        self.mute.suggest(author, now)
    }

    /// Forgets `author`, gone from the room.
    pub fn forget(&mut self, author: &PublicIdentity) {
        self.authors.remove(author);
    }
}

#[derive(Clone, Copy)]
struct Overflows {
    /// The first overflow counted in the current hour.
    first: Timestamp,
    /// The last one counted: one burst counts once, a flood every 10 s.
    counted: Timestamp,
    until: Option<Timestamp>,
    suggested: bool,
}

impl Overflows {
    fn muted(&self, now: Timestamp) -> Option<Timestamp> {
        self.until.filter(|until| now < *until)
    }

    fn expired(&self, now: Timestamp) -> bool {
        self.muted(now).is_none() && since(now, self.first) >= OVERFLOW_WINDOW
    }
}

/// Automatic silences: a second overflow within an hour silences the author
/// for 12 h, here and in memory only.
#[derive(Default)]
pub struct AutoMute {
    authors: HashMap<PublicIdentity, Overflows>,
}

impl fmt::Debug for AutoMute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutoMute")
            .field("authors", &self.authors.len())
            .finish()
    }
}

impl AutoMute {
    pub fn new() -> AutoMute {
        AutoMute::default()
    }

    pub fn len(&self) -> usize {
        self.authors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.authors.is_empty()
    }

    /// Until when `author` is silenced, if they are.
    pub fn until(&self, author: &PublicIdentity, now: Timestamp) -> Option<Timestamp> {
        self.authors.get(author).and_then(|o| o.muted(now))
    }

    /// Counts an overflow of `author`; the end of their silence if it starts
    /// one, or if one runs.
    pub fn record(&mut self, author: &PublicIdentity, now: Timestamp) -> Option<Timestamp> {
        if !self.authors.contains_key(author) && !self.make_room(now) {
            return None;
        }
        let fresh = Overflows {
            first: now,
            counted: now,
            until: None,
            suggested: false,
        };
        let o = self.authors.entry(*author).or_insert(fresh);
        if let Some(until) = o.muted(now) {
            return Some(until);
        }
        if o.counted == now && o.first == now {
            return None;
        }
        if since(now, o.first) >= OVERFLOW_WINDOW {
            *o = fresh;
            return None;
        }
        if since(now, o.counted) < RATE_PERIOD {
            return None;
        }
        let until = plus(now, AUTO_MUTE);
        o.counted = now;
        o.until = Some(until);
        o.suggested = false;
        Some(until)
    }

    /// Room for one more author: the expired ones go, then the oldest not
    /// silenced. False when all are silenced: none is let out early.
    fn make_room(&mut self, now: Timestamp) -> bool {
        if self.authors.len() < MAX_SLOW_AUTHORS {
            return true;
        }
        self.authors.retain(|_, o| !o.expired(now));
        if self.authors.len() < MAX_SLOW_AUTHORS {
            return true;
        }
        let oldest = self
            .authors
            .iter()
            .filter(|(_, o)| o.muted(now).is_none())
            .min_by_key(|(_, o)| o.counted)
            .map(|(who, _)| *who);
        match oldest {
            Some(who) => {
                self.authors.remove(&who);
                true
            }
            None => false,
        }
    }

    /// True once per silence of `author`, while it runs.
    pub fn suggest(&mut self, author: &PublicIdentity, now: Timestamp) -> bool {
        match self.authors.get_mut(author) {
            Some(o) if o.muted(now).is_some() && !o.suggested => {
                o.suggested = true;
                true
            }
            _ => false,
        }
    }
}

/// The own messages of one public room, on the way out: the app waits
/// instead of sending what the others would refuse, with a margin.
///
/// Each message is signed at the time it will go ([`Outgoing::plan`]): the
/// others count signed times, so a message held must not be signed when it
/// was written.
#[derive(Default)]
pub struct Outgoing {
    /// The signed times of the last five planned.
    planned: VecDeque<Timestamp>,
    /// The texts planned, at their signed times, for as long as the others
    /// would refuse them again: a minute and the margin.
    recent: VecDeque<([u8; 32], Timestamp)>,
    /// When the last five went, by the monotonic clock.
    sent: VecDeque<Duration>,
}

impl fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing")
            .field("planned", &self.planned.len())
            .field("sent", &self.sent.len())
            .finish()
    }
}

impl Outgoing {
    pub fn new() -> Outgoing {
        Outgoing::default()
    }

    /// The time to sign a message written `now` with, which the others would
    /// take; `None` if they would refuse it as a repeat of any text planned
    /// within a minute and the margin, compared at the times both are
    /// signed. Planned, unless a repeat.
    pub fn plan(&mut self, text_hash: [u8; 32], now: Timestamp) -> Option<Timestamp> {
        let mut at = now.max(self.planned.back().copied().unwrap_or(now));
        if self.planned.len() >= SLOW_MODE_LIMIT
            && let Some(front) = self.planned.front()
        {
            at = at.max(plus(*front, RATE_PERIOD + OWN_MARGIN));
        }
        let window = REPEAT_WINDOW + OWN_MARGIN;
        while (self.recent.front()).is_some_and(|(_, then)| since(at, *then) >= window) {
            self.recent.pop_front();
        }
        if (self.recent.iter()).any(|(hash, _)| *hash == text_hash) {
            return None;
        }
        self.planned.push_back(at);
        while self.planned.len() > SLOW_MODE_LIMIT {
            self.planned.pop_front();
        }
        // Five per 10 s and a margin: some thirty within the window.
        self.recent.push_back((text_hash, at));
        while self.recent.len() > MAX_RECENT_PLANNED {
            self.recent.pop_front();
        }
        Some(at)
    }

    /// How long the next message waits, if it must, for when the last five
    /// went: those late out of their work arrive together otherwise.
    pub fn hold(&self, now: Duration) -> Option<Duration> {
        if self.sent.len() < SLOW_MODE_LIMIT {
            return None;
        }
        let free = self.sent.front()?.saturating_add(RATE_PERIOD + OWN_MARGIN);
        (now < free).then(|| free - now)
    }

    /// A message went out `now`.
    pub fn sent(&mut self, now: Duration) {
        self.sent.push_back(now);
        while self.sent.len() > SLOW_MODE_LIMIT {
            self.sent.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use akiba_proto::identity::Identity;

    use super::*;

    const T: Timestamp = Timestamp(1_800_000_000_000);

    fn after(secs: u64) -> Timestamp {
        Timestamp(T.0 + secs * 1000)
    }

    fn who(n: usize) -> PublicIdentity {
        let mut secret = [0u8; 32];
        secret[..8].copy_from_slice(&(n as u64).to_le_bytes());
        secret[31] = 1;
        Identity::from_secret_bytes(&secret).public()
    }

    fn hash(text: &str) -> [u8; 32] {
        text_hash(&Body::Text(text.to_owned()))
    }

    fn ms_after(ms: u64) -> Timestamp {
        Timestamp(T.0 + ms)
    }

    impl SlowMode {
        /// [`take`], for a message signed as it arrives.
        fn check_now(&mut self, a: &PublicIdentity, h: [u8; 32], now: Timestamp) -> Verdict {
            take(self, a, h, now, now)
        }
    }

    /// Five different texts of `author` at `at`: all pass.
    fn five(slow: &mut SlowMode, author: &PublicIdentity, at: Timestamp, tag: &str) {
        for n in 0..SLOW_MODE_LIMIT {
            let text = hash(&format!("{tag} {n}"));
            assert_eq!(slow.check_now(author, text, at), Verdict::Pass, "{tag} {n}");
        }
    }

    #[test]
    fn five_in_10_s_pass_and_the_sixth_is_over() {
        let mut slow = SlowMode::new();
        let mika = who(1);
        five(&mut slow, &mika, T, "tea");
        assert_eq!(
            slow.check_now(&mika, hash("sixth"), after(9)),
            Verdict::OverLimit
        );
        // Others are not slowed by mika.
        assert_eq!(
            slow.check_now(&who(2), hash("sixth"), after(9)),
            Verdict::Pass
        );
        // 10 s after the first ones, mika may write again.
        assert_eq!(
            slow.check_now(&mika, hash("later"), after(10)),
            Verdict::Pass
        );
    }

    #[test]
    fn a_repeat_is_refused_for_a_minute_and_never_mutes() {
        let mut slow = SlowMode::new();
        let tao = who(1);
        assert_eq!(slow.check_now(&tao, hash("buy"), T), Verdict::Pass);
        assert_eq!(
            slow.check_now(&tao, hash("buy"), after(59)),
            Verdict::Repeat
        );
        // Another text, then the first again: not the previous one.
        assert_eq!(slow.check_now(&tao, hash("sell"), after(70)), Verdict::Pass);
        assert_eq!(slow.check_now(&tao, hash("buy"), after(71)), Verdict::Pass);
        // Many repeats count neither in the rate nor toward a mute.
        for n in 0..100 {
            let at = Timestamp(after(80).0 + n);
            assert_eq!(slow.check_now(&tao, hash("buy"), at), Verdict::Repeat);
        }
        assert_eq!(slow.check_now(&tao, hash("fine"), after(81)), Verdict::Pass);
        // The same text by someone else is not a repeat.
        assert_eq!(
            slow.check_now(&who(2), hash("buy"), after(81)),
            Verdict::Pass
        );
        // Past the minute, it passes again.
        assert_eq!(
            slow.check_now(&tao, hash("fine"), after(142)),
            Verdict::Pass
        );
    }

    #[test]
    fn a_second_overflow_mutes_for_12_h_locally() {
        let mut slow = SlowMode::new();
        let mika = who(1);
        five(&mut slow, &mika, T, "a");
        // The first overflow: not relayed, and a warning only.
        assert_eq!(
            slow.check_now(&mika, hash("a over"), after(1)),
            Verdict::OverLimit
        );
        // The same burst counts once.
        assert_eq!(
            slow.check_now(&mika, hash("a more"), after(2)),
            Verdict::OverLimit
        );
        assert_eq!(slow.mute.until(&mika, after(2)), None);
        // A second one, within the hour: 12 h of silence, here.
        five(&mut slow, &mika, after(20 * 60), "b");
        let at = after(20 * 60 + 1);
        let until = Timestamp(at.0 + 12 * 3600 * 1000);
        assert_eq!(
            slow.check_now(&mika, hash("b over"), at),
            Verdict::Muted(until)
        );
        assert_eq!(
            slow.check_now(&mika, hash("hello"), after(3600)),
            Verdict::Muted(until)
        );
        assert_eq!(slow.mute.until(&mika, after(3600)), Some(until));
        // Others still write.
        assert_eq!(
            slow.check_now(&who(2), hash("hello"), after(3600)),
            Verdict::Pass
        );
        // After the 12 h, mika writes again.
        assert_eq!(slow.check_now(&mika, hash("back"), until), Verdict::Pass);
    }

    #[test]
    fn a_flood_that_goes_on_mutes_once_its_10_s_have_passed() {
        let mut mute = AutoMute::new();
        let mika = who(1);
        assert_eq!(mute.record(&mika, T), None);
        assert_eq!(mute.record(&mika, after(5)), None);
        assert_eq!(mute.record(&mika, after(9)), None);
        let until = Timestamp(after(10).0 + 12 * 3600 * 1000);
        assert_eq!(mute.record(&mika, after(10)), Some(until));
    }

    #[test]
    fn two_overflows_more_than_an_hour_apart_do_not_mute() {
        let mut mute = AutoMute::new();
        let mika = who(1);
        assert_eq!(mute.record(&mika, T), None);
        assert_eq!(mute.record(&mika, after(3600)), None);
        // That one is the first of a new hour.
        let until = Timestamp(after(3600 + 59 * 60).0 + 12 * 3600 * 1000);
        assert_eq!(mute.record(&mika, after(3600 + 59 * 60)), Some(until));
    }

    #[test]
    fn a_ban_is_suggested_once_per_mute() {
        let mut mute = AutoMute::new();
        let mika = who(1);
        assert!(!mute.suggest(&mika, T), "not muted: nothing to suggest");
        mute.record(&mika, T);
        let until = mute.record(&mika, after(60)).unwrap();
        assert!(mute.suggest(&mika, after(61)));
        assert!(!mute.suggest(&mika, after(62)));
        assert!(!mute.suggest(&mika, after(3 * 3600)));
        // Muted again later: suggested again.
        assert!(!mute.suggest(&mika, until));
        mute.record(&mika, until);
        mute.record(&mika, Timestamp(until.0 + 60_000));
        assert!(mute.suggest(&mika, Timestamp(until.0 + 61_000)));
    }

    #[test]
    fn a_full_author_map_evicts_the_least_recently_seen() {
        let mut slow = SlowMode::new();
        // sam first, then 1023 others a second later.
        let sam = who(0);
        assert_eq!(slow.check_now(&sam, hash("hi"), T), Verdict::Pass);
        for n in 1..MAX_SLOW_AUTHORS {
            assert_eq!(slow.check_now(&who(n), hash("hi"), after(1)), Verdict::Pass);
        }
        assert_eq!(slow.len(), MAX_SLOW_AUTHORS);
        // A newcomer is taken at once: sam, seen least lately, goes.
        let yuki = who(MAX_SLOW_AUTHORS);
        assert_eq!(slow.check_now(&yuki, hash("hi"), after(2)), Verdict::Pass);
        assert_eq!(slow.len(), MAX_SLOW_AUTHORS);
        assert!(!slow.authors.contains_key(&sam));
        assert!(slow.authors.contains_key(&who(1)));
        // sam, back, starts over: the same text is no repeat any more, and
        // pushes out one of those seen at 1 s, never yuki.
        assert_eq!(slow.check_now(&sam, hash("hi"), after(3)), Verdict::Pass);
        assert_eq!(slow.len(), MAX_SLOW_AUTHORS);
        assert!(slow.authors.contains_key(&yuki));
        assert_eq!(slow.mute.len(), 0);
    }

    #[test]
    fn the_automatic_mutes_hold_1024_authors_at_most() {
        let mut mute = AutoMute::new();
        for n in 0..MAX_SLOW_AUTHORS {
            assert_eq!(mute.record(&who(n), T), None);
        }
        assert_eq!(mute.len(), MAX_SLOW_AUTHORS);
        // A new one pushes out the oldest that is not muted.
        mute.record(&who(0), after(60));
        assert!(mute.until(&who(0), after(61)).is_some());
        mute.record(&who(MAX_SLOW_AUTHORS), after(61));
        assert_eq!(mute.len(), MAX_SLOW_AUTHORS);
        assert!(mute.until(&who(0), after(62)).is_some(), "a mute is kept");
        // Every one muted: a new one is not counted, nobody is let out.
        let mut mute = AutoMute::new();
        for n in 0..MAX_SLOW_AUTHORS {
            mute.record(&who(n), T);
            assert!(mute.record(&who(n), after(60)).is_some());
        }
        assert_eq!(mute.record(&who(MAX_SLOW_AUTHORS), after(61)), None);
        assert_eq!(mute.record(&who(MAX_SLOW_AUTHORS), after(120)), None);
        assert_eq!(mute.len(), MAX_SLOW_AUTHORS);
        assert!((0..MAX_SLOW_AUTHORS).all(|n| mute.until(&who(n), after(121)).is_some()));
        // Once the mutes are over and the hour past, they are forgotten.
        let later = Timestamp(after(60).0 + 12 * 3600 * 1000);
        mute.record(&who(MAX_SLOW_AUTHORS), later);
        assert_eq!(mute.len(), 1);
    }

    #[test]
    fn the_own_app_holds_the_sixth_message() {
        let secs = Duration::from_secs;
        let mut out = Outgoing::new();
        for n in 0..SLOW_MODE_LIMIT {
            assert_eq!(out.hold(secs(n as u64)), None);
            out.sent(secs(n as u64));
        }
        // Five sent from 0 to 4 s: the sixth waits for the first to be 12 s
        // old, 10 s and a margin.
        assert_eq!(out.hold(secs(4)), Some(secs(8)));
        assert_eq!(out.hold(secs(11)), Some(secs(1)));
        assert_eq!(out.hold(secs(12)), None);
    }

    #[test]
    fn the_own_app_refuses_its_repeat_for_a_minute_and_a_margin() {
        let mut out = Outgoing::new();
        assert_eq!(out.plan(hash("tea"), T), Some(T));
        assert_eq!(out.plan(hash("tea"), after(61)), None);
        assert_eq!(out.plan(hash("coffee"), after(62)), Some(after(62)));
        assert_eq!(out.plan(hash("tea"), after(63)), Some(after(63)));
        assert_eq!(out.plan(hash("tea"), after(126)), Some(after(126)));
    }

    #[test]
    fn the_author_app_holds_a_text_repeated_after_another_within_a_minute() {
        let mut out = Outgoing::new();
        assert_eq!(out.plan(hash("ok"), T), Some(T));
        assert_eq!(out.plan(hash("yes"), after(1)), Some(after(1)));
        // The others would refuse it: kept, signed a minute before at most.
        assert_eq!(out.plan(hash("ok"), after(2)), None);
        assert_eq!(out.plan(hash("ok"), after(61)), None);
        // A minute and the margin after the first.
        assert_eq!(out.plan(hash("ok"), after(62)), Some(after(62)));
        assert_eq!(out.plan(hash("yes"), after(63)), Some(after(63)));
    }

    #[test]
    fn the_own_app_signs_a_held_message_when_it_may_go() {
        let mut out = Outgoing::new();
        for n in 0..SLOW_MODE_LIMIT {
            assert_eq!(out.plan(hash(&format!("cup {n}")), T), Some(T));
        }
        // The sixth, written at once, is signed when the first is 12 s old:
        // 10 s and a margin. Never before the one written ahead of it.
        assert_eq!(out.plan(hash("cup 5"), after(1)), Some(after(12)));
        assert_eq!(out.plan(hash("cup 6"), after(2)), Some(after(12)));
        // Five per 10 s, by the signed times the others count.
        let mut slow = SlowMode::new();
        let lina = who(1);
        let mut out = Outgoing::new();
        for n in 0..30 {
            let h = hash(&format!("tea {n}"));
            let now = ms_after(n * 300);
            let sent = out.plan(h, now).unwrap();
            assert!(sent >= now);
            assert_eq!(
                take(&mut slow, &lina, h, sent, sent),
                Verdict::Pass,
                "tea {n}"
            );
        }
    }

    #[test]
    fn the_own_app_compares_repeats_at_the_time_they_go() {
        let mut out = Outgoing::new();
        for n in 0..SLOW_MODE_LIMIT {
            out.plan(hash(&format!("cup {n}")), T);
        }
        // Written at once, held, signed and sent 12 s later.
        assert_eq!(out.plan(hash("tea"), T), Some(after(12)));
        // 63 s after it was written, 51 s after it went: the others would
        // refuse it.
        assert_eq!(out.plan(hash("tea"), after(63)), None);
        assert_eq!(out.plan(hash("tea"), after(75)), Some(after(75)));
    }

    #[test]
    fn a_relay_that_holds_messages_back_never_silences_their_author() {
        let mut slow = SlowMode::new();
        let sam = who(1);
        // sam writes every 3 s for an hour and a half; a relay holds each 30 s
        // of them, then lets them go together.
        let mut relayed = 0;
        for batch in 0..180u64 {
            let now = after(batch * 30 + 30);
            let mut here = 0;
            for n in 0..10u64 {
                let sent = after(batch * 30 + n * 3);
                let text = hash(&format!("tea {batch} {n}"));
                match take(&mut slow, &sam, text, sent, now) {
                    Verdict::Pass => here += 1,
                    Verdict::OverLimit => {}
                    other => panic!("{batch} {n}: {other:?}"),
                }
            }
            assert!(here <= SLOW_MODE_LIMIT, "relayed past the rate");
            relayed += here;
        }
        assert_eq!(relayed, 180 * SLOW_MODE_LIMIT);
        assert_eq!(slow.mute.len(), 0, "an overflow was counted");
        // Held longer than the clocks may differ: refused, never counted.
        for n in 0..40u64 {
            let sent = after(180 * 30 + n);
            let now = Timestamp(sent.0 + ms(RELAY_AGE) + 1);
            assert_eq!(
                take(&mut slow, &sam, hash(&format!("old {n}")), sent, now),
                Verdict::Stale
            );
        }
        assert_eq!(slow.mute.len(), 0);
    }

    #[test]
    fn an_author_is_relayed_five_per_10_s_whatever_it_signed() {
        let mut slow = SlowMode::new();
        let tao = who(1);
        // Dated 2 s apart, ahead or behind, all sent at once.
        let mut passed = 0;
        for n in 0..40u64 {
            let sent = after(200 + 2 * n);
            if take(&mut slow, &tao, hash(&format!("buy {n}")), sent, after(240)) == Verdict::Pass {
                passed += 1;
            }
        }
        assert_eq!(passed, SLOW_MODE_LIMIT);
        // Six signed within 10 s, newest first: over the signed rate, and
        // twice within the hour silences.
        let mut slow = SlowMode::new();
        for round in 0..2u64 {
            let now = after(round * 60);
            for n in 0..6u64 {
                let sent = Timestamp(now.0 - 1000 * n);
                let v = take(&mut slow, &tao, hash(&format!("{round} {n}")), sent, now);
                if round == 1 && n == 5 {
                    assert!(matches!(v, Verdict::Muted(_)), "{v:?}");
                }
            }
        }
        // Dated past the skew allowed: neither relayed nor counted.
        let far = Timestamp(after(600).0 + ms(MAX_FUTURE_SKEW) + 1);
        assert_eq!(
            take(&mut slow, &who(2), hash("hi"), far, after(600)),
            Verdict::Stale
        );
        assert_eq!(slow.len(), 1);
    }

    /// A message of `a` signed at `sent` and arriving `now`, kept if it may
    /// be.
    fn take(
        slow: &mut SlowMode,
        a: &PublicIdentity,
        h: [u8; 32],
        sent: Timestamp,
        now: Timestamp,
    ) -> Verdict {
        let verdict = slow.check(a, h, sent, now);
        if matches!(verdict, Verdict::Pass | Verdict::OverLimit) {
            slow.keep(a, h, sent, now);
        }
        verdict
    }

    #[test]
    fn a_relay_that_lets_messages_go_newest_first_never_silences_their_author() {
        let mut slow = SlowMode::new();
        let sam = who(1);
        // sam writes every 2 s, as fast as an honest app goes; a relay holds
        // each 30 s of them, then lets them go newest first, for two hours.
        for batch in 0..240u64 {
            let now = after(batch * 30 + 30);
            let mut relayed = 0;
            for n in (0..15u64).rev() {
                let sent = after(batch * 30 + n * 2);
                let text = hash(&format!("tea {batch} {n}"));
                match take(&mut slow, &sam, text, sent, now) {
                    Verdict::Pass => relayed += 1,
                    Verdict::OverLimit => {}
                    other => panic!("{batch} {n}: {other:?}"),
                }
            }
            assert_eq!(relayed, SLOW_MODE_LIMIT, "batch {batch}");
        }
        assert_eq!(slow.mute.len(), 0, "an overflow was counted");
    }

    #[test]
    fn the_same_text_signed_more_than_a_minute_apart_is_no_repeat_in_any_order() {
        let mut slow = SlowMode::new();
        let yuki = who(1);
        let now = after(62);
        assert_eq!(
            take(&mut slow, &yuki, hash("tea"), after(61), now),
            Verdict::Pass
        );
        assert_eq!(take(&mut slow, &yuki, hash("tea"), T, now), Verdict::Pass);
        // And the other way round.
        let orin = who(2);
        assert_eq!(take(&mut slow, &orin, hash("tea"), T, now), Verdict::Pass);
        assert_eq!(
            take(&mut slow, &orin, hash("tea"), after(61), now),
            Verdict::Pass
        );
    }

    #[test]
    fn the_same_text_signed_within_a_minute_is_a_repeat_in_any_order() {
        let mut slow = SlowMode::new();
        let (tao, mika) = (who(1), who(2));
        let now = after(62);
        assert_eq!(
            take(&mut slow, &tao, hash("buy"), after(59), now),
            Verdict::Pass
        );
        assert_eq!(take(&mut slow, &tao, hash("buy"), T, now), Verdict::Repeat);
        assert_eq!(take(&mut slow, &mika, hash("buy"), T, now), Verdict::Pass);
        assert_eq!(
            take(&mut slow, &mika, hash("buy"), after(59), now),
            Verdict::Repeat
        );
        // A repeat is not kept: the text kept is still the one to compare.
        assert_eq!(
            take(&mut slow, &mika, hash("buy"), after(61), now),
            Verdict::Pass
        );
    }

    #[test]
    fn a_client_signing_six_in_10_s_is_over_whatever_the_order() {
        let mut slow = SlowMode::new();
        let tao = who(1);
        // Six signed within 9 s, let go in a shuffled order, 3 s apart: the
        // rate of the arrivals is never reached.
        for (round, order) in [[3u64, 0, 5, 1, 4, 2], [5, 4, 3, 2, 1, 0]]
            .iter()
            .enumerate()
        {
            let start = round as u64 * 20 * 60;
            for (i, n) in order.iter().enumerate() {
                let sent = after(start + n * 9 / 5);
                let now = after(start + 10 + 3 * i as u64);
                let v = take(&mut slow, &tao, hash(&format!("{round} {n}")), sent, now);
                match (round, i) {
                    (0, 5) => assert_eq!(v, Verdict::OverLimit, "{round} {i}"),
                    (1, 5) => assert!(matches!(v, Verdict::Muted(_)), "{v:?}"),
                    _ => assert_eq!(v, Verdict::Pass, "{round} {i}"),
                }
            }
        }
        assert!(slow.muted(&tao, after(20 * 60 + 30)).is_some());
    }

    #[test]
    fn a_live_message_signed_too_long_ago_or_ahead_is_never_counted() {
        let mut slow = SlowMode::new();
        let sam = who(1);
        let now = after(600);
        let old = Timestamp(now.0 - ms(RELAY_AGE) - 1);
        let ahead = Timestamp(now.0 + ms(MAX_FUTURE_SKEW) + 1);
        for n in 0..20u64 {
            let text = hash(&format!("old {n}"));
            assert_ne!(take(&mut slow, &sam, text, old, now), Verdict::Pass);
            assert_ne!(take(&mut slow, &sam, text, ahead, now), Verdict::Pass);
        }
        assert_eq!(slow.mute.len(), 0);
        // Just within: taken.
        let edge = Timestamp(now.0 - ms(RELAY_AGE));
        assert_eq!(
            take(&mut slow, &sam, hash("edge"), edge, now),
            Verdict::Pass
        );
    }

    #[test]
    fn a_message_checked_but_not_kept_leaves_no_trace() {
        let mut slow = SlowMode::new();
        let sam = who(1);
        // Checked, then dropped for the bounds.
        assert_eq!(slow.check(&sam, hash("tea"), T, T), Verdict::Pass);
        assert_eq!(
            take(&mut slow, &sam, hash("tea"), after(1), after(1)),
            Verdict::Pass
        );
        // Kept, then not held after all.
        slow.unkeep(&sam, hash("tea"), after(1), after(1));
        assert_eq!(
            take(&mut slow, &sam, hash("tea"), after(2), after(2)),
            Verdict::Pass
        );
        assert_eq!(
            take(&mut slow, &sam, hash("tea"), after(3), after(3)),
            Verdict::Repeat
        );
    }

    #[test]
    fn the_hash_tells_a_text_from_an_action() {
        let text = text_hash(&Body::Text("waves".to_owned()));
        let action = text_hash(&Body::Action("waves".to_owned()));
        assert_ne!(text, action);
        assert_eq!(text, hash("waves"));
    }
}
