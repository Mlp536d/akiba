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
//! The rate and the repeats are counted on the time the author signed, kept
//! from going back for each author: a relay that holds messages back and lets
//! them go together cannot make an author look hasty. What arrives here is
//! relayed at five per 10 s per author at most besides, but only the signed
//! times count toward a silence: a stalling relay costs relays, never a
//! silence. A message signed more than [`RELAY_AGE`] ago, or dated ahead, is
//! kept, neither relayed nor counted.
//!
//! Every map is bounded by [`MAX_SLOW_AUTHORS`] authors: more authors than
//! that, and the new ones are neither relayed nor counted.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::time::Duration;

use akiba_messages::ephemeral::MAX_FUTURE_SKEW;
use akiba_proto::identity::PublicIdentity;
use akiba_proto::message::{Body, Timestamp};
use sha2::{Digest, Sha256};

use crate::mesh::MAX_PUBLIC_AUTHORS;
use crate::session::{RATE_PERIOD, Rate};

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
/// A message signed longer ago than that is kept, neither relayed nor
/// counted: the clocks of two nodes may differ by as much
/// ([`MAX_FUTURE_SKEW`]), a shorter age would stop honest relays.
pub const RELAY_AGE: Duration = MAX_FUTURE_SKEW;
/// The warning shown to an author at the limit.
pub const SLOW_DOWN: &str = "Slow down: you'll be muted for 12 h if this continues";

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

fn clock(at: Timestamp) -> Duration {
    Duration::from_millis(at.0)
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
    /// The author's previous text within a minute: refused.
    Repeat,
    /// Over five per 10 s: kept, not relayed.
    OverLimit,
    /// Signed more than [`RELAY_AGE`] ago, or dated ahead: kept, neither
    /// relayed nor counted.
    Late,
    /// The author is silenced here until then: refused.
    Muted(Timestamp),
}

struct Author {
    /// Signed times, toward a silence.
    signed: Rate,
    /// Arrival times, for relays only.
    arrived: Rate,
    /// The latest signed time counted: never goes back.
    clock: Timestamp,
    /// The previous text, at its signed time.
    last: Option<([u8; 32], Timestamp)>,
}

impl Author {
    fn stale(&mut self, now: Timestamp) -> bool {
        self.signed.count(clock(now)) == 0
            && self.arrived.count(clock(now)) == 0
            && self
                .last
                .is_none_or(|(_, at)| since(now, at) >= REPEAT_WINDOW)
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

    /// The verdict on a message of `author` signed at `sent` and arriving
    /// `now`, counted.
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
        if sent.0 > now.0.saturating_add(ms(MAX_FUTURE_SKEW)) || since(now, sent) >= RELAY_AGE {
            return Verdict::Late;
        }
        if !self.authors.contains_key(author) && self.authors.len() >= MAX_SLOW_AUTHORS {
            self.authors.retain(|_, a| !a.stale(now));
            if self.authors.len() >= MAX_SLOW_AUTHORS {
                // Too many others lately: not relayed, and never silenced for
                // what others did.
                return Verdict::OverLimit;
            }
        }
        let entry = self.authors.entry(*author).or_insert_with(|| Author {
            signed: Rate::default(),
            arrived: Rate::default(),
            clock: Timestamp(0),
            last: None,
        });
        // Back-dated after a later one: counted at that later one.
        let at = sent.max(entry.clock);
        entry.clock = at;
        if let Some((hash, then)) = &mut entry.last
            && *hash == text_hash
            && since(at, *then) < REPEAT_WINDOW
        {
            *then = at;
            return Verdict::Repeat;
        }
        entry.last = Some((text_hash, at));
        if !entry
            .signed
            .hit_over(clock(at), SLOW_MODE_LIMIT, RATE_PERIOD)
        {
            return match self.mute.record(author, now) {
                Some(until) => Verdict::Muted(until),
                None => Verdict::OverLimit,
            };
        }
        // Held back by a relay, then let go together: not relayed past the
        // rate, never counted toward a silence.
        if !entry
            .arrived
            .hit_over(clock(now), SLOW_MODE_LIMIT, RATE_PERIOD)
        {
            return Verdict::OverLimit;
        }
        Verdict::Pass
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
    /// The previous text, at its signed time.
    last: Option<([u8; 32], Timestamp)>,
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
    /// take; `None` if they would refuse it as a repeat of the previous text,
    /// compared at the times both are signed. Planned, unless a repeat.
    pub fn plan(&mut self, text_hash: [u8; 32], now: Timestamp) -> Option<Timestamp> {
        let mut at = now.max(self.planned.back().copied().unwrap_or(now));
        if self.planned.len() >= SLOW_MODE_LIMIT
            && let Some(front) = self.planned.front()
        {
            at = at.max(plus(*front, RATE_PERIOD + OWN_MARGIN));
        }
        if let Some((hash, then)) = self.last
            && hash == text_hash
            && since(at, then) < REPEAT_WINDOW + OWN_MARGIN
        {
            return None;
        }
        self.planned.push_back(at);
        while self.planned.len() > SLOW_MODE_LIMIT {
            self.planned.pop_front();
        }
        self.last = Some((text_hash, at));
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
        /// [`SlowMode::check`], for a message signed as it arrives.
        fn check_now(&mut self, a: &PublicIdentity, h: [u8; 32], now: Timestamp) -> Verdict {
            self.check(a, h, now, now)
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
    fn the_slow_mode_counts_1024_authors_at_most() {
        let mut slow = SlowMode::new();
        for n in 0..MAX_SLOW_AUTHORS {
            assert_eq!(slow.check_now(&who(n), hash("hi"), T), Verdict::Pass);
        }
        assert_eq!(slow.len(), MAX_SLOW_AUTHORS);
        // One more, while all the others wrote lately: not relayed, and not
        // counted toward a mute either.
        let late = who(MAX_SLOW_AUTHORS);
        for _ in 0..20 {
            assert_eq!(
                slow.check_now(&late, hash("hi"), after(1)),
                Verdict::OverLimit
            );
        }
        assert_eq!(slow.len(), MAX_SLOW_AUTHORS);
        assert_eq!(slow.mute.len(), 0);
        // A minute later, the others are forgotten: room again.
        assert_eq!(slow.check_now(&late, hash("hi"), after(61)), Verdict::Pass);
        assert!(slow.len() <= MAX_SLOW_AUTHORS);
        assert_eq!(slow.len(), 1);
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
            assert_eq!(slow.check(&lina, h, sent, sent), Verdict::Pass, "tea {n}");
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
                match slow.check(&sam, text, sent, now) {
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
        // Held longer than the clocks may differ: kept, not relayed, never
        // counted.
        for n in 0..40u64 {
            let sent = after(180 * 30 + n);
            let now = Timestamp(sent.0 + ms(RELAY_AGE));
            assert_eq!(
                slow.check(&sam, hash(&format!("old {n}")), sent, now),
                Verdict::Late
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
            if slow.check(&tao, hash(&format!("buy {n}")), sent, after(240)) == Verdict::Pass {
                passed += 1;
            }
        }
        assert_eq!(passed, SLOW_MODE_LIMIT);
        // Dated before the last: counted at the last, so a burst still
        // overflows the signed rate, and twice within the hour silences.
        let mut slow = SlowMode::new();
        for round in 0..2u64 {
            let now = after(round * 60);
            for n in 0..6u64 {
                let sent = Timestamp(now.0 - 1000 * n);
                let v = slow.check(&tao, hash(&format!("{round} {n}")), sent, now);
                if round == 1 && n == 5 {
                    assert!(matches!(v, Verdict::Muted(_)), "{v:?}");
                }
            }
        }
        // Dated past the skew allowed: neither relayed nor counted.
        let far = Timestamp(after(600).0 + ms(MAX_FUTURE_SKEW) + 1);
        assert_eq!(
            slow.check(&who(2), hash("hi"), far, after(600)),
            Verdict::Late
        );
        assert_eq!(slow.len(), 1);
    }

    #[test]
    fn the_hash_tells_a_text_from_an_action() {
        let text = text_hash(&Body::Text("waves".to_owned()));
        let action = text_hash(&Body::Action("waves".to_owned()));
        assert_ne!(text, action);
        assert_eq!(text, hash("waves"));
    }
}
