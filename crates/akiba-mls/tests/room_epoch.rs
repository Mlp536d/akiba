//! Commit window and ranking of a room (task 9): no I/O, a monotonic clock.

use std::time::Duration;

use akiba_mls::room_epoch::{
    Candidate, EpochError, IDLE_EPOCH, OwnKind, RENEWAL_ABANDON, ROOM_WINDOW, RoomAction,
    RoomEpochs, leave_delay, renew_after, renewal_due,
};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::Timestamp;
use akiba_proto::room::{OpRefusal, Rank, RoomName, RoomOp, RoomState};

const T: Timestamp = Timestamp(1_800_000_000_000);
const HOUR: u64 = 60 * 60 * 1000;

fn person(seed: u8) -> PublicIdentity {
    Identity::from_secret_bytes(&[seed; 32]).public()
}
fn kenji() -> PublicIdentity {
    person(1)
}
fn lina() -> PublicIdentity {
    person(2)
}
fn noor() -> PublicIdentity {
    person(3)
}
fn sam() -> PublicIdentity {
    person(4)
}
fn yuki() -> PublicIdentity {
    person(5)
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn candidate(author: PublicIdentity, rank: Rank, hash: u8) -> Candidate {
    Candidate {
        epoch: 7,
        hash: [hash; 32],
        author,
        rank,
        own: None,
    }
}

fn own(mut c: Candidate, kind: OwnKind) -> Candidate {
    c.own = Some(kind);
    c
}

fn merged(hash: [u8; 32]) -> Vec<RoomAction> {
    vec![
        RoomAction::Merge { hash },
        RoomAction::Ack { epoch: 7, hash },
    ]
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, first.clone());
            out.push(tail);
        }
    }
    out
}

/// Feeds the candidates one second apart, as seen by `me` (its own candidate,
/// if any, carries a kind), then ends the window.
fn settle(me: &PublicIdentity, order: &[Candidate]) -> Vec<RoomAction> {
    let mut epochs = RoomEpochs::new(7);
    for (i, c) in order.iter().enumerate() {
        let mut c = c.clone();
        if &c.author == me {
            c.own = Some(OwnKind::Change(Box::new(RoomOp::Kick(yuki()))));
        }
        assert_eq!(epochs.on_commit(c, secs(i as u64)), Ok(()));
    }
    let actions = epochs.on_tick(ROOM_WINDOW);
    assert_eq!(epochs.epoch(), 8, "the window settled the epoch");
    actions
}

fn winner(actions: &[RoomAction]) -> [u8; 32] {
    match actions.first() {
        Some(RoomAction::Merge { hash }) => *hash,
        other => panic!("expected a merge first, got {other:?}"),
    }
}

#[test]
fn owner_then_oldest_moderator_then_smallest_hash() {
    let five = [kenji(), lina(), noor(), sam(), yuki()];
    let cases = [
        // The owner wins over moderators, even with a larger hash.
        (
            vec![
                candidate(noor(), Rank::Moderator(1), 1),
                candidate(kenji(), Rank::Owner, 9),
                candidate(lina(), Rank::Moderator(0), 2),
            ],
            [9; 32],
        ),
        // The moderator appointed first wins over a later one and a member.
        (
            vec![
                candidate(noor(), Rank::Moderator(1), 1),
                candidate(sam(), Rank::Member, 0),
                candidate(lina(), Rank::Moderator(0), 8),
            ],
            [8; 32],
        ),
        // Between plain members, the smallest hash.
        (
            vec![
                candidate(sam(), Rank::Member, 5),
                candidate(yuki(), Rank::Member, 3),
                candidate(kenji(), Rank::Member, 4),
            ],
            [3; 32],
        ),
    ];
    for (commits, expected) in cases {
        for me in &five {
            for order in permutations(&commits) {
                let actions = settle(me, &order);
                assert_eq!(winner(&actions), expected);
            }
        }
    }
}

#[test]
fn every_member_keeps_the_same_commit_whatever_the_order() {
    let commits = vec![
        candidate(sam(), Rank::Member, 0x10),
        candidate(yuki(), Rank::Member, 0x0F),
        candidate(noor(), Rank::Moderator(1), 0xF0),
        candidate(lina(), Rank::Moderator(0), 0xEE),
    ];
    let mut seen = Vec::new();
    for me in [kenji(), lina(), noor(), sam(), yuki()] {
        for order in permutations(&commits) {
            seen.push(winner(&settle(&me, &order)));
        }
    }
    assert!(
        seen.iter().all(|h| *h == [0xEE; 32]),
        "one commit everywhere"
    );
}

#[test]
fn the_loser_retries_and_drops_what_is_no_longer_valid() {
    let name = RoomName::parse("#den").unwrap();
    let mut state = RoomState::create(name, kenji(), T);
    for who in [lina(), noor(), sam()] {
        let op = RoomOp::Add {
            who,
            at: T,
            by_phrase: false,
        };
        state = state.apply(kenji(), &op).unwrap();
    }
    for who in [lina(), noor()] {
        state = state.apply(kenji(), &RoomOp::Op(who)).unwrap();
    }
    let kick = RoomOp::Kick(sam());
    let by_lina = candidate(lina(), state.authority().rank(&lina()), 0xAA);
    let by_noor = candidate(noor(), state.authority().rank(&noor()), 0x01);

    // lina, appointed first, wins at lina's...
    let mut at_lina = RoomEpochs::new(7);
    let lina_kick = OwnKind::Change(Box::new(kick.clone()));
    at_lina
        .on_commit(own(by_lina.clone(), lina_kick), secs(0))
        .unwrap();
    at_lina.on_commit(by_noor.clone(), secs(2)).unwrap();
    assert_eq!(at_lina.on_tick(ROOM_WINDOW), merged([0xAA; 32]));

    // ...and at noor's, who is told to try again.
    let mut at_noor = RoomEpochs::new(7);
    let noor_kick = OwnKind::Change(Box::new(kick.clone()));
    at_noor.on_commit(own(by_noor, noor_kick), secs(0)).unwrap();
    at_noor.on_commit(by_lina, secs(1)).unwrap();
    let mut expected = merged([0xAA; 32]);
    expected.push(RoomAction::Retry(OwnKind::Change(Box::new(kick.clone()))));
    assert_eq!(at_noor.on_tick(ROOM_WINDOW), expected);

    // The retry no longer applies: sam is already out.
    let after = state.apply(lina(), &kick).unwrap();
    assert_eq!(after.apply(noor(), &kick), Err(OpRefusal::NotAMember));
}

#[test]
fn a_lone_change_is_merged_after_the_window() {
    let mut epochs = RoomEpochs::new(7);
    let change = OwnKind::Change(Box::new(RoomOp::Kick(sam())));
    let c = own(candidate(kenji(), Rank::Owner, 4), change);
    epochs.on_commit(c, secs(3)).unwrap();
    assert_eq!(epochs.on_tick(secs(12)), vec![], "window still open");
    assert_eq!(epochs.epoch(), 7);
    assert_eq!(epochs.on_tick(secs(13)), merged([4; 32]), "no ack needed");
    assert_eq!(epochs.epoch(), 8);
    assert_eq!(epochs.on_tick(secs(100)), vec![], "nothing left");
}

#[test]
fn a_lone_renewal_waits_for_an_ack_and_is_dropped_after_60s() {
    let renewal = || own(candidate(sam(), Rank::Member, 6), OwnKind::Renewal);

    // Acked: merged on the next tick after the window.
    let mut epochs = RoomEpochs::new(7);
    epochs.on_commit(renewal(), secs(0)).unwrap();
    assert_eq!(epochs.on_tick(ROOM_WINDOW), vec![], "waits for an ack");
    epochs.on_ack(lina(), 6, [6; 32]);
    epochs.on_ack(lina(), 7, [5; 32]);
    assert_eq!(epochs.on_tick(secs(20)), vec![], "acks of something else");
    epochs.on_ack(lina(), 7, [6; 32]);
    assert_eq!(epochs.on_tick(secs(21)), merged([6; 32]));
    assert_eq!(epochs.epoch(), 8);

    // An ack seen before the window ends counts too.
    let mut epochs = RoomEpochs::new(7);
    epochs.on_commit(renewal(), secs(0)).unwrap();
    epochs.on_ack(noor(), 7, [6; 32]);
    assert_eq!(epochs.on_tick(ROOM_WINDOW), merged([6; 32]));

    // Nobody acks: dropped at 60 s, the epoch stays.
    let mut epochs = RoomEpochs::new(7);
    epochs.on_commit(renewal(), secs(5)).unwrap();
    let just_before = secs(5) + RENEWAL_ABANDON - Duration::from_millis(1);
    assert_eq!(epochs.on_tick(just_before), vec![]);
    let at = secs(5) + RENEWAL_ABANDON;
    assert_eq!(epochs.on_tick(at), vec![RoomAction::ClearOwn]);
    assert_eq!(epochs.epoch(), 7);
    assert_eq!(epochs.on_tick(secs(200)), vec![], "said once");

    // The same epoch takes a new commit afterwards.
    let later = candidate(yuki(), Rank::Member, 9);
    epochs.on_commit(later, secs(300)).unwrap();
    assert_eq!(epochs.on_tick(secs(310)), merged([9; 32]));
}

#[test]
fn a_second_commit_of_the_same_author_is_ignored() {
    let mut epochs = RoomEpochs::new(7);
    epochs
        .on_commit(candidate(sam(), Rank::Member, 0x30), secs(0))
        .unwrap();
    epochs
        .on_commit(candidate(yuki(), Rank::Member, 0x20), secs(1))
        .unwrap();
    // sam's second commit would win if it counted.
    epochs
        .on_commit(candidate(sam(), Rank::Member, 0x01), secs(2))
        .unwrap();
    // The same commit seen twice changes nothing either.
    epochs
        .on_commit(candidate(yuki(), Rank::Member, 0x20), secs(3))
        .unwrap();
    let mut late = candidate(noor(), Rank::Moderator(0), 0x02);
    late.epoch = 8;
    assert_eq!(
        epochs.on_commit(late.clone(), secs(4)),
        Err(EpochError::WrongEpoch)
    );
    late.epoch = 6;
    assert_eq!(epochs.on_commit(late, secs(4)), Err(EpochError::WrongEpoch));
    assert_eq!(epochs.on_tick(ROOM_WINDOW), merged([0x20; 32]));
}

#[test]
fn renewals_are_spread_and_never_later_than_planned() {
    assert_eq!(renew_after(1), Duration::from_secs(6 * 3600));
    assert_eq!(renew_after(4), Duration::from_secs(6 * 3600));
    assert_eq!(renew_after(100), Duration::from_secs(25 * 3600));
    assert_eq!(IDLE_EPOCH, Duration::from_secs(6 * 3600));

    let people: Vec<PublicIdentity> = (1..=60).map(person).collect();
    for (members, low, high) in [(4, 6, 7), (100, 25, 26)] {
        let at = |h: u64, extra: u64| Timestamp(T.0 + h * HOUR + extra);
        let mut due_halfway = 0;
        for me in &people {
            assert!(!renewal_due(me, members, T, at(low, 0).prev()));
            assert!(renewal_due(me, members, T, at(high, 0)), "never later");
            if renewal_due(me, members, T, at(low, HOUR / 2)) {
                due_halfway += 1;
            }
            // A clock set back renews rather than wait.
            assert!(renewal_due(me, members, T, Timestamp(T.0 - 1)));
        }
        assert!(
            (10..=50).contains(&due_halfway),
            "spread over the hour: {due_halfway} of 60 due halfway"
        );
    }
}

trait Prev {
    fn prev(self) -> Timestamp;
}

impl Prev for Timestamp {
    fn prev(self) -> Timestamp {
        Timestamp(self.0 - 1)
    }
}

#[test]
fn only_one_online_member_commits_a_departure() {
    // yuki leaves; lina, noor, sam and kenji are online and linked together.
    let online = [kenji(), lina(), noor(), sam()];
    let mut delays = Vec::new();
    for me in &online {
        let others: Vec<PublicIdentity> = online.iter().filter(|o| *o != me).copied().collect();
        let delay = leave_delay(me, &others);
        // A list that names me too gives the same answer.
        assert_eq!(leave_delay(me, &online), delay);
        delays.push(delay);
    }
    delays.sort();
    assert_eq!(delays, vec![secs(0), secs(10), secs(20), secs(30)]);
}
