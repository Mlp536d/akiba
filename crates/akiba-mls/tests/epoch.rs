use std::time::Duration;

use akiba_mls::checks::DmPair;
use akiba_mls::dm::{DmGroup, Opened};
use akiba_mls::epoch::{
    ABANDON_AFTER, COLLECTION_WINDOW, EpochAction, EpochCoordinator, EpochError, RENEW_AFTER,
    SyncState, renewal_due,
};
use akiba_proto::identity::{Identity, PublicIdentity};
use akiba_proto::message::Timestamp;

use EpochAction::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Two identities, the first with the smaller key.
fn ordered() -> (PublicIdentity, PublicIdentity) {
    let (a, b) = (Identity::generate().public(), Identity::generate().public());
    if a.to_bytes() < b.to_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

/// kenji's and lina's coordinators; kenji has the smaller identity key.
fn coordinators() -> (EpochCoordinator, EpochCoordinator) {
    let (kenji, lina) = ordered();
    (
        EpochCoordinator::new(DmPair {
            me: kenji,
            peer: lina,
        }),
        EpochCoordinator::new(DmPair {
            me: lina,
            peer: kenji,
        }),
    )
}

fn sync(epoch: u64, last: Option<u8>, pending: Option<u8>) -> SyncState {
    SyncState {
        group: [0; 32],
        epoch,
        last_hash: last.map(|b| [b; 32]),
        pending: pending.map(|b| [b; 32]),
    }
}

fn initiators(a: &[EpochAction], b: &[EpochAction]) -> (bool, bool) {
    let initiator = |actions: &[EpochAction]| match actions {
        [Recreate { initiator }] => *initiator,
        other => panic!("expected a recreation, got {other:?}"),
    };
    (initiator(a), initiator(b))
}

#[test]
fn constants_match_the_plan() {
    assert_eq!(COLLECTION_WINDOW, Duration::from_secs(5));
    assert_eq!(ABANDON_AFTER, Duration::from_secs(60));
    assert_eq!(RENEW_AFTER, Duration::from_secs(6 * 3600));
}

#[test]
fn simultaneous_commits_resolve_identically_whatever_the_order() {
    for own_first in [true, false] {
        for (k_hash, l_hash) in [([9u8; 32], [3u8; 32]), ([3u8; 32], [9u8; 32])] {
            let (mut kenji, mut lina) = coordinators();
            if own_first {
                kenji.on_own_commit(4, k_hash, ms(0));
                kenji.on_peer_commit(4, l_hash, ms(800)).unwrap();
                lina.on_own_commit(4, l_hash, ms(100));
                lina.on_peer_commit(4, k_hash, ms(300)).unwrap();
            } else {
                kenji.on_peer_commit(4, l_hash, ms(0)).unwrap();
                kenji.on_own_commit(4, k_hash, ms(800));
                lina.on_peer_commit(4, k_hash, ms(100)).unwrap();
                lina.on_own_commit(4, l_hash, ms(300));
            }
            let winner = k_hash.min(l_hash);
            let k_actions = kenji.on_tick(ms(5_000));
            let l_actions = lina.on_tick(ms(5_100));
            let (k_wins, l_wins) = (winner == k_hash, winner == l_hash);
            for (actions, wins) in [(&k_actions, k_wins), (&l_actions, l_wins)] {
                let expected = if wins {
                    vec![
                        MergeOwn,
                        SendAck {
                            epoch: 4,
                            hash: winner,
                        },
                    ]
                } else {
                    vec![
                        MergePeer { hash: winner },
                        SendAck {
                            epoch: 4,
                            hash: winner,
                        },
                        RetryRenewal,
                    ]
                };
                assert_eq!(*actions, expected, "own_first = {own_first}");
            }
            assert!(kenji.on_tick(ms(9_000)).is_empty());
            assert!(lina.on_tick(ms(9_000)).is_empty());
        }
    }
}

#[test]
fn nothing_is_merged_before_the_window() {
    let (mut kenji, mut lina) = coordinators();
    kenji.on_own_commit(4, [9; 32], ms(1_000));
    kenji.on_peer_commit(4, [3; 32], ms(2_000)).unwrap();
    assert!(kenji.on_tick(ms(5_999)).is_empty());
    assert!(!kenji.on_tick(ms(6_000)).is_empty());

    lina.on_peer_commit(4, [3; 32], ms(0)).unwrap();
    assert!(lina.on_tick(ms(4_999)).is_empty());
    assert_eq!(lina.on_tick(ms(5_000)).len(), 2);
}

#[test]
fn single_commit_is_merged_after_the_window_and_acked() {
    let (mut kenji, mut lina) = coordinators();
    let hash = [7u8; 32];
    // lina receives kenji's commit: merged at the end of her window, then acked.
    lina.on_peer_commit(4, hash, ms(200)).unwrap();
    assert!(lina.on_tick(ms(5_199)).is_empty());
    assert_eq!(
        lina.on_tick(ms(5_200)),
        vec![MergePeer { hash }, SendAck { epoch: 4, hash }]
    );
    assert!(lina.on_tick(ms(6_000)).is_empty());

    // kenji waits for lina's ack, even past his own window.
    kenji.on_own_commit(4, hash, ms(0));
    assert!(kenji.on_tick(ms(5_000)).is_empty());
    kenji.on_peer_ack(4, [8; 32]); // not his commit
    kenji.on_peer_ack(3, hash); // not this epoch
    assert!(kenji.on_tick(ms(5_100)).is_empty());
    kenji.on_peer_ack(4, hash);
    assert_eq!(
        kenji.on_tick(ms(5_300)),
        vec![MergeOwn, SendAck { epoch: 4, hash }]
    );
    assert!(kenji.on_tick(ms(70_000)).is_empty());

    // An ack that arrives inside the window still waits for its end.
    let (mut kenji, _) = coordinators();
    kenji.on_own_commit(4, hash, ms(0));
    kenji.on_peer_ack(4, hash);
    assert!(kenji.on_tick(ms(4_999)).is_empty());
    assert_eq!(
        kenji.on_tick(ms(5_000)),
        vec![MergeOwn, SendAck { epoch: 4, hash }]
    );
}

#[test]
fn lost_ack_is_recovered_by_sync() {
    let (mut kenji, mut lina) = coordinators();
    assert_eq!(
        kenji.on_peer_sync(sync(4, Some(1), Some(2)), sync(5, Some(2), None)),
        vec![MergeOwn]
    );
    assert!(
        lina.on_peer_sync(sync(5, Some(2), None), sync(4, Some(1), Some(2)))
            .is_empty()
    );

    // The same with real groups: lina merged kenji's commit, her ack was lost.
    let kenji_id = Identity::generate();
    let lina_id = Identity::generate();
    let (pending, key_package) = DmGroup::start_join(&lina_id).unwrap();
    let (mut kenji_group, welcome) = DmGroup::create(&kenji_id, &key_package, None).unwrap();
    let mut lina_group = pending
        .finish(&lina_id, &welcome, kenji_id.public())
        .unwrap();
    let mut kenji = EpochCoordinator::new(DmPair {
        me: kenji_id.public(),
        peer: lina_id.public(),
    });
    let lina = EpochCoordinator::new(DmPair {
        me: lina_id.public(),
        peer: kenji_id.public(),
    });
    let own = kenji_group.self_update(&kenji_id).unwrap();
    let Opened::Commit(incoming) = lina_group.open(&own.bytes).unwrap() else {
        panic!("expected a commit");
    };
    lina_group.merge_incoming(incoming).unwrap();
    let mine = kenji.local_sync(&kenji_group);
    let theirs = lina.local_sync(&lina_group);
    assert_eq!(
        mine,
        SyncState {
            group: kenji_group.group_id(),
            epoch: own.epoch,
            last_hash: None,
            pending: Some(own.hash),
        }
    );
    assert_eq!(
        theirs,
        SyncState {
            group: kenji_group.group_id(),
            epoch: own.epoch + 1,
            last_hash: Some(own.hash),
            pending: None,
        }
    );
    assert_eq!(kenji.on_peer_sync(mine, theirs), vec![MergeOwn]);
    kenji_group.merge_own().unwrap();
    assert_eq!(kenji.local_sync(&kenji_group), theirs);
}

#[test]
fn peer_that_never_received_the_commit_clears_and_retries() {
    let (mut kenji, mut lina) = coordinators();
    assert_eq!(
        kenji.on_peer_sync(sync(4, Some(1), Some(2)), sync(4, Some(1), None)),
        vec![ClearOwn, RetryRenewal]
    );
    assert!(
        lina.on_peer_sync(sync(4, Some(1), None), sync(4, Some(1), Some(2)))
            .is_empty()
    );
    assert!(
        lina.on_peer_sync(sync(4, None, None), sync(4, None, None))
            .is_empty()
    );
}

#[test]
fn both_pending_after_reconnect_retry_on_one_side_only() {
    // kenji has the smaller identity key: only he retries.
    let (mut kenji, mut lina) = coordinators();
    assert_eq!(
        kenji.on_peer_sync(sync(4, Some(1), Some(2)), sync(4, Some(1), Some(3))),
        vec![ClearOwn, RetryRenewal]
    );
    assert_eq!(
        lina.on_peer_sync(sync(4, Some(1), Some(3)), sync(4, Some(1), Some(2))),
        vec![ClearOwn]
    );
}

#[test]
fn diverged_branches_recreate_with_exactly_one_initiator() {
    let cases = [
        // Same epoch, different last commits.
        (sync(4, Some(1), None), sync(4, Some(2), None)),
        (sync(4, None, None), sync(4, Some(2), Some(5))),
        // More than one epoch apart.
        (sync(4, Some(1), None), sync(6, Some(2), None)),
        (sync(4, Some(1), Some(3)), sync(9, Some(3), None)),
        // One epoch apart, but not on the pending commit.
        (sync(4, Some(1), Some(3)), sync(5, Some(4), None)),
        (sync(4, Some(1), None), sync(5, Some(4), None)),
    ];
    for (k_state, l_state) in cases {
        let (mut kenji, mut lina) = coordinators();
        let k_actions = kenji.on_peer_sync(k_state, l_state);
        let l_actions = lina.on_peer_sync(l_state, k_state);
        assert_eq!(
            initiators(&k_actions, &l_actions),
            (true, false),
            "{k_state:?} / {l_state:?}"
        );
    }
}

#[test]
fn own_commit_without_answer_closes_the_session_after_60s() {
    let (mut kenji, _) = coordinators();
    kenji.on_own_commit(4, [7; 32], ms(1_000));
    for t in [5_000, 6_000, 30_000, 60_999] {
        assert!(kenji.on_tick(ms(t)).is_empty(), "t = {t}");
    }
    assert_eq!(kenji.on_tick(ms(61_000)), vec![CloseSession]);
    assert!(kenji.on_tick(ms(62_000)).is_empty());

    // An ack or a commit of the peer in time: no closing.
    let (mut kenji, _) = coordinators();
    kenji.on_own_commit(4, [7; 32], ms(0));
    kenji.on_peer_ack(4, [7; 32]);
    assert!(!kenji.on_tick(ms(60_000)).contains(&CloseSession));
    let (mut kenji, _) = coordinators();
    kenji.on_own_commit(4, [7; 32], ms(0));
    kenji.on_peer_commit(4, [9; 32], ms(30_000)).unwrap();
    assert_eq!(
        kenji.on_tick(ms(60_000)),
        vec![
            MergeOwn,
            SendAck {
                epoch: 4,
                hash: [7; 32]
            }
        ]
    );
}

#[test]
fn late_copy_of_losing_commit_is_ignored() {
    let (mut kenji, _) = coordinators();
    kenji.on_own_commit(4, [9; 32], ms(0));
    kenji.on_peer_commit(4, [3; 32], ms(100)).unwrap();
    assert_eq!(kenji.on_tick(ms(5_000)).len(), 3);
    // The same commit again, and an older one: refused, nothing to do.
    assert_eq!(
        kenji.on_peer_commit(4, [3; 32], ms(6_000)),
        Err(EpochError::WrongEpoch)
    );
    assert_eq!(
        kenji.on_peer_commit(3, [1; 32], ms(6_000)),
        Err(EpochError::WrongEpoch)
    );
    assert!(kenji.on_tick(ms(20_000)).is_empty());
    // The next epoch goes on as usual.
    kenji.on_peer_commit(5, [4; 32], ms(21_000)).unwrap();
    assert_eq!(
        kenji.on_tick(ms(26_000)),
        vec![
            MergePeer { hash: [4; 32] },
            SendAck {
                epoch: 5,
                hash: [4; 32]
            }
        ]
    );
}

#[test]
fn renewal_is_due_after_6h() {
    let six_hours = 6 * 3600 * 1000;
    let start = Timestamp(1_800_000_000_000);
    let at = |offset: u64| Timestamp(start.0 + offset);
    assert!(!renewal_due(start, start));
    assert!(!renewal_due(start, at(six_hours - 1)));
    assert!(renewal_due(start, at(six_hours)));
    assert!(renewal_due(start, at(10 * six_hours)));
    // A clock set back: renew rather than wait for it to catch up.
    assert!(renewal_due(start, Timestamp(start.0 - 1)));
}

#[test]
fn different_groups_are_recreated_even_with_equal_epochs() {
    // A recreation left half-done: both sides hold a fresh, but different, group.
    let mine = sync(1, None, None);
    let theirs = SyncState {
        group: [1; 32],
        ..sync(1, None, None)
    };
    let (mut kenji, mut lina) = coordinators();
    assert_eq!(
        initiators(
            &kenji.on_peer_sync(mine, theirs),
            &lina.on_peer_sync(theirs, mine)
        ),
        (true, false)
    );
    // Not even when the hashes would allow a merge.
    let mine = sync(1, None, Some(2));
    let theirs = SyncState {
        group: [1; 32],
        ..sync(2, Some(2), None)
    };
    assert_eq!(
        kenji.on_peer_sync(mine, theirs),
        vec![Recreate { initiator: true }]
    );
}

#[test]
fn side_ahead_retries_its_own_pending_commit() {
    // lina merged kenji's commit, then renewed; kenji has yet to merge his.
    let (mut kenji, mut lina) = coordinators();
    let (k, l) = (sync(4, Some(1), Some(2)), sync(5, Some(2), Some(3)));
    assert_eq!(kenji.on_peer_sync(k, l), vec![MergeOwn]);
    assert_eq!(lina.on_peer_sync(l, k), vec![ClearOwn, RetryRenewal]);
}
