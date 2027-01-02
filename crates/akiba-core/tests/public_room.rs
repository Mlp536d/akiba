//! The state of a public room: a chain of signed operations, the same on every
//! node whatever the order they arrive in (plan 5, decision 17).

use std::path::Path;
use std::time::Duration;

use akiba_core::directory::Entry;
use akiba_core::events::{Command, Event, PastedAddress, PublicRoomView, Target, UserError};
use akiba_core::framing::{read_frame, write_frame};
use akiba_core::public_link::{PublicClientAuth, PublicLink};
use akiba_core::public_room::{
    Applied, Arrival, Dropped, Held, Invalid, MAX_AUTHOR_EPHEMERALS, MAX_PUBLIC_OPS,
    MAX_ROOM_EPHEMERALS, ProfileWorks, PublicChain, PublicLive, Taken, public_staff,
};
use akiba_core::rooms::{PublicRoomBook, RoomError, RoomKind};
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::Clock;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{Listing, ListingId, ListingKind, SignedListing};
use akiba_proto::message::{Body, MessageMode, RoomId, SignedMessage, Timestamp};
use akiba_proto::pow::{ProfileWork, Work};
use akiba_proto::presence::{Attendance, SignedAttendance};
use akiba_proto::public::{
    MAX_PUBLIC_BATCH, OnionKey, PublicBody, PublicMessage, PublicMessageError, PublicOp,
    SignedPublicOp, XWING_PUBLIC_LEN, XWingPublic,
};
use akiba_proto::room::{OpRefusal, RoomName, RoomOp, RoomState, Topic, mute_until};
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_store::store::EncryptedStore;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{IsolationToken, OnionAddress, Transport};
use tempfile::TempDir;
use tokio::io::DuplexStream;
use tokio::time::{Instant, timeout};

const T: Timestamp = Timestamp(1_800_000_000_000);
const MINUTE: u64 = 60_000;
const SALT: [u8; 32] = [7; 32];

fn person(seed: u8) -> Identity {
    Identity::from_secret_bytes(&[seed; 32])
}
fn kenji() -> Identity {
    person(1)
}
fn lina() -> Identity {
    person(2)
}
fn noor() -> Identity {
    person(3)
}
fn sam() -> Identity {
    person(4)
}
fn yuki() -> Identity {
    person(5)
}
fn mika() -> Identity {
    person(8)
}
fn tao() -> Identity {
    person(9)
}

fn room() -> ListingId {
    ListingId::derive(&kenji().public(), &SALT)
}

fn genesis() -> RoomState {
    RoomState::public(RoomName::parse("tea-house").unwrap(), kenji().public())
}

fn chain() -> PublicChain {
    PublicChain::new(room(), genesis()).unwrap()
}

fn topic(text: &str) -> RoomOp {
    RoomOp::Topic(Topic::parse(text).unwrap())
}

fn ban(who: &Identity, name: &str) -> RoomOp {
    RoomOp::Ban {
        who: who.public(),
        nick: Nick::parse(name).unwrap(),
    }
}

/// `op` by `by`, after `(seq, hash)`.
fn signed_after(by: &Identity, (seq, prev): (u64, [u8; 32]), op: RoomOp) -> SignedPublicOp {
    SignedPublicOp::sign(
        by,
        PublicOp {
            room: room(),
            seq: seq + 1,
            prev,
            op,
            author: by.public(),
            at: T,
        },
    )
}

/// `op` by `by` on the head of `chain`.
fn next(chain: &PublicChain, by: &Identity, op: RoomOp) -> SignedPublicOp {
    signed_after(by, chain.head(), op)
}

fn offer(chain: &mut PublicChain, op: &SignedPublicOp) -> Applied {
    chain.offer(op.clone(), T)
}

fn push(chain: &mut PublicChain, by: &Identity, op: RoomOp) -> SignedPublicOp {
    let signed = next(chain, by, op);
    assert_eq!(offer(chain, &signed), Applied::New);
    signed
}

/// kenji's room, lina then noor appointed.
fn staffed() -> (PublicChain, Vec<SignedPublicOp>) {
    let mut chain = chain();
    let ops = vec![
        push(&mut chain, &kenji(), RoomOp::Op(lina().public())),
        push(&mut chain, &kenji(), RoomOp::Op(noor().public())),
    ];
    (chain, ops)
}

fn staffed_chain() -> PublicChain {
    staffed().0
}

#[test]
fn an_op_by_a_plain_participant_is_refused() {
    let mut chain = staffed_chain();
    let head = chain.head();
    for op in [
        topic("free tea"),
        RoomOp::Op(sam().public()),
        ban(&yuki(), "yuki"),
        RoomOp::Kick(yuki().public()),
    ] {
        let signed = next(&chain, &sam(), op);
        assert_eq!(
            offer(&mut chain, &signed),
            Applied::Refused(OpRefusal::NotAllowed)
        );
    }
    // Neither a member list nor a departure in a public room, even by kenji.
    for op in [
        RoomOp::Add {
            who: sam().public(),
            at: T,
            by_phrase: false,
        },
        RoomOp::Leave(kenji().public()),
    ] {
        let signed = next(&chain, &kenji(), op);
        assert_eq!(
            offer(&mut chain, &signed),
            Applied::Refused(OpRefusal::NotAllowed)
        );
    }
    // sam signs in kenji's name: the signature is not kenji's.
    let mut forged = next(&chain, &sam(), topic("free tea"));
    forged.op.author = kenji().public();
    assert_eq!(
        offer(&mut chain, &forged),
        Applied::Invalid(Invalid::BadSignature)
    );
    // Nothing moved; moderators and the owner still write.
    assert_eq!(chain.head(), head);
    push(&mut chain, &lina(), topic("green tea"));
    // A kick only records the exit: there is no member list.
    push(&mut chain, &noor(), RoomOp::Kick(sam().public()));
    assert!(chain.state().members.is_empty());
    assert_eq!(chain.state().topic.as_str(), "green tea");
    // The owner is never kicked, banned nor muted.
    for op in [
        RoomOp::Kick(kenji().public()),
        ban(&kenji(), "kenji"),
        RoomOp::Mute {
            who: kenji().public(),
            until: mute_until(T),
        },
    ] {
        let signed = next(&chain, &lina(), op);
        assert_eq!(
            offer(&mut chain, &signed),
            Applied::Refused(OpRefusal::OwnerIsProtected)
        );
    }
}

/// The ops of `nodes` agree: the same head, the same state.
fn agree(nodes: &[PublicChain]) {
    for node in &nodes[1..] {
        assert_eq!(node.head(), nodes[0].head());
        assert_eq!(node.state(), nodes[0].state());
        assert_eq!(node.since(0), nodes[0].since(0));
    }
}

/// Offers `ops` in this order, then again until nothing changes, as the
/// catch-up brings back what was early.
fn deliver(node: &mut PublicChain, ops: &[&SignedPublicOp]) -> Vec<Applied> {
    let first: Vec<Applied> = ops.iter().map(|op| offer(node, op)).collect();
    loop {
        let head = node.head();
        for op in ops {
            offer(node, op);
        }
        if node.head() == head {
            return first;
        }
    }
}

#[test]
fn two_ops_at_the_same_seq_keep_the_owner_one_everywhere() {
    let (base, _) = staffed();
    let head = base.head();
    // Three ops at seq 3 on the same head: lina's, kenji's and noor's; and
    // one of lina's on top of hers.
    let by_lina = signed_after(&lina(), head, topic("oolong only"));
    let by_kenji = signed_after(&kenji(), head, topic("black tea"));
    let by_noor = signed_after(&noor(), head, ban(&mika(), "mika"));
    let after_lina = signed_after(&lina(), (3, by_lina.hash()), ban(&tao(), "tao"));

    let orders = [
        vec![&by_lina, &after_lina, &by_kenji, &by_noor],
        vec![&by_kenji, &by_noor, &by_lina, &after_lina],
        vec![&by_noor, &after_lina, &by_lina, &by_kenji],
    ];
    let mut nodes = vec![base.clone(), base.clone(), base.clone()];
    let mut first = Vec::new();
    for (node, order) in nodes.iter_mut().zip(&orders) {
        first.push(deliver(node, order));
    }
    agree(&nodes);
    assert_eq!(nodes[0].head(), (3, by_kenji.hash()));
    assert_eq!(nodes[0].state().topic.as_str(), "black tea");
    assert!(nodes[0].state().bans.is_empty());

    // The first node had lina's two: both went, in order.
    assert_eq!(
        first[0][2],
        Applied::Conflict {
            kept: vec![by_kenji.clone()],
            dropped: vec![by_lina.clone(), after_lina.clone()],
        }
    );
    // The second kept kenji's: what came after lost.
    assert_eq!(
        first[1][1],
        Applied::Conflict {
            kept: vec![by_kenji.clone()],
            dropped: vec![by_noor.clone()],
        }
    );
    // The op on top of lina's has no place before hers.
    assert_eq!(first[2][1], Applied::Invalid(Invalid::BrokenPrev));
    // The third: lina, appointed first, wins over noor; then kenji over lina.
    assert_eq!(
        first[2][2],
        Applied::Conflict {
            kept: vec![by_lina.clone()],
            dropped: vec![by_noor.clone()],
        }
    );

    // Two of kenji's at the same seq: the smaller hash, everywhere.
    let one = signed_after(&kenji(), head, topic("white tea"));
    let two = signed_after(&kenji(), head, topic("yellow tea"));
    let smaller = if one.hash() < two.hash() { &one } else { &two };
    let mut nodes = vec![base.clone(), base.clone()];
    deliver(&mut nodes[0], &[&one, &two]);
    deliver(&mut nodes[1], &[&two, &one]);
    agree(&nodes);
    assert_eq!(nodes[0].head(), (3, smaller.hash()));
}

#[test]
fn the_dropped_op_is_proposed_again_if_still_valid() {
    let (base, _) = staffed();
    let head = base.head();
    // lina bans mika; kenji, at the same time, changes the topic.
    let mut at_lina = base.clone();
    let hers = push(&mut at_lina, &lina(), ban(&mika(), "mika"));
    let after = push(&mut at_lina, &lina(), topic("no spam"));
    let his = signed_after(&kenji(), head, topic("black tea"));
    let Applied::Conflict { kept, dropped } = offer(&mut at_lina, &his) else {
        panic!("kenji's op is kept");
    };
    assert_eq!(kept, vec![his.clone()]);
    assert_eq!(dropped, vec![hers.clone(), after.clone()]);
    assert!(at_lina.state().bans.is_empty());

    // Both are still hers to make: proposed again, on kenji's.
    let again = at_lina.propose_again(&lina(), &dropped);
    assert_eq!(again.len(), 2);
    assert_eq!(again[0].op.seq, 4);
    assert_eq!(again[0].op.prev, his.hash());
    assert_eq!(again[0].op.op, hers.op.op);
    assert_eq!(again[1].op.prev, again[0].hash());
    for op in &again {
        assert_eq!(offer(&mut at_lina, op), Applied::New);
    }
    assert_eq!(at_lina.state().bans[0].who, mika().public());
    assert_eq!(at_lina.state().topic.as_str(), "no spam");
    // Another node takes them, after kenji's.
    let mut other = base.clone();
    assert_eq!(offer(&mut other, &his), Applied::New);
    for op in &again {
        assert_eq!(offer(&mut other, op), Applied::New);
    }
    agree(&[at_lina.clone(), other]);

    // kenji takes lina's role at the same seq as her ban of tao: hers is
    // dropped and no longer hers to make. Nobody proposes another's op.
    let head = at_lina.head();
    let mut at_lina = at_lina.clone();
    let hers = push(&mut at_lina, &lina(), ban(&tao(), "tao"));
    let deop = signed_after(&kenji(), head, RoomOp::Deop(lina().public()));
    let Applied::Conflict { dropped, .. } = offer(&mut at_lina, &deop) else {
        panic!("kenji's op is kept");
    };
    assert_eq!(dropped, vec![hers]);
    assert!(at_lina.propose_again(&lina(), &dropped).is_empty());
    assert!(at_lina.propose_again(&noor(), &dropped).is_empty());
}

#[test]
fn a_chain_with_a_broken_prev_is_refused() {
    let (mut chain, ops) = staffed();
    let (seq, hash) = chain.head();
    assert_eq!(seq, 2);
    assert_eq!(hash, ops[1].hash());
    // After an op this chain does not have, at its seq or later.
    for after in [
        (2, [9; 32]),
        (1, [9; 32]),
        (0, [9; 32]),
        (3, hash),
        (7, hash),
    ] {
        let signed = signed_after(&kenji(), after, topic("black tea"));
        assert_eq!(
            offer(&mut chain, &signed),
            Applied::Invalid(Invalid::BrokenPrev),
            "{after:?}"
        );
    }
    // An op already held.
    assert_eq!(offer(&mut chain, &ops[0]), Applied::Old);
    assert_eq!(offer(&mut chain, &ops[1]), Applied::Old);
    // Of another room.
    let mut elsewhere = next(&chain, &kenji(), topic("black tea"));
    elsewhere.op.room = ListingId([3; 32]);
    let elsewhere = SignedPublicOp::sign(&kenji(), elsewhere.op);
    assert_eq!(
        offer(&mut chain, &elsewhere),
        Applied::Invalid(Invalid::WrongRoom)
    );
    // Dated past this clock by more than 5 min; at 5 min, taken.
    let mut ahead = next(&chain, &kenji(), topic("black tea")).op;
    ahead.at = Timestamp(T.0 + 5 * MINUTE + 1);
    let ahead = SignedPublicOp::sign(&kenji(), ahead);
    assert_eq!(chain.offer(ahead, T), Applied::Invalid(Invalid::Ahead));
    // A mute ends 12 h after its date, no later.
    let mut long = next(&chain, &lina(), topic("x")).op;
    long.op = RoomOp::Mute {
        who: sam().public(),
        until: Timestamp(mute_until(T).0 + 1),
    };
    let long = SignedPublicOp::sign(&lina(), long);
    assert_eq!(
        offer(&mut chain, &long),
        Applied::Invalid(Invalid::Malformed)
    );
    assert_eq!(chain.head(), (seq, hash));
    let mut soon = next(&chain, &kenji(), topic("black tea")).op;
    soon.at = Timestamp(T.0 + 5 * MINUTE);
    assert_eq!(
        chain.offer(SignedPublicOp::sign(&kenji(), soon), T),
        Applied::New
    );

    // A chain read back must follow from its genesis, op after op.
    let all = chain.since(0);
    assert_eq!(chain.since(2), all[2..].to_vec());
    let restored = PublicChain::restore(room(), genesis(), all.clone()).unwrap();
    assert_eq!(restored.head(), chain.head());
    assert_eq!(restored.state(), chain.state());
    let mut skipped = all.clone();
    skipped.remove(1);
    assert!(PublicChain::restore(room(), genesis(), skipped).is_err());
    let other = RoomState::public(RoomName::parse("tea-house").unwrap(), lina().public());
    assert!(PublicChain::restore(room(), other, all).is_err());
    // A genesis is a public state: no members.
    let private = RoomState::create(RoomName::parse("tea-house").unwrap(), kenji().public(), T);
    assert!(PublicChain::new(room(), private).is_err());
}

#[test]
fn a_chain_holds_4096_ops_at_most() {
    let mut chain = chain();
    for i in 0..MAX_PUBLIC_OPS {
        push(&mut chain, &kenji(), topic(&format!("tea {i}")));
    }
    assert_eq!(chain.head().0, MAX_PUBLIC_OPS as u64);
    let over = next(&chain, &kenji(), topic("one more"));
    assert_eq!(offer(&mut chain, &over), Applied::Invalid(Invalid::Full));
    // A conflict deep in the chain still resolves, from its checkpoint.
    let ops = chain.since(0);
    let early = signed_after(&kenji(), (99, ops[98].hash()), topic("first flush"));
    let early_wins = early.hash() < ops[99].hash();
    match offer(&mut chain, &early) {
        Applied::Conflict { dropped, .. } if early_wins => {
            assert_eq!(dropped.len(), MAX_PUBLIC_OPS - 99);
            assert_eq!(chain.head(), (100, early.hash()));
            assert_eq!(chain.state().topic.as_str(), "first flush");
        }
        Applied::Conflict { dropped, .. } => {
            assert_eq!(dropped, vec![early]);
            assert_eq!(chain.head().0, MAX_PUBLIC_OPS as u64);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_banned_moderator_loses_the_role() {
    let mut chain = staffed_chain();
    push(
        &mut chain,
        &kenji(),
        RoomOp::Mute {
            who: lina().public(),
            until: mute_until(T),
        },
    );
    assert_eq!(chain.state().mute_of(&lina().public()), Some(mute_until(T)));
    push(&mut chain, &kenji(), ban(&lina(), "lina"));
    let state = chain.state();
    assert_eq!(state.moderators, vec![noor().public()]);
    assert_eq!(state.bans[0].who, lina().public());
    assert_eq!(state.mute_of(&lina().public()), None);
    // lina writes nothing more, and is not appointed again while banned.
    let hers = next(&chain, &lina(), topic("still here"));
    assert_eq!(
        offer(&mut chain, &hers),
        Applied::Refused(OpRefusal::NotAllowed)
    );
    let again = next(&chain, &kenji(), RoomOp::Op(lina().public()));
    assert_eq!(
        offer(&mut chain, &again),
        Applied::Refused(OpRefusal::Banned)
    );
    // Unbanned, she is not a moderator again until appointed.
    push(&mut chain, &noor(), RoomOp::Unban(lina().public()));
    let back = next(&chain, &lina(), topic("back"));
    assert_eq!(
        offer(&mut chain, &back),
        Applied::Refused(OpRefusal::NotAllowed)
    );
    push(&mut chain, &kenji(), RoomOp::Op(lina().public()));
    // Appointed last now: noor ranks before her.
    assert_eq!(
        chain.state().moderators,
        vec![noor().public(), lina().public()]
    );
}

/// Variants of `op` by `by` after `after`, dated a little earlier each time,
/// until `count` of them hash smaller than `than`.
fn ground(
    by: &Identity,
    after: (u64, [u8; 32]),
    text: &str,
    than: [u8; 32],
    count: usize,
) -> Vec<SignedPublicOp> {
    let mut found = Vec::new();
    for k in 1.. {
        let mut op = signed_after(by, after, topic(&format!("{text} {k}"))).op;
        op.at = Timestamp(T.0 - k);
        let signed = SignedPublicOp::sign(by, op);
        if signed.hash() < than {
            found.push(signed);
            if found.len() == count {
                return found;
            }
        }
    }
    unreachable!()
}

/// `node` offered each of `branches`, in order, again until nothing moves.
fn deliver_branches(node: &mut PublicChain, branches: &[Vec<SignedPublicOp>]) {
    loop {
        let head = node.head();
        for branch in branches {
            node.offer_branch(branch.clone(), T);
        }
        if node.head() == head {
            return;
        }
    }
}

/// kenji appoints lina, lina sets the topic, then kenji takes her role
/// with `removal`. lina then grinds variants of her topic, alone and as
/// branches: no node gives her the role back.
fn a_removed_moderator_never_takes_the_role_back(removal: RoomOp) {
    let mut chain = chain();
    let appoint = push(&mut chain, &kenji(), RoomOp::Op(lina().public()));
    let hers = push(&mut chain, &lina(), topic("oolong"));
    let removed = push(&mut chain, &kenji(), removal);
    assert!(!chain.state().moderators.contains(&lina().public()));
    let head = chain.head();

    let variants = ground(&lina(), (1, appoint.hash()), "oolong", hers.hash(), 4);
    let mut branches: Vec<Vec<SignedPublicOp>> = variants.iter().map(|v| vec![v.clone()]).collect();
    // A longer branch of hers, on her smallest variant.
    let base = &variants[0];
    let more = signed_after(&lina(), (2, base.hash()), ban(&noor(), "noor"));
    let still = signed_after(&lina(), (3, more.hash()), ban(&tao(), "tao"));
    branches.push(vec![base.clone(), more.clone()]);
    branches.push(vec![base.clone(), more, still]);
    let mut nodes = vec![chain.clone(), chain.clone(), chain.clone()];
    for (i, node) in nodes.iter_mut().enumerate() {
        let mut order = branches.clone();
        order.rotate_left(i);
        if i == 2 {
            order.reverse();
        }
        for branch in &order {
            let result = node.offer_branch(branch.clone(), T);
            assert!(
                matches!(result, Applied::Conflict { ref kept, .. } if kept.contains(&removed)),
                "{result:?}"
            );
        }
        deliver_branches(node, &order);
        assert_eq!(node.head(), head);
        assert!(!node.state().moderators.contains(&lina().public()));
    }
    agree(&nodes);
}

#[test]
fn a_banned_moderator_who_grinds_her_old_op_stays_banned() {
    a_removed_moderator_never_takes_the_role_back(ban(&lina(), "lina"));
}

#[test]
fn a_deopped_moderator_who_grinds_her_old_op_stays_deopped() {
    a_removed_moderator_never_takes_the_role_back(RoomOp::Deop(lina().public()));
}

#[test]
fn a_moderator_cannot_remove_another_moderator() {
    let mut chain = staffed_chain();
    for op in [
        RoomOp::Kick(lina().public()),
        ban(&lina(), "lina"),
        RoomOp::Mute {
            who: lina().public(),
            until: mute_until(T),
        },
        RoomOp::Deop(lina().public()),
    ] {
        let signed = next(&chain, &noor(), op.clone());
        assert_eq!(
            offer(&mut chain, &signed),
            Applied::Refused(OpRefusal::NotAllowed),
            "{op:?}"
        );
    }
    assert_eq!(
        chain.state().moderators,
        vec![lina().public(), noor().public()]
    );
    // On a participant, a moderator still may; on a moderator, the owner.
    push(&mut chain, &noor(), RoomOp::Kick(sam().public()));
    push(&mut chain, &noor(), ban(&sam(), "sam"));
    push(&mut chain, &kenji(), RoomOp::Kick(lina().public()));
    push(&mut chain, &kenji(), ban(&lina(), "lina"));
    assert_eq!(chain.state().moderators, vec![noor().public()]);
}

#[test]
fn a_branch_with_an_owner_op_beats_a_moderator_op_in_every_order() {
    let (base, _) = staffed();
    let head = base.head();
    // noor (appointed second), then kenji on hers; lina (appointed first)
    // alone at the same seq. Op by op, lina's beats noor's; as branches,
    // kenji's makes noor's branch win.
    let by_noor = signed_after(&noor(), head, ban(&mika(), "mika"));
    let by_kenji = signed_after(&kenji(), (3, by_noor.hash()), topic("black tea"));
    let by_lina = signed_after(&lina(), head, topic("oolong only"));
    let theirs = vec![by_noor.clone(), by_kenji.clone()];
    let alone = vec![by_lina.clone()];

    let mut lone = base.clone();
    assert_eq!(lone.offer_branch(alone.clone(), T), Applied::New);
    assert_eq!(
        offer(&mut lone, &by_noor),
        Applied::Conflict {
            kept: alone.clone(),
            dropped: vec![by_noor.clone()],
        }
    );
    assert_eq!(
        lone.offer_branch(theirs.clone(), T),
        Applied::Conflict {
            kept: theirs.clone(),
            dropped: alone.clone(),
        }
    );
    let mut both = base.clone();
    assert_eq!(both.offer_branch(theirs.clone(), T), Applied::New);
    assert_eq!(
        both.offer_branch(alone.clone(), T),
        Applied::Conflict {
            kept: theirs.clone(),
            dropped: alone.clone(),
        }
    );

    // Three nodes, every order, single ops and branches mixed.
    let pieces = [
        alone.clone(),
        vec![by_noor.clone()],
        vec![by_kenji.clone()],
        theirs.clone(),
    ];
    let orders: [[usize; 4]; 6] = [
        [0, 1, 2, 3],
        [3, 2, 1, 0],
        [1, 0, 3, 2],
        [2, 3, 0, 1],
        [0, 3, 1, 2],
        [1, 2, 0, 3],
    ];
    let mut nodes = Vec::new();
    for order in orders {
        let mut node = base.clone();
        let order: Vec<_> = order.iter().map(|&i| pieces[i].clone()).collect();
        deliver_branches(&mut node, &order);
        nodes.push(node);
    }
    agree(&nodes);
    assert_eq!(nodes[0].head(), (4, by_kenji.hash()));
    // The two sides, swapping their branches from the fork, end alike.
    let (mut one, mut two) = (base.clone(), base.clone());
    one.offer_branch(alone.clone(), T);
    two.offer_branch(theirs.clone(), T);
    let (sent_one, sent_two) = (one.since(2), two.since(2));
    one.offer_branch(sent_two, T);
    two.offer_branch(sent_one, T);
    agree(&[one, two]);
}

#[test]
fn known_limit_a_former_owner_can_undo_his_own_transfer() {
    // kenji hands the room to lina; then signs, in place of his transfer,
    // another op of his with a smaller hash. Both rank as the owner at the
    // fork, and lina's ops after it no higher than a moderator: kenji's
    // branch wins by its hash, and he is the owner again. The same residual
    // as in private rooms (ADR 0014): an author moves only what they did.
    let (mut chain, _) = staffed();
    let fork = chain.head();
    let transfer = push(&mut chain, &kenji(), RoomOp::Transfer(lina().public()));
    push(&mut chain, &lina(), topic("lina's now"));
    assert_eq!(chain.state().owner, Some(lina().public()));
    let mine = ground(&kenji(), fork, "still mine", transfer.hash(), 1).remove(0);
    assert!(matches!(offer(&mut chain, &mine), Applied::Conflict { .. }));
    assert_eq!(chain.state().owner, Some(kenji().public()));
    assert_eq!(chain.head(), (3, mine.hash()));
}

fn fast_store(dir: &Path) -> EncryptedStore {
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };
    EncryptedStore::create(dir, b"password", FAST).unwrap()
}

fn listing() -> SignedListing {
    SignedListing::sign(
        &kenji(),
        Listing {
            id: room(),
            salt: SALT,
            kind: ListingKind::Public,
            name: RoomName::parse("tea-house").unwrap(),
            topic: Topic::parse("leaves of the morning").unwrap(),
            owner: kenji().public(),
            owner_nick: Nick::parse("kenji").unwrap(),
            moderators: vec![lina().public()],
            signed_at: T,
            work: Work::from_bytes(&[0; 24]),
        },
    )
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn followed_public_rooms_are_sealed_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = fast_store(dir.path());
    let mut book = PublicRoomBook::load(&store).unwrap();
    let (mut chain, _) = staffed();
    push(&mut chain, &lina(), topic("steeped at dawn"));
    push(&mut chain, &noor(), ban(&mika(), "mika-spam"));
    // Not a listing of the chain's room.
    let other = PublicChain::new(ListingId([3; 32]), genesis()).unwrap();
    assert!(matches!(
        book.follow(&store, listing(), other),
        Err(RoomError::NotTheListing)
    ));
    book.follow(&store, listing(), chain.clone()).unwrap();
    assert!(matches!(
        book.follow(&store, listing(), chain.clone()),
        Err(RoomError::Exists)
    ));

    // More ops, a branch taken, then saved again.
    let followed = book.get_mut(&room()).unwrap();
    let head = followed.chain.head();
    let hers = push(&mut followed.chain, &lina(), topic("cold brew"));
    PublicRoomBook::save(&store, followed).unwrap();
    let his = signed_after(&kenji(), head, topic("hot only"));
    assert_eq!(
        followed.chain.offer(his.clone(), T),
        Applied::Conflict {
            kept: vec![his.clone()],
            dropped: vec![hers],
        }
    );
    PublicRoomBook::save(&store, followed).unwrap();
    let (head, state) = (followed.chain.head(), followed.chain.state().clone());
    drop(book);
    drop(store);

    let raw = std::fs::read(dir.path().join("profile.redb")).unwrap();
    for text in [
        "tea-house",
        "leaves of the morning",
        "steeped at dawn",
        "mika-spam",
        "kenji",
    ] {
        assert!(!holds(&raw, text.as_bytes()), "{text} on disk");
    }
    for bytes in [
        room().0,
        kenji().public().to_bytes(),
        lina().public().to_bytes(),
    ] {
        assert!(!holds(&raw, &bytes));
    }

    let store = EncryptedStore::open(dir.path(), b"password").unwrap();
    let mut book = PublicRoomBook::load(&store).unwrap();
    assert_eq!(book.iter().count(), 1);
    let followed = book.get(&room()).unwrap();
    assert_eq!(followed.listing, listing());
    assert_eq!(followed.chain.head(), head);
    assert_eq!(followed.chain.state(), &state);
    assert!(book.unfollow(&store, &room()).unwrap());
    assert!(!book.unfollow(&store, &room()).unwrap());
    assert_eq!(PublicRoomBook::load(&store).unwrap().iter().count(), 0);
}

#[test]
fn a_followed_room_keeps_only_a_newer_listing_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let store = fast_store(dir.path());
    let mut book = PublicRoomBook::load(&store).unwrap();
    book.follow(&store, listing(), chain()).unwrap();
    let signed = |change: &dyn Fn(&mut Listing)| {
        let mut l = listing().listing;
        change(&mut l);
        SignedListing::sign(&kenji(), l)
    };
    let newer = signed(&|l| {
        l.moderators = vec![noor().public()];
        l.signed_at = Timestamp(T.0 + 1);
    });
    assert!(book.renew_listing(&store, &newer).unwrap());
    // Not older, nor the same, nor of another name, nor of another room.
    assert!(!book.renew_listing(&store, &listing()).unwrap());
    assert!(!book.renew_listing(&store, &newer).unwrap());
    let renamed = signed(&|l| {
        l.name = RoomName::parse("coffee").unwrap();
        l.signed_at = Timestamp(T.0 + 2);
    });
    assert!(!book.renew_listing(&store, &renamed).unwrap());
    let elsewhere = signed(&|l| {
        l.salt = [9; 32];
        l.id = ListingId::derive(&kenji().public(), &l.salt);
        l.signed_at = Timestamp(T.0 + 2);
    });
    assert!(!book.renew_listing(&store, &elsewhere).unwrap());
    // Kept, sealed, read back.
    let book = PublicRoomBook::load(&store).unwrap();
    assert_eq!(book.get(&room()).unwrap().listing, newer);
}

#[test]
fn public_room_types_never_show_content() {
    let (chain, ops) = staffed();
    let shown = [
        format!("{chain:?}"),
        format!("{:?}", ops[0]),
        format!("{:?}", ops[0].op),
        format!(
            "{:?}",
            offer(
                &mut chain.clone(),
                &next(&chain, &kenji(), topic("secret leaf"))
            )
        ),
    ];
    let who: Vec<String> = [kenji(), lina(), noor()]
        .iter()
        .map(|i| i.public().fingerprint().to_string())
        .collect();
    for text in &shown {
        assert!(
            !text.contains("tea-house") && !text.contains("secret leaf"),
            "{text}"
        );
        for fingerprint in &who {
            assert!(!text.contains(fingerprint.as_str()), "{text}");
        }
    }
}

// Messages and those present (task 13).

fn tea_id() -> RoomId {
    RoomId::public(&room())
}

fn said(by: &Identity, text: &str, at: Timestamp) -> SignedMessage {
    SignedMessage::sign(
        by,
        tea_id(),
        at,
        MessageMode::default(),
        Body::Text(text.to_owned()),
    )
    .unwrap()
}

/// `text` by `by`, with its work.
fn worked(by: &Identity, text: &str) -> PublicMessage {
    akiba_proto::pow::fast_message_work_for_tests();
    PublicMessage::solve(said(by, text, T))
}

fn attendance_of(by: &Identity, name: &str, work: ProfileWork, at: Timestamp) -> SignedAttendance {
    SignedAttendance::sign(
        by,
        Attendance {
            room: room(),
            by: by.public(),
            nick: Nick::parse(name).unwrap(),
            address: OnionKey::from_bytes(&by.public().to_bytes()).unwrap(),
            contact_key: XWingPublic([3; XWING_PUBLIC_LEN]),
            profile_work: work,
            at,
        },
    )
}

fn present_as(by: &Identity, name: &str, at: Timestamp) -> SignedAttendance {
    akiba_proto::pow::fast_profile_work_for_tests();
    attendance_of(by, name, ProfileWork::solve(&by.public()), at)
}

/// A room where kenji, lina, sam and mika are present.
fn live() -> (PublicLive, ProfileWorks) {
    let (mut live, mut profiles) = (PublicLive::new(room()), ProfileWorks::new());
    for (who, name) in [
        (kenji(), "kenji"),
        (lina(), "lina"),
        (sam(), "sam"),
        (mika(), "mika"),
    ] {
        let signed = present_as(&who, name, T);
        assert_eq!(
            live.offer_attendance(&signed, &genesis(), &mut profiles, T),
            Ok(())
        );
    }
    (live, profiles)
}

fn take(
    live: &mut PublicLive,
    profiles: &ProfileWorks,
    state: &RoomState,
    m: &PublicMessage,
) -> Taken {
    take_at(live, profiles, state, m, T)
}

/// [`take`], arriving at `at`.
fn take_at(
    live: &mut PublicLive,
    profiles: &ProfileWorks,
    state: &RoomState,
    m: &PublicMessage,
    at: Timestamp,
) -> Taken {
    let mono = Duration::from_millis(1000 + at.0 - T.0);
    live.take_message(state, profiles, m, Arrival::live(at, mono))
}

fn secs_after(secs: u64) -> Timestamp {
    Timestamp(T.0 + secs * 1000)
}

#[test]
fn a_sixth_message_in_10_s_is_not_relayed() {
    let (mut live, profiles) = live();
    for n in 0..5 {
        let m = worked(&mika(), &format!("cup {n}"));
        assert_eq!(take(&mut live, &profiles, &genesis(), &m), Taken::Relay);
    }
    // Kept and shown, not relayed.
    let sixth = worked(&mika(), "cup 5");
    assert_eq!(take(&mut live, &profiles, &genesis(), &sixth), Taken::Keep);
    // The others are not slowed by mika.
    let fine = worked(&sam(), "tea anyone?");
    assert_eq!(take(&mut live, &profiles, &genesis(), &fine), Taken::Relay);
    // 10 s later, mika is relayed again.
    akiba_proto::pow::fast_message_work_for_tests();
    let later = PublicMessage::solve(said(&mika(), "cup 6", secs_after(10)));
    let at = secs_after(10);
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &later, at),
        Taken::Relay
    );
}

/// `n` messages of `by` tagged `tag`, signed at `sent` and arriving at `at`
/// with as many of the author held here as `held` says.
fn burst(
    live: &mut PublicLive,
    profiles: &ProfileWorks,
    by: &Identity,
    (tag, n): (&str, usize),
    sent: impl Fn(usize) -> Timestamp,
    at: Timestamp,
    held: &mut usize,
) -> Vec<Taken> {
    akiba_proto::pow::fast_message_work_for_tests();
    let mono = Duration::from_millis(1000 + at.0 - T.0);
    (0..n)
        .map(|i| {
            let m = PublicMessage::solve(said(by, &format!("{tag} {i}"), sent(i)));
            let arrival = Arrival {
                held: Held { author: *held },
                ..Arrival::live(at, mono)
            };
            let taken = live.take_message(&genesis(), profiles, &m, arrival);
            if matches!(taken, Taken::Relay | Taken::Keep) {
                *held += 1;
            }
            taken
        })
        .collect()
}

#[test]
fn an_author_who_fills_the_bounds_is_still_silenced() {
    let (mut live, profiles) = live();
    let mut held = 0;
    // A first flood: 50 held here, the rest past the bound.
    let first = burst(
        &mut live,
        &profiles,
        &mika(),
        ("cup", 60),
        |_| T,
        T,
        &mut held,
    );
    assert_eq!(held, MAX_AUTHOR_EPHEMERALS);
    assert_eq!(first[59], Taken::Drop(Dropped::Full));
    assert_eq!(live.auto_muted(&mika().public(), T), None);
    // A second, 11 s later, while the bound is still full: silenced.
    let at = secs_after(11);
    let second = burst(
        &mut live,
        &profiles,
        &mika(),
        ("tea", 10),
        |_| at,
        at,
        &mut held,
    );
    assert!(
        matches!(second[5], Taken::Drop(Dropped::AutoMuted(_))),
        "{second:?}"
    );
    assert!(live.auto_muted(&mika().public(), at).is_some());
}

#[test]
fn a_relay_that_holds_messages_back_never_silences_their_author() {
    let (mut live, profiles) = live();
    // sam writes every 3 s; a relay holds each 30 s of them, then lets
    // them go together, for an hour.
    for batch in 0..120 {
        let mut held = 0;
        let at = secs_after(batch * 30 + 30);
        let sent = |n: usize| secs_after(batch * 30 + 3 * n as u64);
        let tag = format!("tea {batch}");
        let taken = burst(
            &mut live,
            &profiles,
            &sam(),
            (&tag, 10),
            sent,
            at,
            &mut held,
        );
        let relayed = taken.iter().filter(|t| **t == Taken::Relay).count();
        assert_eq!(relayed, 5, "batch {batch}: {taken:?}");
        assert!(
            taken
                .iter()
                .all(|t| matches!(t, Taken::Relay | Taken::Keep))
        );
    }
    let end = secs_after(120 * 30 + 30);
    assert_eq!(live.auto_muted(&sam().public(), end), None);
    // sam, on time, is relayed as ever.
    let mut held = 0;
    let on_time = burst(
        &mut live,
        &profiles,
        &sam(),
        ("cup", 1),
        |_| end,
        end,
        &mut held,
    );
    assert_eq!(on_time, vec![Taken::Relay]);
}

#[test]
fn a_live_message_signed_more_than_5_min_ago_is_dropped() {
    let (mut live, profiles) = live();
    // Signed at T, held back by a relay for 5 min and a second.
    let old = worked(&sam(), "old news");
    let at = Timestamp(T.0 + 5 * MINUTE + 1000);
    let taken = take_at(&mut live, &profiles, &genesis(), &old, at);
    assert_eq!(taken, Taken::Drop(Dropped::Stale));
    // Dated past the skew allowed: dropped as well.
    akiba_proto::pow::fast_message_work_for_tests();
    let ahead = PublicMessage::solve(said(&sam(), "from the future", secs_after(5 * 60 + 1)));
    let taken = take_at(&mut live, &profiles, &genesis(), &ahead, T);
    assert_eq!(taken, Taken::Drop(Dropped::Stale));
}

#[test]
fn a_message_not_kept_leaves_no_repeat_behind() {
    akiba_proto::pow::fast_message_work_for_tests();
    let (mut live, profiles) = live();
    let full = Arrival {
        held: Held {
            author: MAX_AUTHOR_EPHEMERALS,
        },
        ..Arrival::live(T, Duration::from_secs(1))
    };
    let first = PublicMessage::solve(said(&sam(), "tea time", T));
    assert_eq!(
        live.take_message(&genesis(), &profiles, &first, full),
        Taken::Drop(Dropped::Full)
    );
    // Room again: the same text, never kept before, is no repeat.
    let again = PublicMessage::solve(said(&sam(), "tea time", secs_after(1)));
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &again, secs_after(1)),
        Taken::Relay
    );
}

#[test]
fn the_same_text_twice_within_a_minute_is_refused() {
    akiba_proto::pow::fast_message_work_for_tests();
    let (mut live, profiles) = live();
    let buy = |at| PublicMessage::solve(said(&mika(), "buy now", at));
    let first = buy(T);
    assert_eq!(take(&mut live, &profiles, &genesis(), &first), Taken::Relay);
    // Another message, the same text: neither kept, nor shown, nor relayed.
    let again = buy(secs_after(30));
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &again, secs_after(30)),
        Taken::Drop(Dropped::Repeat)
    );
    // The same words as an action are another text.
    let action = SignedMessage::sign(
        &mika(),
        tea_id(),
        secs_after(31),
        MessageMode::default(),
        Body::Action("buy now".to_owned()),
    )
    .unwrap();
    let action = PublicMessage::solve(action);
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &action, secs_after(31)),
        Taken::Relay
    );
    // Another text in between changes nothing: the first is still kept,
    // signed less than a minute before.
    let back = buy(secs_after(32));
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &back, secs_after(32)),
        Taken::Drop(Dropped::Repeat)
    );
    // A minute after the one kept, the same text again is taken.
    let later = buy(secs_after(60));
    assert_eq!(
        take_at(&mut live, &profiles, &genesis(), &later, secs_after(60)),
        Taken::Relay
    );
}

#[test]
fn a_message_refused_here_is_never_relayed() {
    let (mut live, profiles) = live();
    let arrival = |author| Arrival {
        held: Held { author },
        ..Arrival::live(T, Duration::from_secs(1))
    };
    // sam holds as many ephemeral messages here as he may.
    let m = worked(&sam(), "one too many");
    assert_eq!(
        live.take_message(&genesis(), &profiles, &m, arrival(MAX_AUTHOR_EPHEMERALS)),
        Taken::Drop(Dropped::Full)
    );
    // The room holds as many as it may: room is made for him (see
    // `a_room_full_of_sybils_still_takes_a_new_author`).
    // A permanent message, in a room that keeps ephemeral messages only.
    let mut state = genesis();
    state.settings.ephemeral_since = Some(Timestamp(T.0 - MINUTE));
    akiba_proto::pow::fast_message_work_for_tests();
    let kept = SignedMessage::sign(
        &sam(),
        tea_id(),
        T,
        MessageMode::Permanent,
        Body::Text("keep this".to_owned()),
    )
    .unwrap();
    let kept = PublicMessage::solve(kept);
    assert_eq!(
        live.take_message(&state, &profiles, &kept, arrival(0)),
        Taken::Drop(Dropped::Full)
    );
    // Under every bound, it goes on.
    let m = worked(&sam(), "just right");
    assert_eq!(
        live.take_message(
            &genesis(),
            &profiles,
            &m,
            arrival(MAX_AUTHOR_EPHEMERALS - 1)
        ),
        Taken::Relay
    );
    // Caught up, a message is never relayed, even under its rate.
    let m = worked(&lina(), "from the catch-up");
    let caught = Arrival {
        live: false,
        ..Arrival::live(T, Duration::from_secs(1))
    };
    assert_eq!(
        live.take_message(&genesis(), &profiles, &m, caught),
        Taken::Keep
    );
}

#[test]
fn a_room_full_of_sybils_still_takes_a_new_author() {
    use akiba_messages::clock::ManualClock;
    use akiba_messages::ephemeral::{EphemeralStore, InsertOutcome};
    use akiba_proto::message::Lifetime;
    let mut store = EphemeralStore::new(ManualClock::new(T));
    let tea = tea_id();
    let sybil = |n: usize| person(100 + n as u8);
    // 100 sybils, 50 each: the room holds all it may.
    for n in 0..MAX_ROOM_EPHEMERALS / MAX_AUTHOR_EPHEMERALS {
        for i in 0..MAX_AUTHOR_EPHEMERALS {
            let at = Timestamp(T.0 - 60_000 + i as u64 * 1000);
            let m = said(&sybil(n), &format!("buy {i}"), at);
            assert_eq!(store.insert(m).unwrap(), InsertOutcome::Inserted);
        }
    }
    assert_eq!(store.room_count(&tea), MAX_ROOM_EPHEMERALS);
    // sam, new, is taken, and relayed: room is made among the sybils.
    let (mut live, profiles) = live();
    let m = worked(&sam(), "tea anyone?");
    let held = Held {
        author: store.author_count(&tea, &sam().public()),
    };
    let arrival = Arrival {
        held,
        ..Arrival::live(T, Duration::from_secs(1))
    };
    assert_eq!(
        live.take_message(&genesis(), &profiles, &m, arrival),
        Taken::Relay
    );
    let gone = store.make_room(&tea, MAX_ROOM_EPHEMERALS);
    assert_eq!(gone.len(), 1);
    assert_eq!(
        store.insert_within(m.msg.clone(), Lifetime::MAX).unwrap(),
        InsertOutcome::Inserted
    );
    assert_eq!(store.room_count(&tea), MAX_ROOM_EPHEMERALS);
    assert_eq!(store.author_count(&tea, &sam().public()), 1);
    // The sybils push each other out from then on, never sam.
    for i in 0..200u64 {
        let n = (i % 100) as usize;
        let m = said(&sybil(n), &format!("again {i}"), Timestamp(T.0 + i));
        if store.author_count(&tea, &sybil(n).public()) >= MAX_AUTHOR_EPHEMERALS {
            continue;
        }
        store.make_room(&tea, MAX_ROOM_EPHEMERALS);
        store.insert(m).unwrap();
    }
    assert_eq!(store.author_count(&tea, &sam().public()), 1);
    assert_eq!(store.room_count(&tea), MAX_ROOM_EPHEMERALS);
}

#[test]
fn a_301_character_message_is_refused_in_a_public_room() {
    // 300 accented characters: 600 bytes, under the 4096 of the format.
    let longest = "é".repeat(300);
    assert_eq!(longest.chars().count(), 300);
    let ok = worked(&sam(), &longest);
    assert_eq!(ok.verify(&tea_id()), Ok(()));
    let too_long = worked(&sam(), &format!("{longest}e"));
    assert_eq!(too_long.verify(&tea_id()), Err(PublicMessageError::TooLong));
    let (mut live, profiles) = live();
    assert_eq!(take(&mut live, &profiles, &genesis(), &ok), Taken::Relay);
    assert!(matches!(
        take(&mut live, &profiles, &genesis(), &too_long),
        Taken::Drop(_)
    ));
}

#[test]
fn a_public_message_without_work_is_not_relayed() {
    let (mut live, profiles) = live();
    let mut without = worked(&sam(), "hello");
    without.work = Work::from_bytes(&[0; 24]);
    assert_eq!(without.verify(&tea_id()), Err(PublicMessageError::NoWork));
    assert!(matches!(
        take(&mut live, &profiles, &genesis(), &without),
        Taken::Drop(_)
    ));
    // Of someone whose profile is not known here: not relayed either.
    let stranger = worked(&yuki(), "hello");
    assert!(matches!(
        take(&mut live, &profiles, &genesis(), &stranger),
        Taken::Drop(_)
    ));
    // Each relayed once, and an author past 5 in 10 s is kept, not relayed.
    let first = worked(&sam(), "one");
    assert_eq!(take(&mut live, &profiles, &genesis(), &first), Taken::Relay);
    assert!(matches!(
        take(&mut live, &profiles, &genesis(), &first),
        Taken::Drop(_)
    ));
    for n in 0..4 {
        let m = worked(&sam(), &format!("more {n}"));
        assert_eq!(take(&mut live, &profiles, &genesis(), &m), Taken::Relay);
    }
    let sixth = worked(&sam(), "sixth");
    assert_eq!(take(&mut live, &profiles, &genesis(), &sixth), Taken::Keep);
}

#[test]
fn a_public_message_of_a_banned_author_is_not_relayed() {
    let (mut live, profiles) = live();
    let mut chain = chain();
    let head = chain.head();
    let banned = signed_after(&kenji(), head, ban(&mika(), "mika"));
    assert_eq!(chain.offer(banned, T), Applied::New);
    let state = chain.state().clone();
    let spam = worked(&mika(), "buy now");
    assert!(matches!(
        take(&mut live, &profiles, &state, &spam),
        Taken::Drop(_)
    ));
    let fine = worked(&sam(), "tea anyone?");
    assert_eq!(take(&mut live, &profiles, &state, &fine), Taken::Relay);
    // Nor are those banned counted present.
    let again = present_as(&mika(), "mika", Timestamp(T.0 + MINUTE));
    let mut profiles = profiles;
    assert!(
        live.offer_attendance(&again, &state, &mut profiles, T)
            .is_err()
    );
}

#[test]
fn an_attendance_without_profile_work_is_refused() {
    let (mut live, mut profiles) = (PublicLive::new(room()), ProfileWorks::new());
    let without = attendance_of(&yuki(), "yuki", ProfileWork::from_bytes(&[0; 24]), T);
    assert!(
        live.offer_attendance(&without, &genesis(), &mut profiles, T)
            .is_err()
    );
    assert!(live.present(T).is_empty());
    assert!(!profiles.knows(&yuki().public()));
    // A forged one neither.
    let mut forged = present_as(&yuki(), "yuki", T);
    forged.attendance.at = Timestamp(T.0 + 1);
    assert!(
        live.offer_attendance(&forged, &genesis(), &mut profiles, T)
            .is_err()
    );
    // Nor one of another room.
    let mut other = present_as(&yuki(), "yuki", T).attendance;
    other.room = ListingId([9; 32]);
    let other = SignedAttendance::sign(&yuki(), other);
    assert!(
        live.offer_attendance(&other, &genesis(), &mut profiles, T)
            .is_err()
    );
    assert!(live.present(T).is_empty());
    // With it: present, and the profile known from then on.
    let with = present_as(&yuki(), "yuki", T);
    assert_eq!(
        live.offer_attendance(&with, &genesis(), &mut profiles, T),
        Ok(())
    );
    assert!(profiles.knows(&yuki().public()));
    assert_eq!(live.present(T).len(), 1);
}

#[test]
fn the_present_count_follows_attendances() {
    let (mut live, mut profiles) = live();
    assert_eq!(live.present(T).len(), 4);
    let names: Vec<String> = live.present(T).iter().map(|a| a.nick.to_string()).collect();
    for name in ["kenji", "lina", "sam", "mika"] {
        assert!(names.contains(&name.to_owned()), "{names:?}");
    }
    // The same one again is nothing new; an older one neither.
    let again = present_as(&sam(), "sam", T);
    assert!(
        live.offer_attendance(&again, &genesis(), &mut profiles, T)
            .is_err()
    );
    // Every 5 min, sam and lina say they are still there; the others not.
    let mut now = T;
    for _ in 0..2 {
        now = Timestamp(now.0 + 5 * MINUTE);
        for (who, name) in [(sam(), "sam"), (lina(), "lina")] {
            let renewed = present_as(&who, name, now);
            assert_eq!(
                live.offer_attendance(&renewed, &genesis(), &mut profiles, now),
                Ok(())
            );
        }
    }
    assert_eq!(live.present(Timestamp(T.0 + 11 * MINUTE)).len(), 4);
    // 12 min after their last one, kenji and mika are no longer counted.
    let later = Timestamp(T.0 + 12 * MINUTE);
    live.expire(later);
    assert_eq!(live.present(later).len(), 2);
    assert_eq!(live.attendances(later).len(), 2);
    // One dated too far ahead counts for nothing.
    let ahead = present_as(&yuki(), "yuki", Timestamp(later.0 + 10 * MINUTE));
    assert!(
        live.offer_attendance(&ahead, &genesis(), &mut profiles, later)
            .is_err()
    );
    let shown = format!("{live:?} {:?}", live.present(later));
    for word in ["sam", "lina"] {
        assert!(!shown.contains(word), "{shown}");
    }
}

// Whole runtimes.

const FAST: KdfParams = KdfParams {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "correct horse battery";
const START: u64 = 1_800_000_000_000;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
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

struct Node {
    _dir: TempDir,
    me: PublicIdentity,
    transport: MemTransport,
    handle: RuntimeHandle,
    public: OnionAddress,
    directory: Vec<Entry>,
    rooms: Vec<PublicRoomView>,
    /// The texts received, by room.
    heard: Vec<(RoomId, String)>,
    errors: Vec<UserError>,
    /// Times told to slow down.
    slow_downs: usize,
    /// Ends of the signed mutes of this profile, as told.
    muted: Vec<Timestamp>,
    /// Bans suggested to this profile.
    suggested: Vec<PublicIdentity>,
    ignored: Vec<PublicIdentity>,
    /// Own messages told delivered, and refused.
    delivered: usize,
    refused: usize,
    /// Ephemeral messages taken off the view.
    expired: usize,
}

impl Node {
    async fn start(transport: MemTransport, name: &str, clock: TokioClock) -> Node {
        Node::create(transport, name, clock, true).await
    }

    /// A new profile; `worked`: its proof of work is done.
    async fn create(transport: MemTransport, name: &str, clock: TokioClock, worked: bool) -> Node {
        Node::create_as(transport, name, clock, worked, false).await
    }

    /// A new profile whose app sends at once, never waiting for its rate.
    async fn hasty(transport: MemTransport, name: &str, clock: TokioClock) -> Node {
        Node::create_as(transport, name, clock, true, true).await
    }

    async fn create_as(
        transport: MemTransport,
        name: &str,
        clock: TokioClock,
        worked: bool,
        hasty: bool,
    ) -> Node {
        akiba_proto::pow::fast_profile_work_for_tests();
        akiba_proto::pow::fast_request_work_for_tests();
        akiba_proto::pow::fast_message_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let nick = Nick::parse(name).unwrap();
        let (store, profile) = Profile::create(dir.path(), nick, PASSWORD, FAST).unwrap();
        let work = ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work).unwrap();
        drop(store);
        let me = profile.identity.public();
        Node::open_as(transport, dir, me, clock, worked, hasty).await
    }

    /// The profile of `me` in `dir`, online.
    async fn open(
        transport: MemTransport,
        dir: TempDir,
        me: PublicIdentity,
        clock: TokioClock,
        worked: bool,
    ) -> Node {
        Node::open_as(transport, dir, me, clock, worked, false).await
    }

    async fn open_as(
        transport: MemTransport,
        dir: TempDir,
        me: PublicIdentity,
        clock: TokioClock,
        worked: bool,
        hasty: bool,
    ) -> Node {
        let mut profile = Runtime::open(dir.path(), PASSWORD).unwrap();
        if !worked {
            profile.forget_profile_work_for_tests();
        }
        if hasty {
            profile.send_without_waiting_for_tests();
        }
        let mut handle = profile.start_with(transport.clone(), clock, FAST).unwrap();
        let wait = async {
            loop {
                match handle.events.recv().await.expect("runtime stopped") {
                    Event::PublicAddress(address) => return address,
                    _ => continue,
                }
            }
        };
        let public = timeout(s(60), wait).await.expect("no public address");
        Node {
            _dir: dir,
            me,
            transport,
            handle,
            public,
            directory: Vec::new(),
            rooms: Vec::new(),
            heard: Vec::new(),
            errors: Vec::new(),
            slow_downs: 0,
            muted: Vec::new(),
            suggested: Vec::new(),
            ignored: Vec::new(),
            delivered: 0,
            refused: 0,
            expired: 0,
        }
    }

    async fn command(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    fn drain(&mut self) {
        while let Ok(event) = self.handle.events.try_recv() {
            match event {
                Event::Directory(entries) => self.directory = entries,
                Event::PublicRooms(rooms) => self.rooms = rooms,
                Event::Message(view) => {
                    if let Body::Text(text) = &view.body {
                        self.heard.push((view.room, text.clone()));
                    }
                }
                Event::Error(error) => self.errors.push(error),
                Event::SlowDown { .. } => self.slow_downs += 1,
                Event::Muted { until, .. } => self.muted.push(until),
                Event::SuggestBan { who, .. } => self.suggested.push(who),
                Event::Ignored(ignored) => self.ignored = ignored,
                Event::Delivered(_) => self.delivered += 1,
                Event::Refused(_) => self.refused += 1,
                Event::Expired(_) => self.expired += 1,
                _ => {}
            }
        }
    }

    fn sees_online(&self, name: &str) -> bool {
        (self.directory.iter()).any(|e| e.listing.name.as_str() == name && e.online)
    }

    fn room(&self, name: &str) -> Option<&PublicRoomView> {
        self.rooms.iter().find(|r| r.name.as_str() == name)
    }

    fn heard(&self, text: &str) -> bool {
        self.heard.iter().any(|(_, t)| t == text)
    }

    async fn join(&self, name: &str) {
        let name = RoomName::parse(name).unwrap();
        self.command(Command::Join { name, owner: None }).await;
    }

    async fn say(&self, room: RoomId, text: &str) {
        self.say_as(room, MessageMode::default(), text).await;
    }

    async fn say_as(&self, room: RoomId, mode: MessageMode, text: &str) {
        self.command(Command::Send {
            to: Target::Room(room),
            mode,
            body: Body::Text(text.to_owned()),
        })
        .await;
    }

    async fn quit(self) {
        drop(self.stop().await);
    }

    /// Offline, its profile kept.
    async fn stop(self) -> (TempDir, PublicIdentity) {
        self.handle.commands.send(Command::Quit).await.unwrap();
        let mut handle = self.handle;
        while handle.events.recv().await.is_some() {}
        (self._dir, self.me)
    }
}

/// Paused time goes on, a second at a time, until `done` holds for every node
/// or `limit` has passed.
async fn wait_all(nodes: &mut [Node], limit: Duration, done: impl Fn(&Node) -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        tokio::time::sleep(s(1)).await;
        for node in nodes.iter_mut() {
            node.drain();
        }
        if nodes.iter().all(&done) {
            return true;
        }
    }
    false
}

fn paste(address: OnionAddress) -> Command {
    Command::PasteLobbyAddress(PastedAddress::from(address.to_string()))
}

fn create_tea() -> Command {
    Command::CreateRoom {
        name: RoomName::parse("#tea").unwrap(),
        kind: RoomKind::Public,
    }
}

const NAMES: [&str; 12] = [
    "kenji", "lina", "noor", "sam", "yuki", "orin", "mika", "tao", "sam2", "yuki2", "orin2",
    "lina2",
];

#[tokio::test(start_paused = true)]
async fn twelve_nodes_in_a_public_room_all_get_a_message() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut nodes = Vec::new();
    for name in NAMES {
        nodes.push(Node::start(net.transport(), name, clock.clone()).await);
    }
    for i in 1..nodes.len() {
        let before = nodes[i - 1].public;
        nodes[i].command(paste(before)).await;
    }
    nodes[0].command(create_tea()).await;
    assert!(wait_all(&mut nodes, s(180), |n| n.sees_online("tea")).await);
    for node in &nodes[1..] {
        node.join("#tea").await;
    }
    // Everyone in, and counted present by kenji.
    assert!(
        wait_all(&mut nodes, s(180), |n| n.room("tea").is_some()).await,
        "not everyone entered"
    );
    assert!(
        wait_all(&mut nodes[..1], s(600), |n| n
            .room("tea")
            .is_some_and(|r| r.present == 12))
        .await,
        "kenji does not count everyone: {:?}",
        nodes[0].room("tea")
    );
    let tea = nodes[0].room("tea").unwrap().room;
    nodes[5].say(tea, "the kettle is on").await;
    assert!(
        wait_all(&mut nodes, s(120), |n| n.heard("the kettle is on")).await,
        "not every node got the message: {:?}",
        nodes
            .iter()
            .map(|n| n.heard("the kettle is on"))
            .collect::<Vec<_>>()
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn nobody_enters_nor_writes_a_closed_public_room() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    lina.command(paste(kenji.public)).await;
    yuki.command(paste(lina.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = [kenji, lina, yuki];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes[1..2], s(120), |n| n
            .room("tea")
            .is_some_and(|r| r.open))
        .await
    );
    let tea = nodes[1].room("tea").unwrap().room;
    // kenji, its only owner or moderator, goes away: the room closes.
    let [kenji, lina, yuki] = nodes;
    kenji.quit().await;
    let mut nodes = [lina, yuki];
    assert!(
        wait_all(&mut nodes, s(5 * 60), |n| (n.directory.iter()).any(|e| e
            .listing
            .name
            .as_str()
            == "tea"
            && !e.online))
        .await
    );
    nodes[0].drain();
    nodes[0].errors.clear();
    nodes[0].say(tea, "anyone?").await;
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes, s(10), |n| n
            .errors
            .contains(&UserError::RoomClosed))
        .await,
        "not told: {:?}",
        nodes.iter().map(|n| n.errors.clone()).collect::<Vec<_>>()
    );
    assert!(nodes[1].room("tea").is_none());
    assert!(
        !nodes
            .iter()
            .any(|n| n.heard("anyone?") && n.room("tea").is_none())
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_newcomer_catches_up_the_last_24_h() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    lina.command(paste(kenji.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = vec![kenji, lina];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(wait_all(&mut nodes, s(120), |n| n.room("tea").is_some()).await);
    let tea = nodes[0].room("tea").unwrap().room;
    nodes[0].say(tea, "first pot").await;
    nodes[1].say(tea, "second pot").await;
    assert!(
        wait_all(&mut nodes, s(60), |n| n.heard("first pot")
            && n.heard("second pot"))
        .await
    );
    // Two hours later, yuki comes: what was said is there for her.
    wait_all(&mut nodes, s(2 * 3600), |_| false).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(nodes[1].public)).await;
    nodes.push(yuki);
    assert!(wait_all(&mut nodes[2..], s(120), |n| n.sees_online("tea")).await);
    nodes[2].join("#tea").await;
    assert!(
        wait_all(&mut nodes[2..], s(180), |n| n.heard("first pot")
            && n.heard("second pot"))
        .await,
        "yuki missed what was said: {:?}",
        nodes[2].heard
    );
    for node in nodes {
        node.quit().await;
    }
}

#[test]
fn many_new_profiles_push_out_only_the_least_recently_seen() {
    use akiba_core::public_room::MAX_PROFILES;
    let who = |n: usize| {
        let mut secret = [0u8; 32];
        secret[..8].copy_from_slice(&(n as u64).to_le_bytes());
        secret[31] = 1;
        Identity::from_secret_bytes(&secret).public()
    };
    let work = |n: usize| ProfileWork::from_bytes(&[u8::try_from(n % 251).unwrap(); 24]);
    let mut profiles = ProfileWorks::new();
    for n in 0..MAX_PROFILES {
        profiles.trust(&who(n), &work(n));
    }
    // The first comes back: seen again, its work not checked twice.
    assert!(profiles.check(&who(0), &ProfileWork::from_bytes(&[7; 24])));
    // The work first checked is the one kept.
    assert_eq!(profiles.work(&who(0)), Some(work(0)));
    // One more: only the least recently seen goes, not all.
    profiles.trust(&who(MAX_PROFILES), &work(MAX_PROFILES));
    assert!(profiles.knows(&who(0)));
    assert!(!profiles.knows(&who(1)));
    assert!(profiles.knows(&who(2)));
    assert!(profiles.knows(&who(MAX_PROFILES)));
    assert!(profiles.knows(&who(MAX_PROFILES - 1)));
    // An attacker with many more solved profiles still leaves the recent ones.
    for n in MAX_PROFILES + 1..MAX_PROFILES + 100 {
        profiles.trust(&who(n), &work(n));
    }
    assert!(profiles.knows(&who(MAX_PROFILES + 50)));
    assert!(!profiles.knows(&who(50)));
}

#[test]
fn only_the_chain_says_who_keeps_a_followed_room_open() {
    let (owner, lina) = (kenji().public(), lina().public());
    // An old listing still names lina; the chain took her role back.
    let mut listing = listing().listing;
    listing.moderators = vec![lina];
    let mut state = genesis();
    state.moderators = vec![];
    assert_eq!(public_staff(&listing, Some(&state)), vec![owner]);
    // A moderator of the chain counts, named by the listing or not.
    state.moderators = vec![lina];
    listing.moderators = vec![];
    assert_eq!(public_staff(&listing, Some(&state)), vec![owner, lina]);
    // A room not followed yet: the listing is all there is.
    listing.moderators = vec![lina];
    assert_eq!(public_staff(&listing, None), vec![owner, lina]);
}

#[tokio::test(start_paused = true)]
async fn writing_without_the_profile_work_is_refused_at_home() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::create(net.transport(), "kenji", clock.clone(), false).await;
    let lina = Node::start(net.transport(), "lina", clock).await;
    lina.command(paste(kenji.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = [kenji, lina];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(wait_all(&mut nodes, s(120), |n| n.room("tea").is_some()).await);
    let tea = nodes[0].room("tea").unwrap().room;
    nodes[0].say(tea, "too soon").await;
    assert!(
        wait_all(&mut nodes[..1], s(10), |n| n
            .errors
            .contains(&UserError::ProfileWorkPending))
        .await,
        "not told: {:?}",
        nodes[0].errors
    );
    // Not shown as sent, and nobody gets it.
    wait_all(&mut nodes, s(60), |_| false).await;
    assert!(!nodes.iter().any(|n| n.heard("too soon")));
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_moderator_alone_keeps_a_public_room_open() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    lina.command(paste(kenji.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = vec![kenji, lina];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(wait_all(&mut nodes, s(120), |n| n.room("tea").is_some()).await);
    let tea = nodes[0].room("tea").unwrap().room;
    let op = RoomOp::Op(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    // kenji lists the room again, naming lina.
    let lina_id = nodes[1].me;
    assert!(
        wait_all(&mut nodes, s(300), |n| (n.directory.iter()).any(|e| e
            .listing
            .name
            .as_str()
            == "tea"
            && e.listing.moderators.contains(&lina_id)))
        .await,
        "the listing does not name lina"
    );
    // kenji goes: lina's beacons keep the room open, past the 3 min.
    let kenji = nodes.remove(0);
    kenji.quit().await;
    wait_all(&mut nodes, s(5 * 60), |_| false).await;
    assert!(nodes[0].room("tea").is_some_and(|r| r.open));
    assert!(nodes[0].sees_online("tea"));
    // sam comes, through lina only: he enters and writes.
    let sam = Node::start(net.transport(), "sam", clock).await;
    sam.command(paste(nodes[0].public)).await;
    nodes.push(sam);
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n.sees_online("tea")).await,
        "sam does not see the room open"
    );
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n
            .room("tea")
            .is_some_and(|r| r.open))
        .await,
        "sam is not in an open room: {:?}",
        nodes[1].errors
    );
    nodes[1].say(tea, "hello lina").await;
    assert!(
        wait_all(&mut nodes[..1], s(120), |n| n.heard("hello lina")).await,
        "lina did not get it: {:?}",
        nodes[1].errors
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn permanent_messages_are_served_after_a_restart_as_history_says() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    lina.command(paste(kenji.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = vec![kenji, lina];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(wait_all(&mut nodes, s(120), |n| n.room("tea").is_some()).await);
    let tea = nodes[0].room("tea").unwrap().room;
    nodes[0]
        .say_as(tea, MessageMode::Permanent, "old recipe")
        .await;
    assert!(wait_all(&mut nodes, s(60), |n| n.heard("old recipe")).await);
    // A day and an hour later.
    wait_all(&mut nodes, s(25 * 3600), |_| false).await;
    nodes[0]
        .say_as(tea, MessageMode::Permanent, "new recipe")
        .await;
    assert!(wait_all(&mut nodes, s(60), |n| n.heard("new recipe")).await);
    // lina goes, kenji starts again: only his log is left to serve.
    let lina = nodes.remove(1);
    lina.quit().await;
    let kenji = nodes.remove(0);
    let (dir, me) = kenji.stop().await;
    let kenji = Node::open(net.transport(), dir, me, clock.clone(), true).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(kenji.public)).await;
    let mut nodes = vec![kenji, yuki];
    assert!(wait_all(&mut nodes[1..], s(180), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n.heard("new recipe")).await,
        "yuki missed the permanent message: {:?}",
        nodes[1].heard
    );
    // History off: older than 24 h, not fetched.
    wait_all(&mut nodes, s(6 * 60), |_| false).await;
    assert!(!nodes[1].heard("old recipe"));
    // History on: it comes.
    let history = RoomOp::History(true);
    nodes[0]
        .command(Command::ChangeRoom {
            room: tea,
            op: history,
        })
        .await;
    assert!(
        wait_all(&mut nodes[1..], s(10 * 60), |n| n.heard("old recipe")).await,
        "history on, yuki still lacks the old message"
    );
    for node in nodes {
        node.quit().await;
    }
}

/// kenji makes #tea, lina enters it: the two of them, and the room.
async fn kenji_and_lina_in_tea(net: &MemNetwork, clock: &TokioClock) -> (Vec<Node>, RoomId) {
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    lina.command(paste(kenji.public)).await;
    kenji.command(create_tea()).await;
    let mut nodes = vec![kenji, lina];
    assert!(wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(wait_all(&mut nodes, s(120), |n| n.room("tea").is_some()).await);
    let tea = nodes[0].room("tea").unwrap().room;
    (nodes, tea)
}

/// Until the listing of #tea names `who` among those who keep it open.
async fn wait_named(nodes: &mut [Node], who: PublicIdentity) -> bool {
    wait_all(nodes, s(300), |n| {
        (n.directory.iter())
            .any(|e| e.listing.name.as_str() == "tea" && e.listing.moderators.contains(&who))
    })
    .await
}

/// sam comes through `host` alone, enters #tea and writes: `host` gets it.
async fn sam_enters_through(net: &MemNetwork, clock: TokioClock, host: Node, tea: RoomId) {
    let sam = Node::start(net.transport(), "sam", clock).await;
    sam.command(paste(host.public)).await;
    let mut nodes = vec![host, sam];
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n.sees_online("tea")).await,
        "sam does not see the room open"
    );
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n
            .room("tea")
            .is_some_and(|r| r.open))
        .await,
        "sam is not in an open room: {:?}",
        nodes[1].errors
    );
    nodes[1].say(tea, "hello there").await;
    assert!(
        wait_all(&mut nodes[..1], s(120), |n| n.heard("hello there")).await,
        "the host did not get it: {:?}",
        nodes[1].errors
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_moderator_restarted_alone_keeps_a_public_room_open() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let op = RoomOp::Op(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    let lina_id = nodes[1].me;
    assert!(
        wait_named(&mut nodes, lina_id).await,
        "the listing does not name lina"
    );
    // kenji goes, then lina starts again: her own record keeps the listing.
    nodes.remove(0).quit().await;
    let (dir, me) = nodes.remove(0).stop().await;
    let lina = Node::open(net.transport(), dir, me, clock.clone(), true).await;
    let mut nodes = vec![lina];
    wait_all(&mut nodes, s(5 * 60), |_| false).await;
    assert!(
        nodes[0].room("tea").is_some_and(|r| r.open),
        "the room is closed after lina's restart"
    );
    sam_enters_through(&net, clock, nodes.remove(0), tea).await;
}

#[tokio::test(start_paused = true)]
async fn a_permanent_message_reaches_a_newcomer_once_its_author_is_gone() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    nodes[1]
        .say_as(tea, MessageMode::Permanent, "lina's recipe")
        .await;
    assert!(wait_all(&mut nodes, s(60), |n| n.heard("lina's recipe")).await);
    // lina goes: only kenji is left to serve her message, and her work. Her
    // attendance times out first: it cannot give her work to yuki.
    nodes.remove(1).quit().await;
    wait_all(&mut nodes, s(13 * 60), |_| false).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(nodes[0].public)).await;
    nodes.push(yuki);
    assert!(wait_all(&mut nodes[1..], s(180), |n| n.sees_online("tea")).await);
    nodes[1].join("#tea").await;
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n.heard("lina's recipe")).await,
        "yuki missed lina's message: {:?}",
        nodes[1].heard
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_owner_keeps_a_public_room_open() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let owned = |nodes: &[Node]| {
        let of = |n: &Node| n.room("tea").is_some_and(|r| r.owned);
        nodes.iter().map(of).collect::<Vec<_>>()
    };
    assert_eq!(owned(&nodes), [true, false]);
    let op = RoomOp::Transfer(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    let lina_id = nodes[1].me;
    assert!(
        wait_named(&mut nodes, lina_id).await,
        "the listing does not name the new owner"
    );
    assert!(
        wait_all(&mut nodes, s(60), |n| n
            .room("tea")
            .is_some_and(|r| r.owned == (n.me == lina_id)))
        .await
    );
    // kenji goes: lina, the owner now, keeps the room open.
    nodes.remove(0).quit().await;
    wait_all(&mut nodes, s(5 * 60), |_| false).await;
    assert!(
        nodes[0].room("tea").is_some_and(|r| r.open),
        "the room is closed with its new owner online"
    );
    sam_enters_through(&net, clock, nodes.remove(0), tea).await;
}

/// `name` comes through `host`, enters #tea and is seen present by those in
/// `nodes`.
async fn enters_tea(nodes: &mut Vec<Node>, visitor: Node, host: usize) {
    visitor.command(paste(nodes[host].public)).await;
    nodes.push(visitor);
    let last = nodes.len() - 1;
    assert!(
        wait_all(&mut nodes[last..], s(180), |n| n.sees_online("tea")).await,
        "the visitor does not see the room open"
    );
    nodes[last].join("#tea").await;
    let count = nodes.len();
    assert!(
        wait_all(nodes, s(180), |n| n
            .room("tea")
            .is_some_and(|r| r.open && r.present == count))
        .await,
        "not all present: {:?}",
        nodes.iter().map(|n| n.room("tea")).collect::<Vec<_>>()
    );
}

fn cups(node: &Node, tag: &str, n: usize) -> usize {
    (0..n).filter(|i| node.heard(&format!("{tag} {i}"))).count()
}

#[tokio::test(start_paused = true)]
async fn the_author_app_waits_instead_of_sending_a_refused_message() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    for n in 0..8 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    // Five go out at once; the others wait for the rate, not refused.
    assert!(
        wait_all(&mut nodes[..1], s(8), |n| cups(n, "cup", 8) >= 5).await,
        "the first five did not come"
    );
    assert_eq!(
        cups(&nodes[0], "cup", 8),
        5,
        "lina's app sent past its rate"
    );
    assert!(
        wait_all(&mut nodes[..1], s(60), |n| cups(n, "cup", 8) == 8).await,
        "the held messages never came: {:?}",
        nodes[1].errors
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_author_is_warned_at_the_limit() {
    assert_eq!(
        akiba_core::spam::SLOW_DOWN,
        "Slow down: you'll be muted for 12 h if this continues"
    );
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    for n in 0..5 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    wait_all(&mut nodes, s(3), |_| false).await;
    assert_eq!(nodes[1].slow_downs, 0, "warned within the rate");
    nodes[1].say(tea, "cup 5").await;
    assert!(
        wait_all(&mut nodes[1..], s(3), |n| n.slow_downs == 1).await,
        "lina was not warned"
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_signed_mute_is_applied_by_every_node() {
    // Every node refuses the messages of someone muted in the chain.
    let mut chain = chain();
    let until = mute_until(T);
    let mute = signed_after(
        &kenji(),
        chain.head(),
        RoomOp::Mute {
            who: mika().public(),
            until,
        },
    );
    assert_eq!(chain.offer(mute, T), Applied::New);
    let state = chain.state().clone();
    for _node in ["lina", "sam"] {
        let (mut live, profiles) = live();
        let m = worked(&mika(), "buy now");
        assert_eq!(
            take(&mut live, &profiles, &state, &m),
            Taken::Drop(Dropped::Silenced)
        );
        let fine = worked(&sam(), "tea anyone?");
        assert_eq!(take(&mut live, &profiles, &state, &fine), Taken::Relay);
    }
    // Over the network: mika, through lina only, is told; her app, hasty or
    // modified, sends all the same, and nobody takes it.
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let op = RoomOp::Op(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    let lina_id = nodes[1].me;
    assert!(
        wait_named(&mut nodes, lina_id).await,
        "the listing does not name lina"
    );
    let mika = Node::hasty(net.transport(), "mika", clock.clone()).await;
    net.set_apart(&mika.transport, &nodes[0].transport, true);
    enters_tea(&mut nodes, mika, 1).await;
    nodes[2].say(tea, "hello").await;
    assert!(
        wait_all(&mut nodes[..2], s(60), |n| n.heard("hello")).await,
        "mika's message did not go through lina"
    );
    let who = nodes[2].me;
    nodes[0].command(Command::Mute { room: tea, who }).await;
    assert!(
        wait_all(&mut nodes[2..], s(120), |n| !n.muted.is_empty()).await,
        "mika was not told"
    );
    let sent = nodes[2].delivered;
    nodes[2].say(tea, "buy now").await;
    assert!(
        wait_all(&mut nodes[2..], s(10), |n| n.delivered == sent + 1).await,
        "mika's app did not send it: {:?}",
        nodes[2].errors
    );
    wait_all(&mut nodes, s(30), |_| false).await;
    for (n, node) in nodes[..2].iter().enumerate() {
        assert!(!node.heard("buy now"), "node {n} took it");
    }
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_message_is_refused_once_its_author_is_muted() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    for n in 0..5 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    assert!(
        wait_all(&mut nodes[..1], s(8), |n| cups(n, "cup", 5) == 5).await,
        "the first five did not come"
    );
    // Ten more: held 10 s, then 20 s, for the rate.
    for n in 5..15 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    let who = nodes[1].me;
    nodes[0].command(Command::Mute { room: tea, who }).await;
    assert!(
        wait_all(&mut nodes[1..], s(60), |n| !n.muted.is_empty()).await,
        "lina was not told"
    );
    wait_all(&mut nodes, s(40), |_| false).await;
    let lina = &nodes[1];
    assert_eq!(lina.delivered + lina.refused, 15, "{:?}", lina.errors);
    assert!(
        lina.refused >= 5,
        "held messages went out: {}",
        lina.delivered
    );
    assert!(
        (lina.errors.iter()).any(|e| matches!(e, UserError::Muted { .. })),
        "{:?}",
        lina.errors
    );
    assert!((10..15).all(|n| !nodes[0].heard(&format!("cup {n}"))));
    // Written once she knows: refused at once.
    let errors = nodes[1].errors.len();
    nodes[1].say(tea, "cup late").await;
    assert!(
        wait_all(&mut nodes[1..], s(10), |n| n.errors[errors..]
            .iter()
            .any(|e| matches!(e, UserError::Muted { .. })))
        .await,
        "lina's app sent it: {:?}",
        nodes[1].errors
    );
    wait_all(&mut nodes, s(10), |_| false).await;
    assert!(!nodes[0].heard("cup late"));
    assert_eq!(nodes[1].delivered + nodes[1].refused, 15);
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_permanent_message_refused_for_a_new_rule_keeps_the_others() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    for n in 0..5 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    assert!(
        wait_all(&mut nodes[..1], s(8), |n| cups(n, "cup", 5) == 5).await,
        "the first five did not come"
    );
    // A permanent one, then eight ephemeral ones: all held for the rate.
    nodes[1].say_as(tea, MessageMode::Permanent, "recipe").await;
    for n in 5..13 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    // Meanwhile, kenji keeps ephemeral messages only.
    let op = RoomOp::EphemeralOnly(Some(Timestamp(START)));
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    wait_all(&mut nodes, s(60), |_| false).await;
    let lina = &nodes[1];
    assert_eq!(lina.refused, 1, "{:?}", lina.errors);
    assert_eq!(lina.delivered, 13);
    assert!(
        lina.errors.contains(&UserError::EphemeralOnly),
        "{:?}",
        lina.errors
    );
    assert!(!nodes[0].heard("recipe"));
    assert_eq!(cups(&nodes[0], "cup", 13), 13);
    for node in nodes {
        node.quit().await;
    }
}

/// lina writes three ephemeral messages and a permanent one in #tea, then
/// kenji signs `op` against her: he takes her ephemeral ones off, and only
/// them.
async fn kenji_purges_lina(op: impl FnOnce(RoomId, PublicIdentity) -> Command) {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    for n in 0..3 {
        nodes[1].say(tea, &format!("cup {n}")).await;
    }
    nodes[1].say_as(tea, MessageMode::Permanent, "recipe").await;
    assert!(
        wait_all(&mut nodes[..1], s(30), |n| cups(n, "cup", 3) == 3
            && n.heard("recipe"))
        .await,
        "kenji did not get them"
    );
    assert_eq!(nodes[0].expired, 0);
    let lina = nodes[1].me;
    nodes[0].command(op(tea, lina)).await;
    assert!(
        wait_all(&mut nodes[..1], s(30), |n| n.expired == 3).await,
        "kenji still shows them: {}",
        nodes[0].expired
    );
    wait_all(&mut nodes, s(10), |_| false).await;
    assert_eq!(nodes[0].expired, 3, "more than her ephemeral ones went");
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_ban_purges_the_target_s_held_messages() {
    kenji_purges_lina(|room, who| Command::ChangeRoom {
        room,
        op: RoomOp::Ban {
            who,
            nick: Nick::parse("lina").unwrap(),
        },
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_signed_mute_purges_the_target_s_held_messages() {
    kenji_purges_lina(|room, who| Command::Mute { room, who }).await;
}

#[tokio::test(start_paused = true)]
async fn a_ban_is_never_automatic() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let mika = Node::hasty(net.transport(), "mika", clock.clone()).await;
    enters_tea(&mut nodes, mika, 0).await;
    let mika = nodes[2].me;
    // A first flood: past the rate, not relayed, shown.
    for n in 0..7 {
        nodes[2].say(tea, &format!("spam {n}")).await;
    }
    assert!(
        wait_all(&mut nodes[..1], s(10), |n| cups(n, "spam", 7) == 7).await,
        "kenji did not get the first flood"
    );
    // A second, within the hour: 12 h of silence at kenji's, and lina's,
    // from its sixth message on. None comes after it yet.
    wait_all(&mut nodes, s(15), |_| false).await;
    for n in 0..6 {
        nodes[2].say(tea, &format!("flood {n}")).await;
    }
    wait_all(&mut nodes, s(10), |_| false).await;
    assert!(cups(&nodes[0], "flood", 6) < 6, "kenji took all the flood");
    assert!(
        nodes[0].suggested.is_empty(),
        "suggested before the silence"
    );
    // mika keeps on: kenji, the owner, is told once; lina, a visitor, never.
    for n in 0..20 {
        nodes[2].say(tea, &format!("still {n}")).await;
        wait_all(&mut nodes, s(1), |_| false).await;
    }
    assert_eq!(nodes[0].suggested, vec![mika]);
    assert!(nodes[1].suggested.is_empty());
    assert_eq!(cups(&nodes[0], "still", 20), 0);
    assert_eq!(cups(&nodes[1], "still", 20), 0);
    // Nobody signed a ban: 12 h later, mika writes again.
    wait_all(&mut nodes, s(12 * 3600 + 60), |_| false).await;
    nodes[2].say(tea, "sorry").await;
    assert!(
        wait_all(&mut nodes[..2], s(60), |n| n.heard("sorry")).await,
        "mika is still silenced, or banned"
    );
    assert!(nodes[2].muted.is_empty(), "a mute was signed");
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_ignored_author_is_not_relayed_in_a_public_room() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    // A moderator: her beacon lets sam in without kenji.
    let op = RoomOp::Op(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    let lina_id = nodes[1].me;
    assert!(
        wait_named(&mut nodes, lina_id).await,
        "the listing does not name lina"
    );
    let yuki = Node::start(net.transport(), "yuki", clock.clone()).await;
    enters_tea(&mut nodes, yuki, 0).await;
    // sam reaches lina only.
    let sam = Node::start(net.transport(), "sam", clock.clone()).await;
    net.set_apart(&sam.transport, &nodes[0].transport, true);
    net.set_apart(&sam.transport, &nodes[2].transport, true);
    enters_tea(&mut nodes, sam, 1).await;
    nodes[3].say(tea, "first cup").await;
    assert!(
        wait_all(&mut nodes[..3], s(60), |n| n.heard("first cup")).await,
        "sam's message did not go through lina"
    );
    let sam = nodes[3].me;
    nodes[1].command(Command::Ignore(sam)).await;
    assert!(wait_all(&mut nodes[1..2], s(10), |n| n.ignored == vec![sam]).await);
    nodes[3].say(tea, "second cup").await;
    wait_all(&mut nodes, s(120), |_| false).await;
    for (n, node) in nodes[..3].iter().enumerate() {
        assert!(!node.heard("second cup"), "node {n} got it");
    }
    // Ignored no more: relayed again.
    nodes[1].command(Command::Unignore(sam)).await;
    assert!(wait_all(&mut nodes[1..2], s(10), |n| n.ignored.is_empty()).await);
    nodes[3].say(tea, "third cup").await;
    assert!(
        wait_all(&mut nodes[..3], s(60), |n| n.heard("third cup")).await,
        "sam is still ignored"
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_owner_of_a_public_room_cannot_leave_it_until_it_is_handed_over() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let refused = |n: &Node| (n.errors.iter()).any(|e| matches!(e, UserError::OwnerCannotLeave));
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(
        wait_all(&mut nodes[..1], s(30), refused).await,
        "the owner was let go: {:?}",
        nodes[0].errors
    );
    assert!(nodes[0].room("tea").is_some());

    let op = RoomOp::Transfer(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    let lina_id = nodes[1].me;
    assert!(
        wait_all(&mut nodes, s(60), |n| n
            .room("tea")
            .is_some_and(|r| r.owned == (n.me == lina_id)))
        .await
    );
    // lina, the owner now, is the one held.
    nodes[1].command(Command::LeaveRoom(tea)).await;
    assert!(
        wait_all(&mut nodes[1..], s(30), refused).await,
        "the new owner was let go: {:?}",
        nodes[1].errors
    );
    assert!(nodes[1].room("tea").is_some());
    // kenji, who listed the room, may leave once lina is seen to have it.
    wait_all(&mut nodes, s(3 * 60), |_| false).await;
    nodes[0].errors.clear();
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(
        wait_all(&mut nodes[..1], s(30), |n| n.room("tea").is_none()).await,
        "the former owner cannot leave: {:?}",
        nodes[0].errors
    );
    for node in nodes {
        node.quit().await;
    }
}

fn handover_pending(n: &Node) -> bool {
    (n.errors.iter()).any(|e| matches!(e, UserError::HandoverPending))
}

#[tokio::test(start_paused = true)]
async fn a_former_owner_cannot_leave_before_the_handover_has_gone_out() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    let lina_id = nodes[1].me;
    let (dir, me) = nodes.remove(1).stop().await;
    let op = RoomOp::Transfer(lina_id);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(
        wait_all(&mut nodes, s(30), handover_pending).await,
        "kenji left with the handover only at home: {:?}",
        nodes[0].errors
    );
    wait_all(&mut nodes, s(5 * 60), |_| false).await;
    nodes[0].errors.clear();
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(wait_all(&mut nodes, s(30), handover_pending).await);
    assert!(nodes[0].room("tea").is_some());

    // lina is back: she gets it, and kenji may go.
    let lina = Node::open(net.transport(), dir, me, clock, true).await;
    lina.command(paste(nodes[0].public)).await;
    nodes.push(lina);
    assert!(
        wait_all(&mut nodes[1..], s(10 * 60), |n| n
            .room("tea")
            .is_some_and(|r| r.owned))
        .await,
        "lina did not get the room"
    );
    wait_all(&mut nodes, s(3 * 60), |_| false).await;
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(
        wait_all(&mut nodes[..1], s(30), |n| n.room("tea").is_none()).await,
        "kenji cannot leave: {:?}",
        nodes[0].errors
    );
    for node in nodes {
        node.quit().await;
    }
}

/// kenji's #tea handed to lina, both knowing it.
async fn hand_tea_to_lina(nodes: &mut [Node], tea: RoomId) {
    let lina_id = nodes[1].me;
    let op = RoomOp::Transfer(lina_id);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    assert!(wait_named(nodes, lina_id).await);
    wait_all(nodes, s(3 * 60), |_| false).await;
}

/// lina goes; yuki, who comes through kenji alone, sees #tea offline.
async fn nothing_announced_by_kenji(mut nodes: Vec<Node>, net: &MemNetwork, clock: TokioClock) {
    nodes.remove(1).quit().await;
    wait_all(&mut nodes, s(5 * 60), |_| false).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    yuki.command(paste(nodes[0].public)).await;
    nodes.push(yuki);
    let tea = |n: &Node| {
        (n.directory.iter())
            .find(|e| e.listing.name.as_str() == "tea")
            .map(|e| e.online)
    };
    assert!(wait_all(&mut nodes[1..], s(180), |n| tea(n).is_some()).await);
    wait_all(&mut nodes, s(2 * 60), |_| false).await;
    assert_eq!(tea(&nodes[1]), Some(false), "kenji still announces #tea");
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_former_owner_who_left_announces_the_room_no_more() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    hand_tea_to_lina(&mut nodes, tea).await;
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(wait_all(&mut nodes[..1], s(30), |n| n.room("tea").is_none()).await);
    nothing_announced_by_kenji(nodes, &net, clock).await;
}

#[tokio::test(start_paused = true)]
async fn a_room_left_by_its_former_owner_does_not_come_back() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    hand_tea_to_lina(&mut nodes, tea).await;
    nodes[0].command(Command::LeaveRoom(tea)).await;
    assert!(wait_all(&mut nodes[..1], s(30), |n| n.room("tea").is_none()).await);
    let signed = |n: &Node| {
        (n.directory.iter())
            .find(|e| e.listing.name.as_str() == "tea")
            .map(|e| e.listing.signed_at)
    };
    let before = signed(&nodes[0]);
    nodes.remove(1).quit().await;
    // Past the time a listing is signed again.
    for _ in 0..8 * 24 * 60 {
        tokio::time::sleep(s(60)).await;
        nodes.iter_mut().for_each(Node::drain);
    }
    assert!(nodes[0].room("tea").is_none(), "the room came back");
    assert_eq!(signed(&nodes[0]), before, "kenji signed the listing again");
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_former_owner_deopped_announces_the_room_no_more() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea) = kenji_and_lina_in_tea(&net, &clock).await;
    hand_tea_to_lina(&mut nodes, tea).await;
    let op = RoomOp::Deop(nodes[0].me);
    nodes[1]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    wait_all(&mut nodes, s(3 * 60), |_| false).await;
    nothing_announced_by_kenji(nodes, &net, clock).await;
}

#[tokio::test(start_paused = true)]
async fn a_public_room_is_entered_by_its_listing_among_namesakes() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock).await;
    lina.command(paste(kenji.public)).await;
    // Two rooms of one owner: the name and the fingerprint tell nothing.
    kenji.command(create_tea()).await;
    kenji.command(create_tea()).await;
    let mut nodes = vec![kenji, lina];
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| {
            let teas = n.directory.iter().filter(|e| e.online);
            teas.filter(|e| e.listing.name.as_str() == "tea").count() == 2
        })
        .await,
        "two rooms are not listed: {:?}",
        nodes[1].directory
    );
    let ids: Vec<_> = (nodes[1].directory.iter()).map(|e| e.listing.id).collect();
    let owner = Some(nodes[0].me.fingerprint());
    let name = RoomName::parse("#tea").unwrap();
    nodes[1].command(Command::Join { name, owner }).await;
    assert!(
        wait_all(&mut nodes[1..], s(30), |n| (n.errors.iter())
            .any(|e| matches!(e, UserError::AmbiguousRoom(_))))
        .await
    );
    // Whichever of the two is pointed at is the one entered.
    nodes[1].command(Command::JoinListing(ids[1])).await;
    assert!(
        wait_all(&mut nodes[1..], s(180), |n| n.room("tea").is_some()).await,
        "not entered: {:?}",
        nodes[1].errors
    );
    let entered: Vec<_> = nodes[1].rooms.iter().map(|r| r.listing).collect();
    assert_eq!(entered, [ids[1]]);
    for node in nodes {
        node.quit().await;
    }
}

// Operations held already: no effect a second time.

/// A room link to a node, held by the test itself.
struct Wire {
    stream: DuplexStream,
    link: PublicLink,
    clock: TokioClock,
}

impl Wire {
    async fn room(
        net: &MemNetwork,
        clock: &TokioClock,
        me: &Identity,
        room: ListingId,
        to: OnionAddress,
    ) -> Wire {
        let mut stream = (net.transport())
            .connect_once(&to, IsolationToken::fresh(), s(30))
            .await
            .unwrap();
        let (mut auth, frames) = PublicClientAuth::room(me, room, to);
        for frame in frames {
            write_frame(&mut stream, &frame).await.unwrap();
        }
        let link = loop {
            let frame = timeout(s(30), read_frame(&mut stream)).await;
            let step = auth.on_frame(me, &frame.unwrap().unwrap()).unwrap();
            if let Some(send) = step.send {
                write_frame(&mut stream, &send).await.unwrap();
            }
            if let Some(link) = step.link {
                break link;
            }
        };
        Wire {
            stream,
            link,
            clock: clock.clone(),
        }
    }

    async fn send(&mut self, body: PublicBody) {
        let frame = self.link.seal(&body).unwrap();
        write_frame(&mut self.stream, &frame).await.unwrap();
    }

    /// The next branch of operations sent on the link.
    async fn branch(&mut self) -> Vec<SignedPublicOp> {
        let mut branch = Vec::new();
        loop {
            let frame = timeout(s(30), read_frame(&mut self.stream)).await;
            let frame = frame.expect("no operations").expect("link cut");
            if let PublicBody::Ops(ops) = self.link.open(self.clock.mono(), &frame).unwrap() {
                let last = ops.len() < MAX_PUBLIC_BATCH;
                branch.extend(ops);
                if last {
                    return branch;
                }
            }
        }
    }
}

/// kenji makes sam, whom the test plays, a moderator of #tea, then kicks lina,
/// who joins again. Returns sam and the chain as lina holds it.
async fn lina_kicked_and_back(
    net: &MemNetwork,
    clock: &TokioClock,
) -> (Vec<Node>, RoomId, Wire, Vec<SignedPublicOp>) {
    let (mut nodes, tea) = kenji_and_lina_in_tea(net, clock).await;
    let op = RoomOp::Op(sam().public());
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    wait_all(&mut nodes, s(10), |_| false).await;
    let op = RoomOp::Kick(nodes[1].me);
    nodes[0]
        .command(Command::ChangeRoom { room: tea, op })
        .await;
    wait_all(&mut nodes, s(20), |_| false).await;
    nodes[1].join("#tea").await;
    wait_all(&mut nodes, s(6 * 60), |_| false).await;
    nodes[1].say(tea, "back again").await;
    assert!(
        wait_all(&mut nodes[..1], s(60), |n| n.heard("back again")).await,
        "lina is not back: {:?}",
        nodes[1].errors
    );
    let listing = nodes[1].room("tea").unwrap().listing;
    let mut wire = Wire::room(net, clock, &sam(), listing, nodes[1].public).await;
    let (seq, hash) = (0, [0; 32]);
    wire.send(PublicBody::Head { seq, hash }).await;
    let held = wire.branch().await;
    assert_eq!(held.len(), 2);
    (nodes, tea, wire, held)
}

/// A topic signed by sam in the place after `before`.
fn sams_topic(before: &SignedPublicOp, at: Timestamp) -> SignedPublicOp {
    let sam = sam();
    SignedPublicOp::sign(
        &sam,
        PublicOp {
            room: before.op.room,
            seq: before.op.seq + 1,
            prev: before.hash(),
            op: topic("green tea"),
            author: sam.public(),
            at,
        },
    )
}

/// lina is in the session still: what she writes goes out and reaches kenji.
async fn lina_is_still_in(nodes: &mut [Node], tea: RoomId) {
    wait_all(nodes, s(15), |_| false).await;
    nodes[1].say(tea, "still here").await;
    assert!(
        wait_all(&mut nodes[..1], s(60), |n| n.heard("still here")).await,
        "lina was put out again: {:?}",
        nodes[1].errors
    );
}

#[tokio::test(start_paused = true)]
async fn a_branch_over_an_old_kick_does_not_put_the_one_back_out_again() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea, mut wire, mut branch) = lina_kicked_and_back(&net, &clock).await;
    // The operations she holds, the kick among them, and a new one.
    let new = sams_topic(&branch[1], clock.wall());
    branch.push(new);
    wire.send(PublicBody::Ops(branch)).await;
    assert!(
        wait_all(&mut nodes[1..], s(30), |n| n
            .room("tea")
            .is_some_and(|r| r.topic.as_str() == "green tea"))
        .await,
        "the new operation was not taken"
    );
    lina_is_still_in(&mut nodes, tea).await;
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_branch_that_loses_does_not_put_the_one_back_out_again() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let (mut nodes, tea, mut wire, held) = lina_kicked_and_back(&net, &clock).await;
    // A moderator's operation in the place of the kick: the owner's wins.
    let theirs = sams_topic(&held[0], clock.wall());
    wire.send(PublicBody::Ops(vec![held[0].clone(), theirs]))
        .await;
    // The branch kept is sent back.
    assert_eq!(wire.branch().await, held[1..]);
    lina_is_still_in(&mut nodes, tea).await;
    for node in nodes {
        node.quit().await;
    }
}

#[test]
fn a_message_refused_as_stale_comes_back_by_the_catch_up() {
    let (mut live, profiles) = live();
    let old = worked(&sam(), "old news");
    let at = Timestamp(T.0 + 5 * MINUTE + 1000);
    let taken = take_at(&mut live, &profiles, &genesis(), &old, at);
    assert_eq!(taken, Taken::Drop(Dropped::Stale));
    let caught_up = Arrival {
        live: false,
        ..Arrival::live(at, Duration::from_secs(2))
    };
    let taken = live.take_message(&genesis(), &profiles, &old, caught_up);
    assert_eq!(taken, Taken::Keep);
}
