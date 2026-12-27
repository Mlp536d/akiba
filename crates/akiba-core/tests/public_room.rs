//! The state of a public room: a chain of signed operations, the same on every
//! node whatever the order they arrive in (plan 5, decision 17).

use std::path::Path;

use akiba_core::public_room::{Applied, Invalid, MAX_PUBLIC_OPS, PublicChain};
use akiba_core::rooms::{PublicRoomBook, RoomError};
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::listing::{Listing, ListingId, ListingKind, SignedListing};
use akiba_proto::message::Timestamp;
use akiba_proto::pow::Work;
use akiba_proto::public::{PublicOp, SignedPublicOp};
use akiba_proto::room::{OpRefusal, RoomName, RoomOp, RoomState, Topic, mute_until};
use akiba_store::kdf::KdfParams;
use akiba_store::store::EncryptedStore;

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
            kept: Box::new(by_kenji.clone()),
            dropped: vec![by_lina.clone(), after_lina.clone()],
        }
    );
    // The second kept kenji's: what came after lost.
    assert_eq!(
        first[1][1],
        Applied::Conflict {
            kept: Box::new(by_kenji.clone()),
            dropped: vec![by_noor.clone()],
        }
    );
    // The op on top of lina's has no place before hers.
    assert_eq!(first[2][1], Applied::Invalid(Invalid::BrokenPrev));
    // The third: lina, appointed first, wins over noor; then kenji over lina.
    assert_eq!(
        first[2][2],
        Applied::Conflict {
            kept: Box::new(by_lina.clone()),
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
    assert_eq!(*kept, his);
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
        &noor(),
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
            kept: Box::new(his.clone()),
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
