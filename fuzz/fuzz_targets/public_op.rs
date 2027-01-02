//! Operations of a public room: any input either decodes or is refused, never
//! panics, and what decodes encodes back to the same value within its bound.
//! A decoded operation is offered to a chain as it is and as a branch, then
//! signed again by its owner at its head. The input is also read three bytes
//! at a time as changes made by the owner, two moderators or a participant, on
//! one of three nodes, at any place of its chain, and now and then a node
//! takes another's chain as a branch: offering never panics, what is proposed
//! again after a conflict is taken, the state stays a public one, each chain
//! reads back from its genesis, and the nodes swapping their chains end alike,
//! as does a fourth given them in the reverse order.
#![no_main]

use std::sync::OnceLock;

use akiba_core::public_room::{Applied, PublicChain};
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::listing::ListingId;
use akiba_proto::message::{Lifetime, Timestamp};
use akiba_proto::public::{MAX_PUBLIC_OP_BYTES, PublicOp, SignedPublicOp, genesis_hash};
use akiba_proto::room::{RoomName, RoomOp, RoomState, Topic, mute_until};
use libfuzzer_sys::fuzz_target;

const NOW: Timestamp = Timestamp(1_800_000_000_000);
const ROOM: ListingId = ListingId([7; 32]);
/// Changes read from one input at most: every one is offered again until
/// nothing moves, and each offer may check a signature.
const MAX_CHANGES: usize = 24;

/// kenji (owner), lina, noor, sam.
fn people() -> &'static [Identity; 4] {
    static PEOPLE: OnceLock<[Identity; 4]> = OnceLock::new();
    PEOPLE.get_or_init(|| [1u8, 2, 3, 4].map(|n| Identity::from_secret_bytes(&[n; 32])))
}

fn genesis() -> RoomState {
    let name = RoomName::parse("tea-house").expect("valid name");
    RoomState::public(name, people()[0].public())
}

fn fresh() -> PublicChain {
    PublicChain::new(ROOM, genesis()).expect("a public genesis")
}

fn change(kind: u8, who: u8) -> RoomOp {
    let target = people()[usize::from(who >> 4) % 4].public();
    let at = Timestamp(NOW.0 - u64::from(kind) * 1000);
    match kind % 15 {
        0 => RoomOp::Add {
            who: target,
            at,
            by_phrase: false,
        },
        1 => RoomOp::Kick(target),
        2 => RoomOp::Ban {
            who: target,
            nick: Nick::parse("mika").expect("valid nick"),
        },
        3 => RoomOp::Unban(target),
        4 | 5 => RoomOp::Op(target),
        6 => RoomOp::Deop(target),
        7 => RoomOp::Transfer(target),
        8 => RoomOp::Abandon,
        9 => RoomOp::Topic(
            Topic::parse(if kind & 0x80 == 0 { "tea" } else { "oolong" }).expect("valid topic"),
        ),
        10 => RoomOp::EphemeralOnly((kind & 0x80 != 0).then_some(at)),
        11 => RoomOp::History(kind & 0x80 != 0),
        12 => RoomOp::MaxLifetime(if kind & 0x80 == 0 {
            Lifetime::H1
        } else {
            Lifetime::H24
        }),
        13 => RoomOp::Leave(target),
        _ => RoomOp::Mute {
            who: target,
            until: mute_until(at),
        },
    }
}

fn check(chain: &PublicChain) {
    assert!(chain.state().is_valid_public());
    let ops = chain.since(0);
    assert!(chain.head().0 == ops.len() as u64);
    let restored = PublicChain::restore(ROOM, genesis(), ops).expect("a chain reads back");
    assert!(restored.head() == chain.head());
    assert!(restored.state() == chain.state());
}

/// Each node offered the chain of each other, until nothing moves: true if
/// they all end alike within `rounds`.
fn sync(nodes: &mut [PublicChain], rounds: usize) -> bool {
    for _ in 0..rounds {
        let heads: Vec<_> = nodes.iter().map(PublicChain::head).collect();
        for from in 0..nodes.len() {
            let branch = nodes[from].since(0);
            for to in (0..nodes.len()).filter(|&to| to != from) {
                let _ = nodes[to].offer_branch(branch.clone(), NOW);
            }
        }
        let now: Vec<_> = nodes.iter().map(PublicChain::head).collect();
        if now == heads && now.iter().all(|h| *h == now[0]) {
            return true;
        }
    }
    false
}

fuzz_target!(|data: &[u8]| {
    let mut nodes = vec![fresh(), fresh(), fresh()];

    if let Ok(op) = SignedPublicOp::decode(data) {
        let bytes = op.encode();
        assert!(bytes.len() <= MAX_PUBLIC_OP_BYTES);
        assert!(SignedPublicOp::decode(&bytes) == Ok(op.clone()));
        assert!(op.op.seq >= 1);
        let _ = op.verify();
        let _ = op.hash();
        let _ = nodes[0].offer(op.clone(), NOW);
        let _ = nodes[0].offer_branch(vec![op.clone(), op.clone()], NOW);
        let mut inner = op.op;
        inner.room = ROOM;
        inner.seq = 1;
        inner.prev = genesis_hash(&ROOM, &genesis());
        inner.author = people()[0].public();
        let signed = SignedPublicOp::sign(&people()[0], inner);
        let _ = nodes[0].offer(signed, NOW);
    }

    // Each change made on one of three nodes, at any place of its chain;
    // now and then a node takes the chain of the next one, as a branch.
    for chunk in data.chunks_exact(3).take(MAX_CHANGES) {
        let [kind, who, place] = [chunk[0], chunk[1], chunk[2]];
        let author = &people()[usize::from(who & 0x03)];
        let at_node = usize::from((who >> 2) & 0x03) % nodes.len();
        let chain = &nodes[at_node];
        let ops = chain.since(0);
        let k = usize::from(place) % (ops.len() + 1);
        let prev = match k.checked_sub(1) {
            Some(i) => ops[i].hash(),
            None => genesis_hash(&ROOM, &genesis()),
        };
        let op = change(kind, who);
        let at = match &op {
            RoomOp::Mute { until, .. } => Timestamp(until.0 - 12 * 3_600_000),
            _ => Timestamp(NOW.0 - u64::from(place)),
        };
        let signed = SignedPublicOp::sign(
            author,
            PublicOp {
                room: ROOM,
                seq: k as u64 + 1,
                prev,
                op,
                author: author.public(),
                at,
            },
        );
        let chain = &mut nodes[at_node];
        if let Applied::Conflict { dropped, .. } = chain.offer(signed, NOW) {
            for me in people() {
                for again in chain.propose_again(me, &dropped) {
                    assert!(chain.offer(again, NOW) == Applied::New);
                }
            }
        }
        assert!(chain.state().is_valid_public());
        if kind & 0x40 != 0 {
            let from = (at_node + 1) % nodes.len();
            let branch = nodes[from].since(0);
            let _ = nodes[at_node].offer_branch(branch, NOW);
            assert!(nodes[at_node].state().is_valid_public());
        }
    }
    for node in &nodes {
        check(node);
    }

    // Swapping their chains, the three end alike; so does a fourth given
    // their chains of before, in the reverse order.
    let before: Vec<_> = nodes.iter().map(|node| node.since(0)).collect();
    assert!(sync(&mut nodes, 8), "the nodes do not agree");
    let mut other = fresh();
    for _ in 0..8 {
        for branch in before.iter().rev() {
            let _ = other.offer_branch(branch.clone(), NOW);
        }
    }
    assert!(other.head() == nodes[0].head());
    assert!(other.state() == nodes[0].state());
});
