//! Operations of a public room: any input either decodes or is refused, never
//! panics, and what decodes encodes back to the same value within its bound.
//! A decoded operation is offered to a chain as it is, then signed again by its
//! owner at its head. The input is also read three bytes at a time as changes
//! made by the owner, two moderators or a participant, at any place of the
//! chain: offering them never panics, what is proposed again after a conflict
//! is taken, the state stays a public one, the chain reads back from its
//! genesis, and another node given every operation in the reverse order ends
//! with the same chain.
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

fuzz_target!(|data: &[u8]| {
    let mut chain = fresh();
    let mut offered: Vec<SignedPublicOp> = Vec::new();

    if let Ok(op) = SignedPublicOp::decode(data) {
        let bytes = op.encode();
        assert!(bytes.len() <= MAX_PUBLIC_OP_BYTES);
        assert!(SignedPublicOp::decode(&bytes) == Ok(op.clone()));
        assert!(op.op.seq >= 1);
        let _ = op.verify();
        let _ = op.hash();
        let _ = chain.offer(op.clone(), NOW);
        let mut inner = op.op;
        inner.room = ROOM;
        inner.seq = 1;
        inner.prev = genesis_hash(&ROOM, &genesis());
        inner.author = people()[0].public();
        let signed = SignedPublicOp::sign(&people()[0], inner);
        let _ = chain.offer(signed.clone(), NOW);
        offered.push(signed);
    }

    for chunk in data.chunks_exact(3).take(MAX_CHANGES) {
        let [kind, who, place] = [chunk[0], chunk[1], chunk[2]];
        let author = &people()[usize::from(who & 0x03)];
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
        offered.push(signed.clone());
        if let Applied::Conflict { dropped, .. } = chain.offer(signed, NOW) {
            for me in people() {
                for again in chain.propose_again(me, &dropped) {
                    offered.push(again.clone());
                    assert!(chain.offer(again, NOW) == Applied::New);
                }
            }
        }
        assert!(chain.state().is_valid_public());
    }
    check(&chain);

    // Another node, given everything in the reverse order, again and again
    // as a catch-up would, until nothing moves.
    let mut other = fresh();
    loop {
        let head = other.head();
        for op in offered.iter().rev() {
            let _ = other.offer(op.clone(), NOW);
        }
        if other.head() == head {
            break;
        }
    }
    assert!(other.head() == chain.head());
    assert!(other.state() == chain.state());
});
