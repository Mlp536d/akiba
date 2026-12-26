//! Room states: any input either decodes or is refused, never panics, and what
//! decodes encodes back to the same value. Two leading bytes pick a change and
//! who makes it; applying it to the decoded state never panics, and what it gives
//! decodes again.
#![no_main]

use akiba_proto::identity::Nick;
use akiba_proto::message::Timestamp;
use akiba_proto::room::{RoomOp, RoomState, Topic, mute_until};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&[kind, pick], bytes)) = data.split_first_chunk::<2>() else {
        return;
    };
    let Ok(state) = RoomState::decode(bytes) else {
        return;
    };
    assert!(RoomState::decode(&state.encode()) == Ok(state.clone()));

    // Everyone the state names: members, former members, banned people.
    let mut people: Vec<_> = state.members.iter().map(|m| m.who).collect();
    people.extend(state.former.iter().copied());
    people.extend(state.bans.iter().map(|b| b.who));
    if people.is_empty() {
        return;
    }
    let author = people[usize::from(pick & 0x0f) % people.len()];
    let who = people[usize::from(pick >> 4) % people.len()];
    let op = match kind % 14 {
        0 => RoomOp::Add {
            who,
            at: Timestamp(u64::from(kind)),
            by_phrase: kind & 0x80 != 0,
        },
        1 => RoomOp::Kick(who),
        2 => RoomOp::Ban {
            who,
            nick: Nick::parse("orin").expect("valid nick"),
        },
        3 => RoomOp::Unban(who),
        4 => RoomOp::Op(who),
        5 => RoomOp::Deop(who),
        6 => RoomOp::Transfer(who),
        7 => RoomOp::Abandon,
        8 => RoomOp::Topic(Topic::parse("tea").expect("valid topic")),
        9 => RoomOp::EphemeralOnly((kind & 0x80 != 0).then_some(Timestamp(1))),
        10 => RoomOp::History(kind & 0x80 != 0),
        12 => RoomOp::ModeratorRequired(kind & 0x80 != 0),
        // The date of the mute from the input: any value, the rules refuse
        // what they must.
        13 => RoomOp::Mute {
            who,
            until: match bytes.first_chunk::<8>() {
                Some(at) if kind & 0x80 != 0 => Timestamp(u64::from_le_bytes(*at)),
                _ => mute_until(Timestamp(u64::from(pick))),
            },
        },
        _ => RoomOp::Leave(who),
    };
    if let Ok(next) = state.apply(author, &op) {
        assert!(RoomState::decode(&next.encode()) == Ok(next));
    }
});
