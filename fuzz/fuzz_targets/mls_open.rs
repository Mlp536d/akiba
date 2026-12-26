#![no_main]
//! `DmGroup::open` and `RoomGroup::open` on arbitrary bytes, against one fixed
//! conversation group and one fixed room of two.

use std::cell::RefCell;

use akiba_mls::MlsError;
use akiba_mls::card::MemberCard;
use akiba_mls::dm::DmGroup;
use akiba_mls::room::RoomGroup;
use akiba_proto::identity::{Identity, Nick};
use akiba_proto::message::Timestamp;
use akiba_proto::room::{RoomName, RoomOp};
use libfuzzer_sys::fuzz_target;

fn lina_group() -> DmGroup {
    let kenji = Identity::from_secret_bytes(&[1; 32]);
    let lina = Identity::from_secret_bytes(&[2; 32]);
    let (pending, key_package) = DmGroup::start_join(&lina).expect("key package");
    let (_kenji_group, welcome) = DmGroup::create(&kenji, &key_package, None).expect("group");
    pending
        .finish(&lina, &welcome, kenji.public())
        .expect("join")
}

fn card(nick: &str) -> MemberCard {
    MemberCard {
        nick: Nick::parse(nick).expect("nick"),
        onion: [3; 32],
        client_key: [4; 32],
    }
}

/// lina, added by kenji to `#den`.
fn lina_room() -> RoomGroup {
    let kenji = Identity::from_secret_bytes(&[1; 32]);
    let lina = Identity::from_secret_bytes(&[2; 32]);
    let name = RoomName::parse("#den").expect("name");
    let mut room = RoomGroup::create(&kenji, card("kenji"), name, Timestamp(0)).expect("room");
    let (pending, key_package) =
        RoomGroup::start_join(&lina, card("lina"), room.room()).expect("kp");
    let add = RoomOp::Add {
        who: lina.public(),
        at: Timestamp(0),
        by_phrase: false,
    };
    let own = room
        .commit_op(&kenji, add, Some(&key_package))
        .expect("add");
    pending
        .finish(&lina, &own.welcome.expect("welcome"), kenji.public())
        .expect("join")
}

thread_local! {
    static LINA: RefCell<DmGroup> = RefCell::new(lina_group());
    static LINA_ROOM: RefCell<RoomGroup> = RefCell::new(lina_room());
}

fuzz_target!(|data: &[u8]| {
    // libFuzzer aborts on any panic; a caught one would show up here.
    LINA.with(|lina| {
        let result = lina.borrow_mut().open(data);
        assert!(!matches!(
            result,
            Err(MlsError::Internal | MlsError::Broken)
        ));
    });
    LINA_ROOM.with(|lina| {
        let result = lina.borrow_mut().open(data);
        assert!(!matches!(
            result,
            Err(MlsError::Internal | MlsError::Broken)
        ));
    });
});
