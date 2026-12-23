#![no_main]
//! `DmGroup::open` on arbitrary bytes, against one fixed conversation group.

use std::cell::RefCell;

use akiba_mls::MlsError;
use akiba_mls::dm::DmGroup;
use akiba_proto::identity::Identity;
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

thread_local! {
    static LINA: RefCell<DmGroup> = RefCell::new(lina_group());
}

fuzz_target!(|data: &[u8]| {
    LINA.with(|lina| {
        let mut lina = lina.borrow_mut();
        let result = lina.open(data);
        // libFuzzer aborts on any panic; a caught one would show up here.
        assert!(!matches!(
            result,
            Err(MlsError::Internal | MlsError::Broken)
        ));
    });
});
