//! The directory of listed rooms: its rules without I/O, then whole runtimes
//! over the in-memory network. Tokio's clock is paused.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod secrets;

use akiba_core::directory::peers::{
    Candidates, LobbyStep, MAX_CANDIDATES, MAX_PER_SOURCE, Pooled, Source, addresses, choose,
    lobby_peers_due, relayed,
};
use akiba_core::directory::{
    BEACON_INTERVAL, Directory, Entry, LISTING_TTL, MAX_ANNOUNCERS, MAX_ENTRIES, MAX_PER_OWNER,
    Offer, Reason,
};
use akiba_core::events::{
    ADDRESS_BUSY, Command, Event, ExchangeOutcome, NO_ONE_ANSWERED, PastedAddress, PhraseText,
    UserError,
};
use akiba_core::framing::read_frame;
use akiba_core::rooms::RoomKind;
use akiba_core::runtime::{Runtime, RuntimeHandle};
use akiba_messages::clock::Clock;
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::listing::{Beacon, Listing, ListingId, ListingKind, SignedBeacon, SignedListing};
use akiba_proto::message::{RoomId, Timestamp};
use akiba_proto::pow::{Work, fast_request_work_for_tests};
use akiba_proto::presence::PRESENCE_TIMEOUT;
use akiba_proto::public::{
    MAX_PEERS, OnionKey, PublicBody, Purpose, XWING_PUBLIC_LEN, XWingPublic,
};
use akiba_proto::room::{RoomName, RoomOp, Topic};
use akiba_proto::session::MAX_LOBBY_PEERS;
use akiba_store::kdf::KdfParams;
use akiba_store::profile::Profile;
use akiba_tor::mem::{MemNetwork, MemTransport};
use akiba_tor::{IsolationToken, OnionAddress, OnionIdentity, OnionService, Transport};
use tempfile::TempDir;
use tokio::time::{Instant, timeout};

const T: Timestamp = Timestamp(1_800_000_000_000);

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap()
}

/// `d` after `t`.
fn after(t: Timestamp, d: Duration) -> Timestamp {
    Timestamp(t.0 + ms(d))
}

fn person(n: u16) -> Identity {
    let mut seed = [0u8; 32];
    seed[..2].copy_from_slice(&n.to_le_bytes());
    seed[2] = 1;
    Identity::from_secret_bytes(&seed)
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

fn orin() -> Identity {
    person(5)
}

fn draft(owner: &Identity, id: u8, at: Timestamp) -> Listing {
    let salt = [id; 32];
    let moderators = [lina().public(), noor().public()];
    Listing {
        id: ListingId::derive(&owner.public(), &salt),
        salt,
        kind: ListingKind::Public,
        name: RoomName::parse("#tea").unwrap(),
        topic: Topic::parse("green and black").unwrap(),
        owner: owner.public(),
        owner_nick: Nick::parse("kenji").unwrap(),
        moderators: moderators
            .into_iter()
            .filter(|m| *m != owner.public())
            .collect(),
        signed_at: at,
        work: Work::from_bytes(&[0u8; 24]),
    }
}

fn listed(owner: &Identity, id: u8, at: Timestamp) -> SignedListing {
    fast_request_work_for_tests();
    SignedListing::solve_and_sign(owner, draft(owner, id, at))
}

fn address(n: u8) -> OnionKey {
    OnionKey::from_bytes(&Identity::from_secret_bytes(&[n; 32]).public().to_bytes()).unwrap()
}

fn beacon(by: &Identity, listing: &SignedListing, at: Timestamp) -> SignedBeacon {
    SignedBeacon::sign(
        by,
        Beacon {
            id: listing.listing.id,
            by: by.public(),
            at,
            address: address(by.public().to_bytes()[0]),
            contact_key: XWingPublic([5u8; XWING_PUBLIC_LEN]),
            present: match listing.listing.kind {
                ListingKind::Public => Some(2),
                ListingKind::Listed => None,
            },
        },
    )
}

fn ids(entries: &[Entry]) -> HashSet<ListingId> {
    entries.iter().map(|e| e.listing.id).collect()
}

#[test]
fn a_listing_without_work_is_refused() {
    fast_request_work_for_tests();
    let mut directory = Directory::new();
    let unsolved = SignedListing::sign(&kenji(), draft(&kenji(), 1, T));
    assert_eq!(
        directory.offer_listing(unsolved, T),
        Offer::Refused(Reason::BadWork)
    );
    // The work of another listing does not count either.
    let other = listed(&kenji(), 2, T);
    let mut moved = draft(&kenji(), 1, T);
    moved.work = other.listing.work;
    let moved = SignedListing::sign(&kenji(), moved);
    assert_eq!(
        directory.offer_listing(moved, T),
        Offer::Refused(Reason::BadWork)
    );
    assert!(directory.entries(T).is_empty());
    let good = listed(&kenji(), 1, T);
    assert_eq!(directory.offer_listing(good.clone(), T), Offer::New);
    // Seen again, from another neighbour: nothing new.
    assert_eq!(directory.offer_listing(good, T), Offer::Old);
    assert_eq!(directory.entries(T).len(), 1);
}

#[test]
fn a_listing_signed_by_someone_else_than_the_owner_is_refused() {
    fast_request_work_for_tests();
    let mut directory = Directory::new();
    // mika signs a listing in kenji's name.
    let mika = person(50);
    let mut forged = draft(&kenji(), 1, T);
    let challenge = forged.challenge(akiba_proto::PROTOCOL_VERSION);
    forged.work = akiba_proto::pow::solve(&challenge, akiba_proto::pow::Effort::Request);
    let forged = SignedListing::sign(&mika, forged);
    assert_eq!(
        directory.offer_listing(forged, T),
        Offer::Refused(Reason::BadSignature)
    );
    assert!(directory.entries(T).is_empty());

    // kenji's identifier is made from his key: mika copying it, with his
    // salt or her own, gets no listing of hers accepted, held or not.
    let kenjis = listed(&kenji(), 1, T);
    for held in [false, true] {
        if held {
            assert_eq!(directory.offer_listing(kenjis.clone(), T), Offer::New);
        }
        for salt in [kenjis.listing.salt, [9u8; 32]] {
            let mut squat = draft(&mika, 9, after(T, s(60)));
            squat.id = kenjis.listing.id;
            squat.salt = salt;
            let squat = SignedListing::solve_and_sign(&mika, squat);
            assert_eq!(
                SignedListing::decode(&squat.encode()),
                Err(akiba_proto::wire::WireError::Malformed)
            );
            assert_eq!(
                directory.offer_listing(squat, after(T, s(60))),
                Offer::Refused(Reason::Malformed)
            );
        }
        let entries = directory.entries(after(T, s(60)));
        assert_eq!(entries.len(), usize::from(held));
        assert!(entries.iter().all(|e| e.listing.owner == kenji().public()));
    }
    // From the future: refused past the skew.
    let ahead = listed(&kenji(), 1, after(T, s(6 * 60)));
    assert_eq!(
        directory.offer_listing(ahead, T),
        Offer::Refused(Reason::Future)
    );
    // Signed again, later: it replaces the first.
    let mut topic = draft(&kenji(), 1, after(T, s(60)));
    topic.topic = Topic::parse("oolong only").unwrap();
    let topic = SignedListing::solve_and_sign(&kenji(), topic);
    assert_eq!(directory.offer_listing(topic, after(T, s(60))), Offer::New);
    let entries = directory.entries(after(T, s(60)));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].listing.topic.as_str(), "oolong only");
    // The older copy is not taken back.
    assert_eq!(directory.offer_listing(kenjis, after(T, s(60))), Offer::Old);
}

#[test]
fn a_beacon_from_a_plain_member_is_refused() {
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    // Nothing is known of a room before its listing.
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, T), T),
        Offer::Refused(Reason::UnknownListing)
    );
    assert_eq!(directory.offer_listing(tea.clone(), T), Offer::New);
    // sam is not named in the listing.
    assert_eq!(
        directory.offer_beacon(beacon(&sam(), &tea, T), T),
        Offer::Refused(Reason::NotAnnouncer)
    );
    // A moderator's says in kenji's name what kenji did not sign.
    let mut claimed = beacon(&lina(), &tea, T);
    claimed.beacon.by = kenji().public();
    assert_eq!(
        directory.offer_beacon(claimed, T),
        Offer::Refused(Reason::BadSignature)
    );
    assert_eq!(
        directory.offer_beacon(beacon(&lina(), &tea, T), T),
        Offer::New
    );
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, T), T),
        Offer::New
    );
    let entries = directory.entries(T);
    assert!(entries[0].online);
    let by: HashSet<PublicIdentity> = entries[0].announcers.iter().map(|b| b.by).collect();
    assert_eq!(by, HashSet::from([kenji().public(), lina().public()]));
    assert_eq!(directory.peers().len(), 2);

    // A listed private room shows no count of those present.
    let mut private = draft(&kenji(), 2, T);
    private.kind = ListingKind::Listed;
    let private = SignedListing::solve_and_sign(&kenji(), private);
    assert_eq!(directory.offer_listing(private.clone(), T), Offer::New);
    let mut counted = beacon(&kenji(), &private, T);
    counted.beacon.present = Some(4);
    let counted = SignedBeacon::sign(&kenji(), counted.beacon);
    assert_eq!(
        directory.offer_beacon(counted, T),
        Offer::Refused(Reason::Malformed)
    );
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &private, T), T),
        Offer::New
    );

    // A beacon from the future, or one already too old to say anything.
    assert_eq!(
        directory.offer_beacon(beacon(&noor(), &tea, after(T, s(6 * 60))), T),
        Offer::Refused(Reason::Future)
    );
    let late = after(T, PRESENCE_TIMEOUT);
    assert_eq!(
        directory.offer_beacon(beacon(&noor(), &tea, T), late),
        Offer::Old
    );
}

#[test]
fn a_room_without_beacon_for_3_min_is_offline_but_listed() {
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    assert_eq!(directory.offer_listing(tea.clone(), T), Offer::New);
    assert!(!directory.entries(T)[0].online);
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, T), T),
        Offer::New
    );
    let just = after(T, PRESENCE_TIMEOUT - Duration::from_millis(1));
    assert!(directory.entries(just)[0].online);
    directory.expire(just);
    assert!(directory.entries(just)[0].online);

    let gone = after(T, PRESENCE_TIMEOUT);
    let entries = directory.entries(gone);
    assert_eq!(entries.len(), 1);
    assert!(!entries[0].online);
    assert!(entries[0].announcers.is_empty());
    directory.expire(gone);
    assert_eq!(directory.entries(gone).len(), 1);
    assert!(directory.peers().is_empty());
    // A moderator back online opens it again.
    let back = beacon(&noor(), &tea, gone);
    assert_eq!(directory.offer_beacon(back, gone), Offer::New);
    assert!(directory.entries(gone)[0].online);
}

#[test]
fn a_listing_older_than_30_days_is_dropped() {
    assert_eq!(LISTING_TTL, s(30 * 24 * 60 * 60));
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    assert_eq!(directory.offer_listing(tea.clone(), T), Offer::New);
    let last = after(T, LISTING_TTL - Duration::from_millis(1));
    assert_eq!(directory.entries(last).len(), 1);
    let end = after(T, LISTING_TTL);
    assert!(directory.entries(end).is_empty());
    directory.expire(end);
    assert!(directory.entries(last).is_empty());
    // Received again once that old: refused.
    let mut fresh = Directory::new();
    assert_eq!(
        fresh.offer_listing(tea, end),
        Offer::Refused(Reason::Expired)
    );
    assert!(fresh.entries(end).is_empty());
}

#[test]
fn a_fourth_listing_of_the_same_owner_replaces_the_oldest() {
    assert_eq!(MAX_PER_OWNER, 3);
    let mut directory = Directory::new();
    let now = after(T, s(600));
    let rooms: Vec<SignedListing> = (1..=3)
        .map(|n| listed(&kenji(), n, after(T, s(u64::from(n) * 60))))
        .collect();
    for room in &rooms {
        assert_eq!(directory.offer_listing(room.clone(), now), Offer::New);
    }
    // Older than the three: not taken.
    let oldest = listed(&kenji(), 4, T);
    assert_eq!(directory.offer_listing(oldest, now), Offer::Old);
    assert_eq!(directory.entries(now).len(), 3);
    // The most recent wins: the oldest of the three leaves.
    let newest = listed(&kenji(), 5, after(T, s(300)));
    assert_eq!(directory.offer_listing(newest.clone(), now), Offer::New);
    let held = ids(&directory.entries(now));
    let expected = HashSet::from([rooms[1].listing.id, rooms[2].listing.id, newest.listing.id]);
    assert_eq!(held, expected);
    // Others own their own three.
    let linas = listed(&lina(), 1, T);
    assert_eq!(directory.offer_listing(linas, now), Offer::New);
    assert_eq!(directory.entries(now).len(), 4);
}

/// `count` listings, one owner each, the `n`th signed at `at(n)`.
fn many(count: u16, at: impl Fn(u16) -> Timestamp + Sync) -> Vec<SignedListing> {
    let make = |n: u16| listed(&person(100 + n), 1, at(n));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u16;
    let mut all: Vec<(u16, SignedListing)> = std::thread::scope(|scope| {
        let make = &make;
        let workers: Vec<_> = (0..threads)
            .map(|w| {
                scope.spawn(move || {
                    (1..=count)
                        .filter(|n| n % threads == w)
                        .map(|n| (n, make(n)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        (workers.into_iter())
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    all.sort_by_key(|(n, _)| *n);
    all.into_iter().map(|(_, l)| l).collect()
}

#[test]
fn a_flood_pushes_out_neither_the_rooms_present_nor_those_followed() {
    fast_request_work_for_tests();
    let earlier = Timestamp(T.0 - 24 * 3600 * 1000);
    // Dated ahead, as far as is taken: it counts as signed now.
    let flood = many(MAX_ENTRIES as u16, |_| after(T, s(240)));
    let mut directory = Directory::new();
    let present = listed(&kenji(), 1, earlier);
    assert_eq!(directory.offer_listing(present.clone(), T), Offer::New);
    let by_kenji = beacon(&kenji(), &present, T);
    assert_eq!(directory.offer_beacon(by_kenji, T), Offer::New);
    let followed = listed(&lina(), 1, earlier);
    assert_eq!(directory.offer_followed(followed.clone(), T), Offer::New);

    for listing in flood {
        directory.offer_listing(listing, T);
    }
    assert_eq!(directory.len(), MAX_ENTRIES);
    let held = ids(&directory.entries(T));
    assert!(held.contains(&present.listing.id), "a room present left");
    assert!(held.contains(&followed.listing.id), "a room followed left");
    // A date ahead counts as now: a listing signed now ties with it, and this
    // one wins the tie by its identifier.
    let now_one = listed(&sam(), 1, T);
    assert_eq!(directory.offer_listing(now_one, T), Offer::New);
    // One followed comes back into a full book, however old.
    let back = listed(&noor(), 1, earlier);
    assert_eq!(directory.offer_listing(back.clone(), T), Offer::Old);
    assert_eq!(directory.offer_followed(back.clone(), T), Offer::New);
    assert!(ids(&directory.entries(T)).contains(&back.listing.id));
    assert_eq!(directory.len(), MAX_ENTRIES);
}

/// [`many`], each with the beacon of its owner at `heard`.
fn beaconed(count: u16, at: Timestamp, heard: Timestamp) -> Vec<(SignedListing, SignedBeacon)> {
    (many(count, |_| at).into_iter().zip(1..=count))
        .map(|(l, n)| {
            let b = beacon(&person(100 + n), &l, heard);
            (l, b)
        })
        .collect()
}

/// Offers the listings of a flood, each with its beacon.
fn flood(directory: &mut Directory, entries: Vec<(SignedListing, SignedBeacon)>, now: Timestamp) {
    for (listing, by_owner) in entries {
        directory.offer_listing(listing, now);
        directory.offer_beacon(by_owner, now);
    }
}

#[test]
fn a_flood_with_beacons_pushes_out_no_room_followed() {
    fast_request_work_for_tests();
    let earlier = Timestamp(T.0 - 24 * 3600 * 1000);
    let mut directory = Directory::new();
    let followed = listed(&lina(), 1, earlier);
    assert_eq!(directory.offer_followed(followed.clone(), T), Offer::New);
    flood(&mut directory, beaconed(MAX_ENTRIES as u16, T, T), T);
    assert_eq!(directory.len(), MAX_ENTRIES);
    assert!(ids(&directory.entries(T)).contains(&followed.listing.id));

    // Unfollowed, it is an ordinary entry: with no beacon, the first to leave.
    directory.unfollow(&followed.listing.id);
    assert!(ids(&directory.entries(T)).contains(&followed.listing.id));
    let next = listed(&sam(), 1, T);
    assert_eq!(directory.offer_listing(next, T), Offer::New);
    assert!(!ids(&directory.entries(T)).contains(&followed.listing.id));
}

#[test]
fn a_room_followed_enters_a_full_book_of_beaconed_entries_however_old() {
    fast_request_work_for_tests();
    let mut directory = Directory::new();
    flood(&mut directory, beaconed(MAX_ENTRIES as u16, T, T), T);
    let before = ids(&directory.entries(T));
    let old = listed(&lina(), 1, Timestamp(T.0 - 24 * 3600 * 1000));
    assert_eq!(directory.offer_listing(old.clone(), T), Offer::Old);
    assert_eq!(directory.offer_followed(old.clone(), T), Offer::New);
    assert_eq!(directory.len(), MAX_ENTRIES);
    let held = ids(&directory.entries(T));
    assert!(held.contains(&old.listing.id));
    assert_eq!(before.difference(&held).count(), 1);
}

#[test]
fn a_book_of_followed_entries_refuses_every_other_one() {
    fast_request_work_for_tests();
    let mut directory = Directory::new();
    let mut followed = many(MAX_ENTRIES as u16 + 1, |n| {
        after(T, s(u64::from(n.min(200))))
    })
    .into_iter();
    let now = after(T, s(600));
    let first: Vec<SignedListing> = followed.by_ref().take(MAX_ENTRIES).collect();
    for listing in &first {
        assert_eq!(directory.offer_followed(listing.clone(), now), Offer::New);
    }
    let newer = listed(&sam(), 1, now);
    assert_eq!(directory.offer_listing(newer, now), Offer::Old);
    // One followed, older than every one held, is not taken either.
    let older = listed(&sam(), 2, T);
    assert_eq!(directory.offer_followed(older, now), Offer::Old);
    // Between followed ones, the oldest signature leaves first.
    let last = followed.next().unwrap();
    assert_eq!(directory.offer_followed(last, now), Offer::New);
    assert_eq!(directory.len(), MAX_ENTRIES);
    let held = ids(&directory.entries(now));
    assert!(!held.contains(&first[0].listing.id));
    assert!(held.contains(&first[1].listing.id));
    // No entry held, nothing to mark.
    assert!(!directory.follow(&listed(&noor(), 9, T).listing.id));
}

#[test]
fn the_directory_holds_at_most_2000_entries() {
    assert_eq!(MAX_ENTRIES, 2000);
    fast_request_work_for_tests();
    let now = after(T, s(10_000));
    // One owner each, signed a second apart: the first is the oldest.
    let count = MAX_ENTRIES as u16 + 2;
    let mut all = many(count, |n| after(T, s(u64::from(n)))).into_iter();
    let mut directory = Directory::new();
    let first: Vec<SignedListing> = all.by_ref().take(MAX_ENTRIES).collect();
    for listing in &first {
        assert_eq!(directory.offer_listing(listing.clone(), now), Offer::New);
    }
    assert_eq!(directory.len(), MAX_ENTRIES);
    // Full: a newer one takes the place of the oldest signature.
    let newer = all.next().unwrap();
    assert_eq!(directory.offer_listing(newer.clone(), now), Offer::New);
    assert_eq!(directory.len(), MAX_ENTRIES);
    let held = ids(&directory.entries(now));
    assert!(held.contains(&newer.listing.id));
    assert!(!held.contains(&first[0].listing.id));
    assert!(held.contains(&first[1].listing.id));
    // One older than every entry held is not taken.
    let older = listed(&person(99), 1, T);
    assert_eq!(directory.offer_listing(older, now), Offer::Old);
    assert_eq!(directory.len(), MAX_ENTRIES);
}

#[test]
fn beacons_faster_than_one_per_30_s_are_not_relayed() {
    assert_eq!(BEACON_INTERVAL, s(30));
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    assert_eq!(directory.offer_listing(tea.clone(), T), Offer::New);
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, T), T),
        Offer::New
    );
    // The same again, from another neighbour: nothing new.
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, T), T),
        Offer::Old
    );
    // Newer, but too soon after the last one taken.
    let soon = after(T, s(10));
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, soon), soon),
        Offer::Refused(Reason::TooSoon)
    );
    let almost = after(T, BEACON_INTERVAL - Duration::from_millis(1));
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, almost), almost),
        Offer::Refused(Reason::TooSoon)
    );
    // Each author has its own pace.
    assert_eq!(
        directory.offer_beacon(beacon(&lina(), &tea, soon), soon),
        Offer::New
    );
    let later = after(T, BEACON_INTERVAL);
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, later), later),
        Offer::New
    );
    // An older one is never taken back.
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, soon), after(T, s(90))),
        Offer::Old
    );
}

#[test]
fn an_entry_keeps_8_announcers_and_always_its_owner() {
    assert_eq!(MAX_ANNOUNCERS, 8);
    let mut directory = Directory::new();
    let moderators: Vec<Identity> = (10..20).map(person).collect();
    let mut room = draft(&kenji(), 1, T);
    room.moderators = moderators.iter().map(Identity::public).collect();
    fast_request_work_for_tests();
    let room = SignedListing::solve_and_sign(&kenji(), room);
    assert_eq!(directory.offer_listing(room.clone(), T), Offer::New);
    let now = after(T, s(100));
    for (i, m) in moderators.iter().enumerate() {
        let at = after(T, s(i as u64));
        assert_eq!(
            directory.offer_beacon(beacon(m, &room, at), now),
            Offer::New
        );
    }
    let held = |d: &Directory| -> HashSet<PublicIdentity> {
        d.entries(now)[0].announcers.iter().map(|b| b.by).collect()
    };
    // The 8 most recent.
    let expected: HashSet<PublicIdentity> = moderators[2..].iter().map(Identity::public).collect();
    assert_eq!(held(&directory), expected);
    // The owner always gets in, however old its beacon among them.
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &room, T), now),
        Offer::New
    );
    let now_held = held(&directory);
    assert_eq!(now_held.len(), MAX_ANNOUNCERS);
    assert!(now_held.contains(&kenji().public()));
    assert!(!now_held.contains(&moderators[2].public()));
    // Newer, at once: every one taken within 30 s, kept or pushed out, is
    // too soon, and nothing is relayed.
    directory.take_changed();
    for (i, m) in moderators.iter().enumerate() {
        let at = after(T, s(50 + i as u64));
        assert_eq!(
            directory.offer_beacon(beacon(m, &room, at), now),
            Offer::Refused(Reason::TooSoon)
        );
    }
    assert!(!directory.take_changed());
    assert_eq!(held(&directory), now_held);
    // 30 s on, they are taken, and a newer moderator's never pushes the
    // owner out.
    let later = after(now, BEACON_INTERVAL);
    for (i, m) in moderators.iter().enumerate() {
        let at = after(T, s(50 + i as u64));
        assert_eq!(
            directory.offer_beacon(beacon(m, &room, at), later),
            Offer::New
        );
    }
    let later_held: HashSet<PublicIdentity> = directory.entries(later)[0]
        .announcers
        .iter()
        .map(|b| b.by)
        .collect();
    assert!(later_held.contains(&kenji().public()));
    assert_eq!(later_held.len(), MAX_ANNOUNCERS);
}

#[test]
fn announcers_pushed_out_are_still_held_to_one_beacon_per_30_s() {
    // 12 moderators flood beacons at the same instant: pushing each other
    // out of the 8 kept does not let any back in sooner.
    let mut directory = Directory::new();
    let moderators: Vec<Identity> = (20..32).map(person).collect();
    let mut room = draft(&kenji(), 1, T);
    room.moderators = moderators.iter().map(Identity::public).collect();
    fast_request_work_for_tests();
    let room = SignedListing::solve_and_sign(&kenji(), room);
    assert_eq!(directory.offer_listing(room.clone(), T), Offer::New);
    let now = after(T, s(100));
    let mut taken = HashSet::new();
    for round in 0..5u64 {
        for (i, m) in moderators.iter().enumerate() {
            let at = after(T, Duration::from_millis(round * 1000 + i as u64));
            let offer = directory.offer_beacon(beacon(m, &room, at), now);
            if round == 0 {
                assert_eq!(offer, Offer::New);
                taken.insert(m.public());
            } else {
                assert_ne!(offer, Offer::New, "round {round}, moderator {i}");
            }
        }
    }
    assert_eq!(taken.len(), moderators.len());
    // Those still named keep their pace through a listing signed again;
    // one no longer named loses it, and its beacons with it.
    let mut again = draft(&kenji(), 1, after(T, s(1)));
    again.moderators = moderators[1..].iter().map(Identity::public).collect();
    let again = SignedListing::solve_and_sign(&kenji(), again);
    assert_eq!(directory.offer_listing(again, now), Offer::New);
    let at = after(T, s(10));
    assert_eq!(
        directory.offer_beacon(beacon(&moderators[1], &room, at), now),
        Offer::Refused(Reason::TooSoon)
    );
    assert_eq!(
        directory.offer_beacon(beacon(&moderators[0], &room, at), now),
        Offer::Refused(Reason::NotAnnouncer)
    );
}

#[test]
fn a_hidden_room_stays_hidden_locally() {
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    let coffee = listed(&lina(), 1, T);
    assert_eq!(directory.offer_listing(tea.clone(), T), Offer::New);
    assert_eq!(directory.offer_listing(coffee.clone(), T), Offer::New);
    directory.hide(tea.listing.id);
    assert_eq!(
        ids(&directory.entries(T)),
        HashSet::from([coffee.listing.id])
    );
    // Signed again, and announced: still hidden here.
    let again = listed(&kenji(), 1, after(T, s(60)));
    assert_eq!(directory.offer_listing(again, after(T, s(60))), Offer::New);
    let at = after(T, s(60));
    assert_eq!(
        directory.offer_beacon(beacon(&kenji(), &tea, at), at),
        Offer::New
    );
    assert_eq!(
        ids(&directory.entries(at)),
        HashSet::from([coffee.listing.id])
    );
    // Still held, and passed on to others: hiding is for this node only.
    assert_eq!(directory.len(), 2);
    assert!(directory.listing(&tea.listing.id).is_some());
}

#[test]
fn a_directory_never_shows_names_or_who_in_debug() {
    let mut directory = Directory::new();
    let tea = listed(&kenji(), 1, T);
    directory.offer_listing(tea.clone(), T);
    directory.offer_beacon(beacon(&kenji(), &tea, T), T);
    let shown = [
        format!("{directory:?}"),
        format!("{:?}", directory.entries(T)),
        format!("{:?}", Event::Directory(directory.entries(T))),
    ];
    let fingerprint = kenji().public().fingerprint().to_string();
    for text in &shown {
        for word in ["tea", "green", "kenji", fingerprint.as_str()] {
            assert!(!text.contains(word), "{text}");
        }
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
    handle: RuntimeHandle,
    public: OnionAddress,
    /// The last directory told.
    directory: Vec<Entry>,
    private_rooms: Vec<akiba_proto::message::RoomId>,
}

impl Node {
    async fn start(transport: MemTransport, name: &str, clock: TokioClock) -> Node {
        akiba_proto::pow::fast_profile_work_for_tests();
        fast_request_work_for_tests();
        let dir = tempfile::tempdir().unwrap();
        let nick = Nick::parse(name).unwrap();
        let (store, profile) = Profile::create(dir.path(), nick, PASSWORD, FAST).unwrap();
        let work = akiba_proto::pow::ProfileWork::solve(&profile.identity.public());
        Profile::save_work(&store, &work).unwrap();
        drop(store);
        let profile = Runtime::open(dir.path(), PASSWORD).unwrap();
        let mut handle = profile.start_with(transport, clock, FAST).unwrap();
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
            handle,
            public,
            directory: Vec::new(),
            private_rooms: Vec::new(),
        }
    }

    async fn command(&self, command: Command) {
        self.handle.commands.send(command).await.unwrap();
    }

    /// Takes every event waiting.
    fn drain(&mut self) {
        while let Ok(event) = self.handle.events.try_recv() {
            match event {
                Event::Directory(entries) => self.directory = entries,
                Event::Rooms(rooms) => {
                    self.private_rooms = rooms.iter().map(|r| r.room).collect();
                }
                _ => {}
            }
        }
    }

    /// Paused time goes on until `pick` takes an event, or `limit` has passed;
    /// the directory told meanwhile is kept.
    async fn wait_for<R>(
        &mut self,
        limit: Duration,
        mut pick: impl FnMut(&Event) -> Option<R>,
    ) -> Option<R> {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let event = match timeout(left, self.handle.events.recv()).await {
                Ok(Some(event)) => event,
                _ => return None,
            };
            if let Event::Directory(entries) = &event {
                self.directory = entries.clone();
            }
            if let Some(picked) = pick(&event) {
                return Some(picked);
            }
        }
    }

    /// The next error told, within a few seconds.
    async fn error(&mut self) -> Option<UserError> {
        let pick = |e: &Event| match e {
            Event::Error(error) => Some(error.clone()),
            _ => None,
        };
        self.wait_for(s(5), pick).await
    }

    fn sees_online(&self, name: &str) -> bool {
        (self.directory.iter()).any(|e| e.listing.name.as_str() == name && e.online)
    }

    async fn quit(self) {
        drop(self.stop().await);
    }

    /// Quits, and gives back the profile's folder.
    async fn stop(self) -> TempDir {
        self.handle.commands.send(Command::Quit).await.unwrap();
        let mut handle = self.handle;
        while handle.events.recv().await.is_some() {}
        self._dir
    }
}

const NAMES: [&str; 12] = [
    "kenji", "lina", "noor", "sam", "yuki", "orin", "mika", "tao", "sam2", "yuki2", "orin2",
    "lina2",
];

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

fn paste(text: impl Into<String>) -> Command {
    Command::PasteLobbyAddress(PastedAddress::from(text.into()))
}

fn tea_room() -> Command {
    Command::CreateRoom {
        name: RoomName::parse("#tea").unwrap(),
        kind: RoomKind::Public,
    }
}

#[tokio::test(start_paused = true)]
async fn a_listing_reaches_every_node_of_a_twelve_node_directory() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut nodes = Vec::new();
    for name in NAMES {
        nodes.push(Node::start(net.transport(), name, clock.clone()).await);
    }
    // A line: each knows only the one before it, kenji at its head.
    for i in 1..nodes.len() {
        let before = nodes[i - 1].public;
        nodes[i].command(paste(before.to_string())).await;
    }
    nodes[0].command(tea_room()).await;
    assert!(
        wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await,
        "not every node sees the room: {:?}",
        nodes
            .iter()
            .map(|n| n.sees_online("tea"))
            .collect::<Vec<_>>()
    );
    // Everyone learnt kenji's address from his beacon.
    for node in &nodes {
        let entry = &node.directory[0];
        assert_eq!(entry.announcers.len(), 1);
        assert_eq!(
            entry.announcers[0].address.to_bytes(),
            nodes[0].public.to_bytes()
        );
    }

    // kenji goes away: 3 min later, the room is listed and offline everywhere.
    let kenji = nodes.remove(0);
    kenji.quit().await;
    assert!(
        wait_all(&mut nodes, s(5 * 60), |n| {
            n.directory.len() == 1 && !n.directory[0].online
        })
        .await
    );
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_directory_link_never_carries_a_private_room_id() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock).await;
    kenji
        .command(Command::CreateRoom {
            name: RoomName::parse("#secret").unwrap(),
            kind: RoomKind::Unlisted,
        })
        .await;
    kenji.command(tea_room()).await;
    let mut nodes = [kenji];
    assert!(
        wait_all(&mut nodes, s(30), |n| n.sees_online("tea")
            && !n.private_rooms.is_empty())
        .await
    );
    let [kenji] = nodes;
    let private = kenji.private_rooms[0];

    // A stranger opens a directory link: kenji sends what it holds, listings
    // first, then beacons; never the private room's identifier.
    let transport = net.transport();
    let mut stream = transport
        .connect_once(&kenji.public, IsolationToken::fresh(), s(30))
        .await
        .unwrap();
    akiba_core::framing::write_frame(
        &mut stream,
        &akiba_proto::public::encode_opening(Purpose::Directory),
    )
    .await
    .unwrap();
    let mut kinds = Vec::new();
    let mut frames = Vec::new();
    while let Ok(Ok(frame)) = timeout(s(70), read_frame(&mut stream)).await {
        match akiba_proto::public::decode_body(&frame).unwrap() {
            PublicBody::Listings(l) => kinds.push(("listings", l.len())),
            PublicBody::Beacons(b) => kinds.push(("beacons", b.len())),
            other => panic!("{other:?} on a directory link"),
        }
        frames.push(frame);
        if kinds.len() >= 3 {
            break;
        }
    }
    assert_eq!(kinds[0], ("listings", 1));
    assert_eq!(kinds[1], ("beacons", 1));
    // The next beacon, a minute later.
    assert_eq!(kinds[2], ("beacons", 1));
    let dir = kenji.stop().await;
    let needles = secrets::private_room_needles(dir.path(), PASSWORD, private);
    assert_eq!(needles.len(), 3, "alone in his room");
    for frame in &frames {
        let seen = secrets::found(&needles, frame);
        assert_eq!(seen, None, "of a private room, on a directory link");
    }
}

#[tokio::test(start_paused = true)]
async fn a_room_joined_during_the_session_stays_through_a_flood_until_left() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    kenji.command(tea_room()).await;
    lina.command(paste(kenji.public.to_string())).await;
    let mut nodes = [kenji, lina];
    assert!(wait_all(&mut nodes[1..], s(60), |n| n.sees_online("tea")).await);
    let [kenji, mut lina] = nodes;
    let tea = lina.directory[0].listing.id;
    lina.command(Command::JoinListing(tea)).await;
    let joined = |e: &Event| matches!(e, Event::PublicRooms(r) if !r.is_empty()).then_some(());
    assert!(lina.wait_for(s(30), joined).await.is_some(), "not joined");
    kenji.quit().await;
    tokio::time::sleep(PRESENCE_TIMEOUT).await;

    // A stranger fills lina's book with newer entries, each with its beacon.
    let now = clock.wall();
    let mut feeder = directory_link(&net, &lina.public).await;
    let (listings, beacons): (Vec<SignedListing>, Vec<SignedBeacon>) =
        beaconed(MAX_ENTRIES as u16, now, now).into_iter().unzip();
    for chunk in listings.chunks(7) {
        send(&mut feeder, &PublicBody::Listings(chunk.to_vec())).await;
    }
    tokio::time::sleep(s(11)).await;
    for chunk in beacons.chunks(11) {
        send(&mut feeder, &PublicBody::Beacons(chunk.to_vec())).await;
    }
    let online = |n: &Node| n.directory.iter().filter(|e| e.online).count();
    let holds_tea = |n: &Node| n.directory.iter().any(|e| e.listing.id == tea);
    let mut nodes = [lina];
    let full = |n: &Node| online(n) >= MAX_ENTRIES - 1;
    assert!(wait_all(&mut nodes, s(30), full).await);
    assert!(holds_tea(&nodes[0]), "the room joined left");

    // Left: its entry is an ordinary one again.
    nodes[0]
        .command(Command::LeaveRoom(RoomId::public(&tea)))
        .await;
    let next = listed(&sam(), 1, clock.wall());
    send(&mut feeder, &PublicBody::Listings(vec![next])).await;
    assert!(wait_all(&mut nodes, s(30), |n| !holds_tea(n)).await);
    for node in nodes {
        node.quit().await;
    }
}

/// A full book of newer entries, each with its beacon, sent on `feeder`.
async fn flood_link(feeder: &mut tokio::io::DuplexStream, now: Timestamp) {
    let (listings, beacons): (Vec<SignedListing>, Vec<SignedBeacon>) =
        beaconed(MAX_ENTRIES as u16, now, now).into_iter().unzip();
    for chunk in listings.chunks(7) {
        send(feeder, &PublicBody::Listings(chunk.to_vec())).await;
    }
    tokio::time::sleep(s(11)).await;
    for chunk in beacons.chunks(11) {
        send(feeder, &PublicBody::Beacons(chunk.to_vec())).await;
    }
}

/// The entries online but those of `ids`.
fn online_besides(node: &Node, ids: &[ListingId]) -> usize {
    (node.directory.iter())
        .filter(|e| e.online && !ids.contains(&e.listing.id))
        .count()
}

fn holds(node: &Node, id: ListingId) -> bool {
    node.directory.iter().any(|e| e.listing.id == id)
}

#[tokio::test(start_paused = true)]
async fn the_rooms_a_node_lists_stay_through_a_flood_until_unlisted() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    kenji.command(tea_room()).await;
    kenji
        .command(Command::CreateRoom {
            name: RoomName::parse("#club").unwrap(),
            kind: RoomKind::Listed,
        })
        .await;
    let mut nodes = [kenji];
    let both = |n: &Node| n.sees_online("tea") && n.sees_online("club");
    assert!(wait_all(&mut nodes, s(60), both).await);
    let id_of = |n: &Node, name: &str| {
        let mut all = n.directory.iter();
        let found = all.find(|e| e.listing.name.as_str() == name);
        found.unwrap().listing.id
    };
    let (tea, club) = (id_of(&nodes[0], "tea"), id_of(&nodes[0], "club"));
    let room = nodes[0].private_rooms[0];
    tokio::time::sleep(s(1)).await;

    let mut feeder = directory_link(&net, &nodes[0].public).await;
    flood_link(&mut feeder, clock.wall()).await;
    let full = |n: &Node| online_besides(n, &[tea, club]) >= MAX_ENTRIES - 2;
    assert!(wait_all(&mut nodes, s(30), full).await);
    // Newer than both, once the flood has its beacons: one of it leaves.
    let late = listed(&sam(), 1, clock.wall());
    let late_id = late.listing.id;
    send(&mut feeder, &PublicBody::Listings(vec![late.clone()])).await;
    assert!(wait_all(&mut nodes, s(30), |n| holds(n, late_id)).await);
    assert!(holds(&nodes[0], tea), "the public room listed here left");
    assert!(holds(&nodes[0], club), "the private room listed here left");

    // Unlisted: its entry is an ordinary one again.
    let op = RoomOp::Listed(None);
    nodes[0].command(Command::ChangeRoom { room, op }).await;
    // Past the window of the commit that unlists it; on a link of its own,
    // the flood's being quiet by then.
    tokio::time::sleep(s(60)).await;
    let mut feeder = directory_link(&net, &nodes[0].public).await;
    // Present too, so that the room unlisted is the oldest of its rank.
    let heard = PublicBody::Beacons(vec![beacon(&sam(), &late, clock.wall())]);
    send(&mut feeder, &heard).await;
    let next = listed(&sam(), 2, clock.wall());
    send(&mut feeder, &PublicBody::Listings(vec![next])).await;
    assert!(wait_all(&mut nodes, s(30), |n| !holds(n, club)).await);
    assert!(holds(&nodes[0], tea));
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn an_expired_entry_of_a_followed_room_comes_back_into_a_flooded_book() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut lina = Node::start(net.transport(), "lina", clock.clone()).await;

    // A room whose listing is a minute from its 30 days.
    let now = clock.wall();
    let signed_at = Timestamp(now.0 - ms(LISTING_TTL) + ms(s(60)));
    let old = listed(&orin(), 1, signed_at);
    let tea = old.listing.id;
    let mut stream = directory_link(&net, &lina.public).await;
    send(&mut stream, &PublicBody::Listings(vec![old.clone()])).await;
    let heard = PublicBody::Beacons(vec![beacon(&orin(), &old, now)]);
    send(&mut stream, &heard).await;
    let mut nodes = [lina];
    assert!(wait_all(&mut nodes, s(30), |n| n.sees_online("tea")).await);
    [lina] = nodes;
    lina.command(Command::JoinListing(tea)).await;
    let joined = |e: &Event| matches!(e, Event::PublicRooms(r) if !r.is_empty()).then_some(());
    assert!(lina.wait_for(s(30), joined).await.is_some(), "not joined");
    let mut nodes = [lina];
    assert!(wait_all(&mut nodes, s(120), |n| !holds(n, tea)).await);

    // Its owner signs it again, then the flood comes, newer than that.
    let renewed = listed(&orin(), 1, clock.wall());
    tokio::time::sleep(s(1)).await;
    let mut feeder = directory_link(&net, &nodes[0].public).await;
    flood_link(&mut feeder, clock.wall()).await;
    let full = |n: &Node| online_besides(n, &[tea]) >= MAX_ENTRIES;
    assert!(wait_all(&mut nodes, s(30), full).await);
    send(&mut feeder, &PublicBody::Listings(vec![renewed])).await;
    assert!(
        wait_all(&mut nodes, s(30), |n| holds(n, tea)).await,
        "the followed room did not come back"
    );
    for node in nodes {
        node.quit().await;
    }
}

/// A stranger's directory link to `address`.
async fn directory_link(net: &MemNetwork, address: &OnionAddress) -> tokio::io::DuplexStream {
    let mut stream = net
        .transport()
        .connect_once(address, IsolationToken::fresh(), s(30))
        .await
        .unwrap();
    let opening = akiba_proto::public::encode_opening(Purpose::Directory);
    akiba_core::framing::write_frame(&mut stream, &opening)
        .await
        .unwrap();
    stream
}

async fn send(stream: &mut tokio::io::DuplexStream, body: &PublicBody) {
    let frame = akiba_proto::public::encode_body(body).unwrap();
    akiba_core::framing::write_frame(stream, &frame)
        .await
        .unwrap();
}

/// The connection is closed within a second, whatever came before.
async fn is_cut(stream: &mut tokio::io::DuplexStream) -> bool {
    let read_all = async { while read_frame(stream).await.is_ok() {} };
    timeout(s(1), read_all).await.is_ok()
}

#[tokio::test(start_paused = true)]
async fn a_directory_link_that_passes_on_forgeries_is_cut() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock).await;
    // A listing without its work: no honest neighbour passes it on.
    let now = Timestamp(START);
    let unsolved = SignedListing::sign(&lina(), draft(&lina(), 1, now));
    let mut stream = directory_link(&net, &kenji.public).await;
    send(&mut stream, &PublicBody::Listings(vec![unsolved])).await;
    assert!(is_cut(&mut stream).await);
    // Nor a beacon signed by another.
    let tea = listed(&lina(), 1, now);
    let mut claimed = beacon(&noor(), &tea, now);
    claimed.beacon.by = lina().public();
    let mut stream = directory_link(&net, &kenji.public).await;
    send(&mut stream, &PublicBody::Listings(vec![tea])).await;
    send(&mut stream, &PublicBody::Beacons(vec![claimed])).await;
    assert!(is_cut(&mut stream).await);
    // Nor what is not of the directory.
    let mut stream = directory_link(&net, &kenji.public).await;
    let ops = PublicBody::Ops(Vec::new());
    send(&mut stream, &ops).await;
    assert!(is_cut(&mut stream).await);
    // What is only old or unknown is no forgery: the link stays.
    let mut stream = directory_link(&net, &kenji.public).await;
    let unknown = listed(&noor(), 9, now);
    send(
        &mut stream,
        &PublicBody::Beacons(vec![beacon(&noor(), &unknown, now)]),
    )
    .await;
    let read_all = async { while read_frame(&mut stream).await.is_ok() {} };
    assert!(timeout(s(5), read_all).await.is_err());
    kenji.quit().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_paces_what_it_sends_on_a_directory_link() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock).await;
    // 2 000 listings as large as they come, all a directory holds, 8 to a
    // frame, and a beacon of each, 11 to a frame: more frames than a period
    // takes, and than a link's queue holds.
    fast_request_work_for_tests();
    let now = Timestamp(START);
    let count = 2000u16;
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u16;
    let big = |n: u16| {
        let owner = person(1000 + n / 3);
        let mut l = draft(&owner, (n % 3) as u8, now);
        l.topic = Topic::parse(&"😀".repeat(200)).unwrap();
        l.moderators = (5000..5032).map(|i| person(i).public()).collect();
        let l = SignedListing::solve_and_sign(&owner, l);
        let b = beacon(&owner, &l, now);
        (l, b)
    };
    let (listings, beacons): (Vec<SignedListing>, Vec<SignedBeacon>) =
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|w| {
                    scope.spawn(move || {
                        (0..count)
                            .filter(|n| n % threads == w)
                            .map(big)
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect()
        });
    let mut feeder = directory_link(&net, &kenji.public).await;
    for chunk in listings.chunks(7) {
        send(&mut feeder, &PublicBody::Listings(chunk.to_vec())).await;
    }
    tokio::time::sleep(s(11)).await;
    for chunk in beacons.chunks(11) {
        send(&mut feeder, &PublicBody::Beacons(chunk.to_vec())).await;
    }
    tokio::time::sleep(s(11)).await;
    let total = 2 * usize::from(count);

    // A neighbour on a circuit that drains nothing for 30 s, then reads: it
    // is never cut, as kenji fills its queue only as it drains.
    let mut slow = directory_link(&net, &kenji.public).await;
    tokio::time::sleep(s(30)).await;
    let mut slow_received = 0;
    while slow_received < total {
        let frame = timeout(s(30), read_frame(&mut slow))
            .await
            .expect("kenji stopped sending")
            .expect("slow link cut");
        match akiba_proto::public::decode_body(&frame).unwrap() {
            PublicBody::Listings(l) => slow_received += l.len(),
            PublicBody::Beacons(b) => slow_received += b.len(),
            other => panic!("{other:?}"),
        }
    }

    // A new neighbour gets them all, never more frames in a period than it
    // takes, and its link is never cut.
    let mut stream = directory_link(&net, &kenji.public).await;
    let start = Instant::now();
    let (mut received, mut frames, mut first_period) = (0usize, 0usize, 0usize);
    while received < total {
        let frame = timeout(s(30), read_frame(&mut stream))
            .await
            .expect("kenji stopped sending")
            .expect("link cut");
        frames += 1;
        if start.elapsed() < s(10) {
            first_period += 1;
        }
        match akiba_proto::public::decode_body(&frame).unwrap() {
            PublicBody::Listings(l) => received += l.len(),
            PublicBody::Beacons(b) => received += b.len(),
            other => panic!("{other:?}"),
        }
    }
    let budget = akiba_core::public_link::PUBLIC_FRAME_LIMIT * 2 / 3;
    assert!(frames > budget, "{frames} frames only");
    assert!(first_period > 0);
    assert!(
        first_period <= budget,
        "{first_period} frames in one period"
    );
    assert!(start.elapsed() >= s(10));
    drop(feeder);
    kenji.quit().await;
}

#[tokio::test(start_paused = true)]
async fn callers_that_keep_their_links_alive_do_not_hold_kenji_for_good() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock).await;
    let incoming = akiba_core::mesh::Rules::Directory.max_incoming();
    assert_eq!(incoming, 6);
    // 6 callers take every place for links that came in, and keep them.
    let mut held = Vec::new();
    for _ in 0..incoming {
        held.push(directory_link(&net, &kenji.public).await);
    }
    let busy = |frame: Vec<u8>| {
        matches!(
            akiba_proto::public::decode_body(&frame),
            Ok(PublicBody::Busy)
        )
    };
    let mut minutes = 0;
    let mut keep_alive = async |held: &mut Vec<tokio::io::DuplexStream>, until: u64| {
        while minutes < until {
            tokio::time::sleep(s(60)).await;
            for stream in held.iter_mut() {
                send(stream, &PublicBody::PeersWanted).await;
            }
            minutes += 1;
        }
    };
    keep_alive(&mut held, 1).await;
    // A 7th, soon after: told busy.
    let mut seventh = directory_link(&net, &kenji.public).await;
    let frame = timeout(s(5), read_frame(&mut seventh))
        .await
        .unwrap()
        .unwrap();
    assert!(busy(frame));
    // Past the rotation period, the oldest makes room for a new caller; a
    // burst of callers right after it takes no other place.
    keep_alive(&mut held, 16).await;
    let mut eighth = directory_link(&net, &kenji.public).await;
    let read = timeout(s(5), read_frame(&mut eighth)).await;
    assert!(read.is_err(), "the 8th is told {read:?}");
    for _ in 0..incoming {
        let mut burst = directory_link(&net, &kenji.public).await;
        let frame = timeout(s(5), read_frame(&mut burst))
            .await
            .unwrap()
            .unwrap();
        assert!(busy(frame));
    }
    assert!(is_cut(&mut held[0]).await, "the oldest stays");
    for stream in &mut held[1..] {
        send(stream, &PublicBody::PeersWanted).await;
        assert!(!is_cut(stream).await);
    }
    // One rotation period on, one more goes, and only one.
    held.remove(0);
    held.push(eighth);
    keep_alive(&mut held, 32).await;
    let mut next = directory_link(&net, &kenji.public).await;
    let read = timeout(s(5), read_frame(&mut next)).await;
    assert!(read.is_err(), "the next is told {read:?}");
    let mut burst = directory_link(&net, &kenji.public).await;
    let frame = timeout(s(5), read_frame(&mut burst))
        .await
        .unwrap()
        .unwrap();
    assert!(busy(frame));
    assert!(is_cut(&mut held[0]).await, "the oldest stays");
    for stream in &mut held[1..] {
        send(stream, &PublicBody::PeersWanted).await;
        assert!(!is_cut(stream).await);
    }
    kenji.quit().await;
}

// First access to the directory, and peers (task 11).

/// `issuer` gives a phrase, `joiner` types it, both confirm: contacts.
async fn befriend(issuer: &mut Node, joiner: &mut Node) {
    issuer.command(Command::CreatePhrase { room: None }).await;
    let phrase = issuer
        .wait_for(s(60), |e| match e {
            Event::PhraseCreated { phrase, .. } => {
                Some(PhraseText::from(phrase.as_str().to_owned()))
            }
            _ => None,
        })
        .await
        .expect("no phrase");
    joiner.command(Command::JoinWithPhrase(phrase)).await;
    let code = |e: &Event| match e {
        Event::ExchangeCode { id, .. } => Some(*id),
        _ => None,
    };
    let issuer_id = issuer.wait_for(s(60), code).await.expect("no code");
    let joiner_id = joiner.wait_for(s(60), code).await.expect("no code");
    issuer.command(Command::ConfirmCode(issuer_id)).await;
    joiner.command(Command::ConfirmCode(joiner_id)).await;
    let added = |e: &Event| {
        matches!(
            e,
            Event::ExchangeEnded {
                outcome: ExchangeOutcome::Added(_),
                ..
            }
        )
        .then_some(())
    };
    issuer.wait_for(s(60), added).await.expect("not added");
    joiner.wait_for(s(60), added).await.expect("not added");
}

#[tokio::test(start_paused = true)]
async fn a_newcomer_with_a_contact_gets_the_list() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock.clone()).await;
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    kenji.command(tea_room()).await;
    lina.command(paste(kenji.public.to_string())).await;
    let mut nodes = [kenji, lina, yuki];
    assert!(
        wait_all(&mut nodes[..2], s(60), |n| n.sees_online("tea")).await,
        "lina does not see the room"
    );
    let [kenji, mut lina, mut yuki] = nodes;
    // yuki knows no address at all: only lina, a contact.
    befriend(&mut lina, &mut yuki).await;
    let mut nodes = [kenji, lina, yuki];
    assert!(
        wait_all(&mut nodes, s(120), |n| n.sees_online("tea")).await,
        "yuki does not see the room"
    );
    let [kenji, lina, yuki] = nodes;
    // kenji only takes links: lina's public address came to yuki from lina.
    assert!(!net.attempts(&lina.public).is_empty());
    for node in [kenji, lina, yuki] {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_pasted_address_brings_the_list() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    kenji.command(tea_room()).await;
    kenji.command(Command::CopyLobbyAddress).await;
    let copied = kenji
        .wait_for(s(5), |e| match e {
            Event::LobbyAddress(address) => Some(*address),
            _ => None,
        })
        .await
        .expect("no address to copy");
    assert_eq!(copied, kenji.public);
    // What does not read as an address is said so, and nothing is called.
    let own = yuki.public.to_string();
    for (text, told) in [
        (String::new(), UserError::InvalidLobbyAddress),
        ("not an address".to_owned(), UserError::InvalidLobbyAddress),
        (
            copied.to_string().to_uppercase(),
            UserError::InvalidLobbyAddress,
        ),
        (format!("{copied}x"), UserError::InvalidLobbyAddress),
        (format!("http://{copied}"), UserError::InvalidLobbyAddress),
        (own, UserError::OwnLobbyAddress),
    ] {
        yuki.command(paste(text)).await;
        assert_eq!(yuki.error().await, Some(told));
    }
    assert!(net.attempts(&kenji.public).is_empty());
    let shown = format!("{:?}", paste(copied.to_string()));
    assert!(!shown.contains(&copied.to_string()[..20]), "{shown}");
    // As pasted, with the end of its line.
    yuki.command(paste(format!(" {copied}\n"))).await;
    let mut nodes = [kenji, yuki];
    assert!(wait_all(&mut nodes, s(30), |n| n.sees_online("tea")).await);
    for node in nodes {
        node.quit().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_stale_pasted_address_says_so_and_does_not_block() {
    assert_eq!(NO_ONE_ANSWERED, "No one answered at this address");
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock.clone()).await;
    kenji.command(tea_room()).await;
    // orin's session is over: its address answers no more.
    let orin = Node::start(net.transport(), "orin", clock).await;
    let stale = orin.public;
    orin.quit().await;
    yuki.command(paste(stale.to_string())).await;
    let unreachable = |e: &Event| matches!(e, Event::LobbyAddressUnreachable).then_some(());
    assert!(
        yuki.wait_for(s(30), unreachable).await.is_some(),
        "yuki is not told"
    );
    let tried = net.attempts(&stale).len();
    assert!(tried >= 1);
    // At once, another: one that hangs holds back neither the next one nor
    // the person.
    let hanging = OnionIdentity::generate().address();
    net.set_hanging(&hanging, true);
    yuki.command(paste(hanging.to_string())).await;
    yuki.command(paste(kenji.public.to_string())).await;
    let mut nodes = [kenji, yuki];
    assert!(
        wait_all(&mut nodes, s(10), |n| n.sees_online("tea")).await,
        "a pasted address waits for the one before"
    );
    let [kenji, mut yuki] = nodes;
    // The one given up for the next is not said unreachable, and neither is
    // called again.
    assert!(yuki.wait_for(s(5 * 60), unreachable).await.is_none());
    assert_eq!(net.attempts(&stale).len(), tried);
    assert_eq!(net.attempts(&hanging).len(), 1);
    for node in [kenji, yuki] {
        node.quit().await;
    }
}

/// A peer of the directory played by the test: it takes directory links and
/// answers each `PeersWanted` with what `answer` holds. `live`: its links
/// open now.
struct FakePeer {
    address: OnionAddress,
    answer: Arc<Mutex<Vec<OnionKey>>>,
    live: Arc<AtomicUsize>,
}

fn fake_peer(net: &MemNetwork) -> FakePeer {
    let transport = net.transport();
    let mut service = transport.launch(&OnionIdentity::generate(), None).unwrap();
    let address = service.address();
    let answer = Arc::new(Mutex::new(Vec::new()));
    let live = Arc::new(AtomicUsize::new(0));
    let (given, open) = (answer.clone(), live.clone());
    tokio::spawn(async move {
        while let Some(mut stream) = service.accept().await {
            let (given, open) = (given.clone(), open.clone());
            tokio::spawn(async move {
                let Ok(opening) = read_frame(&mut stream).await else {
                    return;
                };
                assert!(akiba_proto::public::decode_opening(&opening).is_ok());
                open.fetch_add(1, Ordering::SeqCst);
                while let Ok(frame) = read_frame(&mut stream).await {
                    if let Ok(PublicBody::Peers(_)) = akiba_proto::public::decode_body(&frame) {
                        panic!("Peers sent without being asked");
                    }
                    if let Ok(PublicBody::PeersWanted) = akiba_proto::public::decode_body(&frame) {
                        let peers = given.lock().unwrap().clone();
                        let body = akiba_proto::public::encode_body(&PublicBody::Peers(peers));
                        let _ = akiba_core::framing::write_frame(&mut stream, &body.unwrap()).await;
                    }
                }
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    FakePeer {
        address,
        answer,
        live,
    }
}

fn key(address: &OnionAddress) -> OnionKey {
    OnionKey::from_bytes(&address.to_bytes()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn peers_learnt_fill_six_directory_links() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    // The address yuki pastes gives 12 others; each of those gives three of
    // them: two of a single answer at most, so the others must come to fill
    // six links.
    let hub = fake_peer(&net);
    let others: Vec<FakePeer> = (0..12).map(|_| fake_peer(&net)).collect();
    *hub.answer.lock().unwrap() = others.iter().map(|p| key(&p.address)).collect();
    for (i, peer) in others.iter().enumerate() {
        let next = (1..=3).map(|d| key(&others[(i + d) % others.len()].address));
        *peer.answer.lock().unwrap() = next.collect();
    }
    yuki.command(paste(hub.address.to_string())).await;
    let live = || {
        let all = std::iter::once(&hub).chain(&others);
        all.map(|p| p.live.load(Ordering::SeqCst)).sum::<usize>()
    };
    let mut most = 0;
    let end = Instant::now() + s(3 * 60);
    while Instant::now() < end && live() < 6 {
        tokio::time::sleep(s(1)).await;
        most = most.max(live());
    }
    assert_eq!(live(), 6, "links called");
    // They hold, and never go past six, rotation included.
    for _ in 0..20 * 60 {
        tokio::time::sleep(s(1)).await;
        most = most.max(live());
    }
    assert_eq!(most, 6);
    assert_eq!(live(), 6);
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn one_answering_neighbour_takes_two_of_the_six_places_at_most() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let yuki = Node::start(net.transport(), "yuki", clock).await;
    // mika's node, pasted, answers every minute with its own 16 sybils, the
    // same ones, then 16 others: they take links, and give nothing.
    let mika = fake_peer(&net);
    let sybils: Vec<FakePeer> = (0..32).map(|_| fake_peer(&net)).collect();
    let first: Vec<OnionKey> = sybils[..16].iter().map(|p| key(&p.address)).collect();
    let second: Vec<OnionKey> = sybils[16..].iter().map(|p| key(&p.address)).collect();
    *mika.answer.lock().unwrap() = first;
    yuki.command(paste(mika.address.to_string())).await;
    let live = || {
        let all = std::iter::once(&mika).chain(&sybils);
        all.map(|p| p.live.load(Ordering::SeqCst)).sum::<usize>()
    };
    let mut most = 0;
    for tick in 0..20 * 60 {
        if tick == 5 * 60 {
            *mika.answer.lock().unwrap() = second.clone();
        }
        tokio::time::sleep(s(1)).await;
        most = most.max(live());
    }
    // mika, and two of what mika alone gave.
    assert_eq!(most, 1 + MAX_PER_SOURCE);
    assert_eq!(live(), 1 + MAX_PER_SOURCE);
    yuki.quit().await;
}

/// A service that is no Akiba session: it takes links, then says nothing
/// (`close`: closes each at once). `live`: its links open now.
fn mute_service(net: &MemNetwork, close: bool) -> (OnionAddress, Arc<AtomicUsize>) {
    let transport = net.transport();
    let mut service = transport.launch(&OnionIdentity::generate(), None).unwrap();
    let address = service.address();
    let live = Arc::new(AtomicUsize::new(0));
    let open = live.clone();
    tokio::spawn(async move {
        while let Some(mut stream) = service.accept().await {
            if close {
                continue;
            }
            let open = open.clone();
            tokio::spawn(async move {
                open.fetch_add(1, Ordering::SeqCst);
                while read_frame(&mut stream).await.is_ok() {}
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (address, live)
}

#[tokio::test(start_paused = true)]
async fn a_pasted_address_that_is_busy_or_no_session_says_so() {
    assert_eq!(
        ADDRESS_BUSY,
        "This address is busy: paste another one, or try again in a few minutes"
    );
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    let unreachable = |e: &Event| matches!(e, Event::LobbyAddressUnreachable).then_some(());
    // A service that closes every link at once.
    let (closing, _) = mute_service(&net, true);
    yuki.command(paste(closing.to_string())).await;
    assert!(yuki.wait_for(s(10), unreachable).await.is_some());
    // One that takes the link and never answers: told after 30 s, and the
    // link let go.
    let (mute, live) = mute_service(&net, false);
    yuki.command(paste(mute.to_string())).await;
    tokio::time::sleep(s(2)).await;
    assert_eq!(live.load(Ordering::SeqCst), 1);
    assert!(yuki.wait_for(s(35), unreachable).await.is_some());
    tokio::time::sleep(s(1)).await;
    assert_eq!(live.load(Ordering::SeqCst), 0);
    // kenji's places for links that come in are all taken: busy.
    let mut held = Vec::new();
    for _ in 0..akiba_core::mesh::Rules::Directory.max_incoming() {
        held.push(directory_link(&net, &kenji.public).await);
    }
    yuki.command(paste(kenji.public.to_string())).await;
    let busy = |e: &Event| match e {
        Event::LobbyAddressBusy => Some(true),
        Event::LobbyAddressUnreachable => Some(false),
        _ => None,
    };
    assert_eq!(yuki.wait_for(s(10), busy).await, Some(true));
    // Neither is told again.
    assert!(yuki.wait_for(s(60), busy).await.is_none());
    drop(held);
    kenji.quit().await;
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn pasting_a_silent_address_again_keeps_its_watch() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let mut yuki = Node::start(net.transport(), "yuki", clock).await;
    let unreachable = |e: &Event| matches!(e, Event::LobbyAddressUnreachable).then_some(());
    let (mute, live) = mute_service(&net, false);
    yuki.command(paste(mute.to_string())).await;
    tokio::time::sleep(s(20)).await;
    assert_eq!(live.load(Ordering::SeqCst), 1);
    // Pasted again, linked and still silent: told 30 s after the first.
    yuki.command(paste(mute.to_string())).await;
    assert!(yuki.wait_for(s(12), unreachable).await.is_some());
    tokio::time::sleep(s(1)).await;
    assert_eq!(live.load(Ordering::SeqCst), 0);
    yuki.quit().await;
}

#[tokio::test(start_paused = true)]
async fn peers_wanted_is_answered_once_a_minute() {
    let net = MemNetwork::new();
    let clock = TokioClock(Instant::now());
    let kenji = Node::start(net.transport(), "kenji", clock.clone()).await;
    let lina = Node::start(net.transport(), "lina", clock).await;
    // lina is kenji's neighbour: kenji called her.
    kenji.command(paste(lina.public.to_string())).await;
    tokio::time::sleep(s(5)).await;
    let mut stream = directory_link(&net, &kenji.public).await;
    let answer = async |stream: &mut tokio::io::DuplexStream| {
        let frame = timeout(s(5), read_frame(stream)).await.ok()?.ok()?;
        match akiba_proto::public::decode_body(&frame).unwrap() {
            PublicBody::Peers(peers) => Some(peers),
            other => panic!("{other:?}"),
        }
    };
    send(&mut stream, &PublicBody::PeersWanted).await;
    let peers = answer(&mut stream).await.expect("no answer");
    assert!(peers.len() <= MAX_PEERS);
    assert!(peers.contains(&key(&lina.public)));
    assert!(!peers.contains(&key(&kenji.public)));
    // Again within the minute: no answer, and the link stays.
    tokio::time::sleep(s(30)).await;
    send(&mut stream, &PublicBody::PeersWanted).await;
    assert!(answer(&mut stream).await.is_none());
    tokio::time::sleep(s(30)).await;
    send(&mut stream, &PublicBody::PeersWanted).await;
    assert!(answer(&mut stream).await.is_some());
    // Addresses nobody asked for are not taken: kenji never calls them.
    let unasked = OnionIdentity::generate().address();
    send(&mut stream, &PublicBody::Peers(vec![key(&unasked)])).await;
    tokio::time::sleep(s(60)).await;
    assert!(net.attempts(&unasked).is_empty());
    assert!(!is_cut(&mut stream).await);
    kenji.quit().await;
    lina.quit().await;
}

#[test]
fn lobby_peers_are_never_sent_to_a_non_contact() {
    let neighbours = akiba_core::mesh::DIRECTORY_NEIGHBOURS;
    for step in [LobbyStep::Opened, LobbyStep::Received] {
        for count in 0..=neighbours + 1 {
            for sent in [false, true] {
                assert!(!lobby_peers_due(false, step, count, sent));
                // Once per session, to a contact.
                if sent {
                    assert!(!lobby_peers_due(true, step, count, sent));
                }
            }
        }
    }
    // At the opening only with fewer than six neighbours; always as an answer.
    assert!(lobby_peers_due(
        true,
        LobbyStep::Opened,
        neighbours - 1,
        false
    ));
    assert!(!lobby_peers_due(true, LobbyStep::Opened, neighbours, false));
    assert!(lobby_peers_due(
        true,
        LobbyStep::Received,
        neighbours,
        false
    ));
}

fn onion(n: u16) -> OnionAddress {
    let mut seed = [0u8; 32];
    seed[..2].copy_from_slice(&n.to_le_bytes());
    OnionIdentity::from_seed(&seed).address()
}

fn pooled(n: u16, sources: &[Source], answered: bool) -> Pooled {
    let mut p = Pooled::new(onion(n));
    for source in sources {
        p.add(*source);
    }
    p.answered = answered;
    p
}

fn same_rank(peer: &[u8; 32]) -> [u8; 32] {
    *peer
}

#[test]
fn one_listing_or_answer_gives_two_of_the_six_neighbours_at_most() {
    assert_eq!(MAX_PER_SOURCE, 2);
    let (mika, tao) = (
        Source::Answer(onion(900)),
        Source::Listing(kenji().public()),
    );
    let mut pool = Vec::new();
    // 10 from one peer's answers, 10 from one owner's listings, 1 from
    // both, 1 pasted.
    for n in 0..10 {
        pool.push(pooled(n, &[mika], false));
        pool.push(pooled(100 + n, &[tao], false));
    }
    pool.push(pooled(200, &[mika, tao], false));
    pool.push(pooled(300, &[Source::Pasted], false));
    let callable: Vec<&Pooled> = pool.iter().collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    let from = |n: std::ops::Range<u16>| {
        let range: HashSet<OnionAddress> = n.map(onion).collect();
        chosen.iter().filter(|c| range.contains(c)).count()
    };
    // The one from both is charged to one of them: 4 places for the two,
    // and the pasted one.
    assert_eq!(chosen.len(), 5);
    assert!(from(0..10) <= 2 && from(100..110) <= 2);
    assert_eq!(from(0..10) + from(100..110) + from(200..201), 4);
    assert!(chosen.contains(&onion(300)));
    // Two of the answer linked already: none more from it.
    let linked = [&pool[0], &pool[2]];
    let rest: Vec<&Pooled> = pool[4..].iter().collect();
    let chosen = choose(&linked, &rest, 4, same_rank);
    let answer: HashSet<OnionAddress> = (0..10).map(onion).collect();
    assert!(chosen.iter().all(|c| !answer.contains(c)));
}

#[test]
fn a_neighbour_and_a_listing_of_one_attacker_hold_two_places_each() {
    // orin is linked, and orin's answers name the sybils; orin also lists
    // them as its own beacons.
    let (by_answer, by_listing) = (Source::Answer(onion(900)), Source::Listing(orin().public()));
    let linked = pooled(900, &[Source::Contact], true);
    let sybils: Vec<Pooled> = (0..10)
        .map(|n| pooled(n, &[by_answer, by_listing], true))
        .collect();
    let honest: Vec<Pooled> = (100..110)
        .map(|n| pooled(n, &[Source::Contact], false))
        .collect();
    let callable: Vec<&Pooled> = sybils.iter().chain(&honest).collect();
    // The sybils answered, so they come first: 2 places per source.
    let chosen = choose(&[&linked], &callable, 5, same_rank);
    let of_sybils = |chosen: &[OnionAddress]| {
        let sybils: HashSet<OnionAddress> = (0..10).map(onion).collect();
        chosen.iter().filter(|c| sybils.contains(c)).count()
    };
    assert_eq!(chosen.len(), 5);
    assert_eq!(of_sybils(&chosen), 2 * MAX_PER_SOURCE);
    // Two sybils linked already: two places left for them, whichever
    // source each was charged to.
    let targeted = [&linked, &sybils[0], &sybils[1]];
    let rest: Vec<&Pooled> = sybils[2..].iter().chain(&honest).collect();
    let chosen = choose(&targeted, &rest, 3, same_rank);
    assert_eq!(of_sybils(&chosen), 2);
}

#[test]
fn two_sources_naming_the_same_sybils_take_four_places() {
    let (mika, tao) = (
        Source::Answer(onion(900)),
        Source::Listing(kenji().public()),
    );
    let sybils: Vec<Pooled> = (0..10).map(|n| pooled(n, &[mika, tao], false)).collect();
    let callable: Vec<&Pooled> = sybils.iter().collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    assert_eq!(chosen.len(), 2 * MAX_PER_SOURCE);
    // Linked, all four: none more.
    let targeted: Vec<&Pooled> = sybils[..4].iter().collect();
    let rest: Vec<&Pooled> = sybils[4..].iter().collect();
    assert!(choose(&targeted, &rest, 2, same_rank).is_empty());
}

#[test]
fn three_honest_sources_fill_six_places() {
    let sources = [
        Source::Answer(onion(900)),
        Source::Answer(onion(901)),
        Source::Listing(lina().public()),
    ];
    // Each address named by all three.
    let shared: Vec<Pooled> = (0..10).map(|n| pooled(n, &sources, false)).collect();
    let callable: Vec<&Pooled> = shared.iter().collect();
    assert_eq!(choose(&[], &callable, 6, same_rank).len(), 6);
    // Two of them only: four.
    let two: Vec<Pooled> = (0..10).map(|n| pooled(n, &sources[..2], false)).collect();
    let callable: Vec<&Pooled> = two.iter().collect();
    assert_eq!(choose(&[], &callable, 6, same_rank).len(), 4);
    // Each its own addresses, some shared: six too.
    let mut own: Vec<Pooled> = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        let i = u16::try_from(i).unwrap();
        own.extend((0..3).map(|n| pooled(100 + 10 * i + n, &[*source], false)));
    }
    own.push(pooled(200, &sources, false));
    let callable: Vec<&Pooled> = own.iter().collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    assert_eq!(chosen.len(), 6);
}

#[test]
fn a_linked_listing_address_still_counts_against_its_owner() {
    let owner = orin().public();
    let mut candidates = Candidates::new();
    // orin's beacons name 0..3; 0 and 1 are called, and their links open.
    let listed: Vec<_> = (0..3).map(|n| (onion(n), owner)).collect();
    let pool = candidates.pool(&listed, &HashSet::new());
    let linked: HashSet<OnionAddress> = [onion(0), onion(1)].into();
    for peer in &linked {
        candidates.keep(&pool[peer], &linked);
        candidates.answered(*peer);
    }
    // orin moves its beacons to 10..20: the two linked are still orin's.
    let listed: Vec<_> = (10..20).map(|n| (onion(n), owner)).collect();
    let pool = candidates.pool(&listed, &linked);
    let targeted: Vec<&Pooled> = linked.iter().map(|peer| &pool[peer]).collect();
    let callable: Vec<&Pooled> = (pool.values())
        .filter(|p| !linked.contains(&p.peer))
        .collect();
    assert!(choose(&targeted, &callable, 4, same_rank).is_empty());
    // Let go, the two that answered come first, and are still charged to
    // orin: 2 places for all of orin's.
    let pool = candidates.pool(&listed, &HashSet::new());
    let callable: Vec<&Pooled> = pool.values().collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    assert_eq!(chosen.len(), MAX_PER_SOURCE);
    assert!(chosen.iter().all(|c| linked.contains(c)));
}

#[test]
fn addresses_no_source_vouches_for_share_two_places() {
    let unsourced: Vec<Pooled> = (0..10).map(|n| pooled(n, &[], true)).collect();
    let honest: Vec<Pooled> = (100..110)
        .map(|n| pooled(n, &[Source::Contact], false))
        .collect();
    let callable: Vec<&Pooled> = unsourced.iter().chain(&honest).collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    let of_unsourced = |chosen: &[OnionAddress]| {
        let unsourced: HashSet<OnionAddress> = (0..10).map(onion).collect();
        chosen.iter().filter(|c| unsourced.contains(c)).count()
    };
    assert_eq!(chosen.len(), 6);
    assert_eq!(of_unsourced(&chosen), MAX_PER_SOURCE);
    // Two linked already: none more.
    let targeted = [&unsourced[0], &unsourced[1]];
    let rest: Vec<&Pooled> = unsourced[2..].iter().chain(&honest).collect();
    let chosen = choose(&targeted, &rest, 4, same_rank);
    assert_eq!(chosen.len(), 4);
    assert_eq!(of_unsourced(&chosen), 0);
}

#[test]
fn addresses_relayed_by_a_contact_share_two_places() {
    // lina, a contact, gives her own address, then 7 of strangers.
    let lina_at = onion(500);
    let mut peers = vec![key(&lina_at)];
    peers.extend((0..7).map(|n| key(&onion(n))));
    let given = relayed(lina().public(), &peers);
    assert_eq!(given[0], (lina_at, Source::Contact));
    let mut candidates = Candidates::new();
    for (peer, source) in given.iter().copied() {
        candidates.learn(peer, source, &HashSet::new());
    }
    // The strangers answered before: they come first, and still share 2.
    for n in 0..7 {
        candidates.answered(onion(n));
    }
    let pool = candidates.pool(&[], &HashSet::new());
    let callable: Vec<&Pooled> = pool.values().collect();
    let chosen = choose(&[], &callable, 6, same_rank);
    assert_eq!(chosen.len(), 1 + MAX_PER_SOURCE);
    assert!(chosen.contains(&lina_at));
    let by_lina = Source::Relayed(lina().public());
    assert!(given[1..].iter().all(|(_, source)| *source == by_lina));
}

#[test]
fn peers_that_answered_are_called_first() {
    let pool: Vec<Pooled> = (0..10)
        .map(|n| pooled(n, &[Source::Contact], n >= 7))
        .collect();
    let callable: Vec<&Pooled> = pool.iter().collect();
    let chosen = choose(&[], &callable, 3, same_rank);
    let expected: HashSet<OnionAddress> = (7..10).map(onion).collect();
    assert_eq!(chosen.into_iter().collect::<HashSet<_>>(), expected);
    // Then the others, in the mesh's order.
    let chosen = choose(&[], &callable, 4, same_rank);
    let first = (0..7)
        .map(onion)
        .min_by_key(OnionAddress::to_bytes)
        .unwrap();
    assert!(chosen.contains(&first));
}

#[test]
fn candidates_are_bounded() {
    let mut candidates = Candidates::new();
    let busy: HashSet<OnionAddress> = [onion(0), onion(1)].into();
    let mika = Source::Answer(onion(60_000));
    candidates.learn(onion(0), mika, &busy);
    candidates.learn(onion(1), mika, &busy);
    candidates.learn(onion(2), mika, &busy);
    candidates.answered(onion(2));
    // A flood of answers, from many peers.
    for n in 3..2000 {
        candidates.learn(onion(n), Source::Answer(onion(50_000 + n)), &busy);
        assert!(candidates.len() <= MAX_CANDIDATES);
    }
    assert_eq!(candidates.len(), MAX_CANDIDATES);
    // Those linked or called stay, and those that answered.
    for n in 0..3 {
        assert!(candidates.get(&onion(n)).is_some(), "{n}");
    }
    // A second peer giving it: no longer one peer's alone.
    candidates.learn(onion(1), Source::Answer(onion(60_001)), &busy);
    assert_eq!(candidates.get(&onion(1)).unwrap().sole(), None);
    assert_eq!(candidates.get(&onion(0)).unwrap().sole(), Some(mika));
    candidates.forget(&onion(0));
    assert!(candidates.get(&onion(0)).is_none());
}

#[test]
fn the_same_peer_or_owner_saying_it_again_is_still_one_source() {
    let mika = Source::Answer(onion(900));
    let owner = Source::Listing(kenji().public());
    let mut candidates = Candidates::new();
    let busy = HashSet::new();
    // mika answers every minute with the same addresses.
    for _ in 0..5 {
        for n in 0..16 {
            candidates.learn(onion(n), mika, &busy);
        }
    }
    let pool: Vec<Pooled> = (0..16)
        .map(|n| candidates.get(&onion(n)).unwrap().clone())
        .collect();
    assert!(pool.iter().all(|p| p.sole() == Some(mika)));
    let callable: Vec<&Pooled> = pool.iter().collect();
    assert_eq!(choose(&[], &callable, 6, same_rank).len(), MAX_PER_SOURCE);
    // An owner's address in the beacons of two of its listings.
    let mut twice = Pooled::new(onion(100));
    twice.add(owner);
    twice.add(owner);
    assert_eq!(twice.sole(), Some(owner));
}

#[test]
fn a_strangers_answers_never_push_out_what_a_contact_gave() {
    let mut candidates = Candidates::new();
    let busy = HashSet::new();
    candidates.learn(onion(0), Source::Contact, &busy);
    candidates.learn(onion(1), Source::Pasted, &busy);
    // One answering stranger floods addresses that all answer.
    let mika = Source::Answer(onion(60_000));
    for n in 2..2000 {
        candidates.learn(onion(n), mika, &busy);
        candidates.answered(onion(n));
        assert!(candidates.len() <= MAX_CANDIDATES);
    }
    assert!(candidates.get(&onion(0)).is_some());
    assert!(candidates.get(&onion(1)).is_some());
    // Given by a contact as well, a stranger's address is kept too.
    candidates.learn(onion(1999), Source::Contact, &busy);
    for n in 2000..3000 {
        candidates.learn(onion(n), mika, &busy);
    }
    assert!(candidates.get(&onion(1999)).is_some());
}

#[test]
fn addresses_given_are_bounded_and_without_the_asker() {
    let neighbours: Vec<OnionKey> = (0..6).map(|n| key(&onion(n))).collect();
    let beacons: Vec<OnionKey> = (3..40).map(|n| key(&onion(n))).collect();
    let me = key(&onion(500));
    let asker = key(&onion(4));
    let given = addresses(
        None,
        &neighbours,
        &beacons,
        &[me, asker],
        MAX_PEERS,
        same_rank,
    );
    assert_eq!(given.len(), MAX_PEERS);
    assert_eq!(given.iter().collect::<HashSet<_>>().len(), MAX_PEERS);
    assert!(!given.contains(&me) && !given.contains(&asker));
    // The neighbours, who answered, before the beacons.
    for n in [0, 1, 2, 3, 5] {
        assert!(given[..5].contains(&key(&onion(n))));
    }
    // For a contact: the own address first, 8 in all.
    let given = addresses(
        Some(me),
        &neighbours,
        &beacons,
        &[],
        MAX_LOBBY_PEERS,
        same_rank,
    );
    assert_eq!(given.len(), MAX_LOBBY_PEERS);
    assert_eq!(given[0], me);
    let none = addresses(None, &[], &[], &[], MAX_LOBBY_PEERS, same_rank);
    assert!(none.is_empty());
}
