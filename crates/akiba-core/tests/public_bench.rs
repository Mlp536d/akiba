//! The simulated bench of public rooms and the directory: the real `mesh`,
//! `Directory`, `PublicLive` and `PublicChain`, real signatures (the work at
//! the low effort of `test-hooks`), over a model of the network, without Tor
//! or MLS.
//!
//! Each node has one mesh per overlay it is in: the directory, its public
//! rooms, its private rooms. The frames of a private room travel on the links
//! of its members only; they stand for the MLS ciphertext, and carry the ids
//! in clear so that the search is seen to find them. Every frame a node
//! receives is searched for those ids: the group id, the room id, the subject
//! of an invisible room, the identities of its plain members and the key of
//! each member's onion service for the room.
//!
//! What a count of zero proves: the public objects built here, in the core's
//! wire encoding, and the overlays as this model separates them, carry no id
//! of a private room. It does not prove what the runtime puts on a public
//! link, nor how it builds a listing: the bench builds both itself. For that,
//! see `a_directory_link_never_carries_a_private_room_id` in
//! `tests/directory.rs`, which searches the bytes of a directory link, and
//! `a_listed_room_listing_shows_no_member_nor_count_nor_group_id` in
//! `tests/requests.rs`.
//! `the_search_counts_what_leaks_on_a_public_path` shows that a leak on a
//! public path is counted.
//!
//! Left out: members offline (`mesh_bench` covers it), the limits per link,
//! the catch-up, the pauses of the runtime but one of [`RETRY`] after a
//! refused call, the rotation of the incoming links of the directory. The
//! meshes are not planned again once the traffic starts. A node knows a fixed
//! random pool of [`DIRECTORY_POOL`] directory peers, and the `Peers` it is
//! sent are ignored.
//!
//! An identity that a member itself showed (its attendance or message in a
//! public room, a listing it owns or moderates, its beacon, its message in
//! another private room it shares with the node) is not counted as seen
//! through the private room it is a needle of: it is counted apart. The ids,
//! the subject and the service keys of a room are never excused.
//!
//! `cargo test -q --locked -p akiba-core --release --test public_bench --
//! --include-ignored --nocapture` runs the tests at 2 000 nodes too and
//! prints each report.

mod bench_model;
mod public_sim;

use std::time::Duration;

use akiba_proto::listing::ListingKind;
use akiba_proto::message::RoomId;
use bench_model::{pick, print, secs};
use public_sim::*;

/// `count` of `nodes` for room `room` of a run.
fn some(sim: &Sim, count: usize, room: usize) -> Vec<usize> {
    pick(sim.ids.len(), count, &[9; 32], room)
}

#[test]
#[ignore = "2 000 nodes: run with --release -- --ignored"]
fn a_public_room_of_2000_p95_under_10s() {
    let mut sim = Sim::new(2_000, 1);
    sim.directory();
    let o = sim.public_room((0..2_000).collect(), false);
    let messages = sim.burst(o, 10);
    sim.run(END);
    let report = sim.report(&messages);
    print("public room of 2000", &report);
    assert!(report.delivered >= 0.999, "delivered {}", report.delivered);
    assert!(report.p95 < secs(10), "p95 {:?}", report.p95);
    assert_eq!(report.outsiders_reached, 0);
}

#[test]
#[ignore = "2 000 nodes: run with --release -- --ignored"]
fn a_listing_reaches_2000_nodes_in_under_60s() {
    let mut sim = Sim::new(2_000, 2);
    sim.directory();
    sim.list(
        ListingKind::Public,
        word(ListingKind::Public, 0),
        SUBJECT,
        7,
        11,
    );
    sim.run(TRAFFIC + secs(60));
    let mut report = sim.report(&[]);
    // No message here: the share of nodes the listing reached.
    report.delivered = sim.listed_at.len() as f64 / 2_000.0;
    print("one listing, 2000 nodes", &report);
    assert_eq!(sim.listed_at.len(), 2_000);
    assert!(
        report.directory_converged < secs(60),
        "{:?}",
        report.directory_converged
    );
}

/// 300 nodes: a public room of 60 of them, and a private room of 20, of
/// which 10 in the public room, its owner and one plain member each owning a
/// public room.
fn private_among_public(listed: bool, seed: u8) -> (Sim, Vec<usize>) {
    let mut sim = Sim::new(300, seed);
    sim.directory();
    let private: Vec<usize> = (0..20).collect();
    let mut messages = Vec::new();
    let o = sim.private_room(private, listed);
    messages.extend(sim.burst(o, 5));
    let public: Vec<usize> = (10..70).collect();
    let owners = [vec![0, 1], vec![5, 6]];
    for members in [public]
        .into_iter()
        .chain(owners.map(|two| two.into_iter().chain(100..130).collect()))
    {
        let o = sim.public_room(members, true);
        messages.extend(sim.burst(o, 5));
    }
    sim.run(END);
    (sim, messages)
}

/// The control of the two tests below: what they count at zero is counted
/// when it is there. Forbidden bytes are put, on purpose, into real listings
/// that the directory carries to everyone, and a private frame on the
/// directory links.
#[test]
fn the_search_counts_what_leaks_on_a_public_path() {
    let mut sim = Sim::new(60, 7);
    sim.directory();
    let o = sim.private_room((0..20).collect(), false);
    let private = &sim.privates[0];
    let group = private.group;
    let subject = private.subject.clone();
    let service = private.services[&9];
    // The first is published by a plain member: its own identity is excused,
    // the group id it carries is not.
    let leaks = [
        (group, SUBJECT, 5),
        (RoomId::private(&group).0, SUBJECT, 40),
        (sim.bytes[8], SUBJECT, 41),
        (service, SUBJECT, 42),
        (word(ListingKind::Public, 99), subject.as_str(), 43),
    ];
    for (salt, subject, owner) in leaks {
        sim.list(ListingKind::Public, salt, subject, owner, 44);
    }
    let message = sim.message(o, 2, TRAFFIC + secs(20));
    let frame = sim.messages[message].frame;
    sim.run(TRAFFIC + secs(10));
    for needle in [
        Needle::GroupId,
        Needle::RoomId,
        Needle::Subject,
        Needle::Member,
        Needle::Service,
    ] {
        // Nodes 45 to 59, outside the room and named by none of these
        // listings, all received it.
        let counted = (45..60).all(|n| sim.seen_outside.contains(&(n, 0, needle)));
        assert!(counted, "{needle:?} not counted");
    }
    assert!(sim.material.own_public > 0);
    let before = sim.report(&[message]);
    assert!(before.outsider_ids_seen > 0);
    assert_eq!(before.outsiders_reached, 0);
    // A private frame that leaves its room is counted as reaching outsiders.
    sim.relay(2, 0, frame, None);
    sim.run(END);
    assert!(sim.report(&[message]).outsiders_reached > 0);
}

#[test]
fn an_invisible_private_room_is_never_seen_by_outsiders() {
    let (sim, messages) = private_among_public(false, 3);
    let report = sim.report(&messages);
    print("invisible private room", &report);
    sim.print_material("invisible private room");
    assert!(report.delivered >= 0.999, "delivered {}", report.delivered);
    // The measure had something to look at, and finds what it looks for.
    assert!(sim.material.frames > 10_000 && sim.material.member_hits > 0);
    assert!(sim.material.own_public > 0);
    assert_eq!(report.outsider_ids_seen, 0);
    assert_eq!(report.outsiders_reached, 0);
}

#[test]
fn a_listed_private_room_shows_only_its_listing() {
    let (sim, messages) = private_among_public(true, 4);
    let report = sim.report(&messages);
    print("listed private room", &report);
    sim.print_material("listed private room");
    // The listing reached everyone, outsiders too, with its owner named.
    let listing = &sim.listings[0].0.listing;
    assert_eq!(listing.kind, ListingKind::Listed);
    assert!((20..300).all(|n| sim.listed_at.contains_key(&(n, listing.id))));
    let shown = &sim.frames[sim.listing_frames[&listing.id].0];
    let found = shown.hits.as_ref().expect("received");
    assert!(found.is_empty(), "an id or a plain member listed");
    assert!(sim.material.frames > 10_000 && sim.material.member_hits > 0);
    // No group id, room id or service key, no identity of a plain member, in
    // what this bench builds and routes (see the module doc).
    assert_eq!(report.outsider_ids_seen, 0);
    assert_eq!(report.outsiders_reached, 0);
}

/// Decision 19 bounds what a node *relays*: 5 per author per 10 s. The bound
/// on what is *taken* two hops away holds here only because links are FIFO and
/// the flooder cooperates, sending the same set to every neighbour. One that
/// sends a different set to each neighbour can show up to 5 times the number
/// of links per 10 s two hops away, until it is silenced for 12 h, while each
/// node still relays 5.
#[test]
fn a_public_flooder_is_held_to_5_per_10s_two_hops_away() {
    let mut sim = Sim::new(200, 5);
    sim.directory();
    let o = sim.public_room((0..200).collect(), false);
    let flooder = 3;
    // 10 messages a second for 30 s, past its own limit, to every neighbour.
    let flood: Vec<usize> = (0..300)
        .map(|i| {
            let at = TRAFFIC + Duration::from_millis(100) * i;
            let message = sim.message(o, flooder, at);
            sim.model.at(at, Event::Flood { message });
            message
        })
        .collect();
    sim.run(END);
    let near = &sim.peers[flooder][&o].links;
    let (mut most_taken, mut most_relayed) = (0, 0);
    for node in (0..200).filter(|n| *n != flooder && !near.contains_key(n)) {
        // Over any 10 s of the times the messages were signed.
        for start in 0..flood.len() {
            let window = &flood[start..(start + 100).min(flood.len())];
            let taken = window
                .iter()
                .filter(|m| sim.taken.contains_key(&(node, **m)));
            most_taken = most_taken.max(taken.count());
            let relayed = window.iter().filter(|m| sim.relayed.contains(&(node, **m)));
            most_relayed = most_relayed.max(relayed.count());
        }
    }
    println!(
        "public flood: 300 sent to {} neighbours; two hops away at most {most_taken} taken \
         and {most_relayed} relayed per 10 s (bound 5)",
        near.len()
    );
    assert!(!near.is_empty() && most_taken > 0 && most_relayed > 0);
    assert!(most_taken <= 5, "{most_taken}");
    assert!(most_relayed <= 5, "{most_relayed}");
}

#[test]
#[ignore = "2 000 nodes: run with --release -- --ignored"]
fn twenty_public_rooms_and_forty_private_ones_on_2000_nodes() {
    let mut sim = Sim::new(2_000, 6);
    sim.directory();
    let (mut public, mut private) = (Vec::new(), Vec::new());
    // Half of the private rooms are listed.
    for room in 0..40 {
        let mut members = some(&sim, 25, room);
        members.rotate_left(room % 25);
        let o = sim.private_room(members, room % 2 == 0);
        private.extend(sim.burst(o, 3));
    }
    for room in 0..20 {
        // Among them, members of private rooms, some of their owners.
        let mut members = some(&sim, 50, 100 + room);
        members.rotate_left(room);
        for (i, node) in some(&sim, 25, room).into_iter().take(4).enumerate() {
            if !members.contains(&node) {
                members.insert(i.min(members.len()), node);
            }
        }
        let o = sim.public_room(members, true);
        public.extend(sim.burst(o, 3));
    }
    sim.run(END);
    let (of_public, of_private) = (sim.report(&public), sim.report(&private));
    print("20 public rooms, 2000 nodes", &of_public);
    print("40 private rooms, 2000 nodes", &of_private);
    sim.print_material("20 public and 40 private rooms");
    for report in [of_public, of_private] {
        assert!(report.delivered >= 0.999, "delivered {}", report.delivered);
        assert!(report.p95 < secs(10), "p95 {:?}", report.p95);
        assert!(report.directory_converged < secs(60));
        assert_eq!(report.outsiders_reached, 0);
        assert_eq!(report.outsider_ids_seen, 0);
    }
    assert!(sim.material.frames > 10_000 && sim.material.member_hits > 0);
}
