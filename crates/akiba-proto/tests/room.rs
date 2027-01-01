use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::{Lifetime, RoomId, Timestamp};
use akiba_proto::room::{
    Ban, MAX_BANS, MAX_FORMER, MAX_MEMBERS, MAX_MODERATORS, MAX_STATE_BYTES, MUTE_DURATION,
    MemberEntry, Mute, OpRefusal, Rank, Role, RoomName, RoomNameError, RoomOp, RoomState, Topic,
    TopicError, mute_until,
};
use akiba_proto::wire::WireError;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const T: Timestamp = Timestamp(1_800_000_000_000);

fn person(seed: u8) -> PublicIdentity {
    Identity::from_secret_bytes(&[seed; 32]).public()
}

fn kenji() -> PublicIdentity {
    person(1)
}
fn lina() -> PublicIdentity {
    person(2)
}
fn noor() -> PublicIdentity {
    person(3)
}
fn sam() -> PublicIdentity {
    person(4)
}
fn yuki() -> PublicIdentity {
    person(5)
}
fn orin() -> PublicIdentity {
    person(6)
}

fn nick(s: &str) -> Nick {
    Nick::parse(s).unwrap()
}

fn add(who: PublicIdentity) -> RoomOp {
    RoomOp::Add {
        who,
        at: T,
        by_phrase: false,
    }
}

fn room() -> RoomState {
    RoomState::create(RoomName::parse("#tea").unwrap(), kenji(), T)
}

fn ok(state: &RoomState, author: PublicIdentity, op: RoomOp) -> RoomState {
    state.apply(author, &op).unwrap()
}

/// kenji owner, lina moderator, sam and yuki members, orin banned, noor outside.
fn busy_room() -> RoomState {
    let mut s = room();
    for who in [lina(), sam(), yuki()] {
        s = ok(&s, kenji(), add(who));
    }
    s = ok(&s, kenji(), RoomOp::Op(lina()));
    ok(
        &s,
        kenji(),
        RoomOp::Ban {
            who: orin(),
            nick: nick("orin"),
        },
    )
}

/// Section 5.2 of the design, one row per operation. The match has no wildcard:
/// a new operation does not compile until it has its row.
fn allowed(role: Role, op: &RoomOp) -> bool {
    let staff = matches!(role, Role::Owner | Role::Moderator);
    let owner = role == Role::Owner;
    match op {
        RoomOp::Add { .. } => staff,
        RoomOp::Kick(_) => staff,
        RoomOp::Ban { .. } => staff,
        RoomOp::Unban(_) => staff,
        RoomOp::Topic(_) => staff,
        RoomOp::Op(_) => owner,
        RoomOp::Deop(_) => owner,
        RoomOp::Transfer(_) => owner,
        RoomOp::Abandon => owner,
        RoomOp::EphemeralOnly(_) => owner,
        RoomOp::History(_) => owner,
        RoomOp::Leave(_) => true,
        RoomOp::MaxLifetime(_) => owner,
        RoomOp::ModeratorRequired(_) => owner,
        RoomOp::Mute { .. } => staff,
        RoomOp::Listed(_) => owner,
    }
}

#[test]
fn rights_match_the_table_of_the_design() {
    let s = busy_room();
    let authors = [
        (kenji(), Role::Owner),
        (lina(), Role::Moderator),
        (sam(), Role::Member),
    ];
    for (author, role) in authors {
        assert_eq!(s.role(&author), Some(role));
        let ops = [
            add(noor()),
            RoomOp::Kick(yuki()),
            RoomOp::Ban {
                who: yuki(),
                nick: nick("yuki"),
            },
            RoomOp::Unban(orin()),
            RoomOp::Topic(Topic::parse("Green tea only").unwrap()),
            RoomOp::Op(yuki()),
            RoomOp::Deop(lina()),
            RoomOp::Transfer(yuki()),
            RoomOp::Abandon,
            RoomOp::EphemeralOnly(Some(T)),
            RoomOp::History(true),
            RoomOp::Leave(author),
            RoomOp::MaxLifetime(Lifetime::H4),
            RoomOp::ModeratorRequired(true),
            RoomOp::Mute {
                who: yuki(),
                until: mute_until(T),
            },
            RoomOp::Listed(Some(akiba_proto::listing::ListingId([1; 32]))),
        ];
        for op in ops {
            let got = s.apply(author, &op);
            let expected = match (&op, allowed(role, &op)) {
                (_, false) => Err(OpRefusal::NotAllowed),
                // 5.2: with a moderator, the owner hands over instead of leaving nobody.
                (RoomOp::Abandon, true) => Err(OpRefusal::OwnerMustHandOver),
                (RoomOp::Leave(_), true) if role == Role::Owner => {
                    Err(OpRefusal::OwnerMustHandOver)
                }
                (_, true) => Ok(()),
            };
            assert_eq!(got.map(|_| ()), expected, "{role:?} {op:?}");
        }
        // Nobody makes someone else leave.
        assert_eq!(
            s.apply(author, &RoomOp::Leave(yuki())).map(|_| ()),
            Err(OpRefusal::NotAllowed),
        );
    }
    // Someone outside the room can do nothing, not even leave.
    for op in [add(noor()), RoomOp::Leave(noor()), RoomOp::Kick(sam())] {
        assert_eq!(s.apply(noor(), &op).map(|_| ()), Err(OpRefusal::NotAllowed));
    }
}

#[test]
fn nobody_can_kick_or_ban_the_owner() {
    let s = busy_room();
    for author in [kenji(), lina()] {
        assert_eq!(
            s.apply(author, &RoomOp::Kick(kenji())).map(|_| ()),
            Err(OpRefusal::OwnerIsProtected)
        );
        let ban = RoomOp::Ban {
            who: kenji(),
            nick: nick("kenji"),
        };
        assert_eq!(
            s.apply(author, &ban).map(|_| ()),
            Err(OpRefusal::OwnerIsProtected)
        );
    }
}

#[test]
fn a_banned_moderator_loses_the_role_and_cannot_be_added() {
    let mut s = busy_room();
    s = ok(&s, kenji(), add(noor()));
    s = ok(&s, kenji(), RoomOp::Op(noor()));
    // A moderator may ban another moderator.
    s = ok(
        &s,
        lina(),
        RoomOp::Ban {
            who: noor(),
            nick: nick("noor"),
        },
    );
    assert_eq!(s.role(&noor()), None);
    assert_eq!(s.moderators, vec![lina()]);
    assert!(s.former.contains(&noor()));
    assert!(
        s.bans
            .iter()
            .any(|b| b.who == noor() && b.nick == nick("noor"))
    );
    assert_eq!(
        s.apply(kenji(), &add(noor())).map(|_| ()),
        Err(OpRefusal::Banned)
    );
    // After an unban, noor comes back as a plain member.
    s = ok(&s, lina(), RoomOp::Unban(noor()));
    s = ok(&s, lina(), add(noor()));
    assert_eq!(s.role(&noor()), Some(Role::Member));
    // A ban holds for someone who never came in, too.
    let outsider = person(9);
    s = ok(
        &s,
        lina(),
        RoomOp::Ban {
            who: outsider,
            nick: nick("sam"),
        },
    );
    assert!(!s.former.contains(&outsider));
    assert_eq!(
        s.apply(kenji(), &add(outsider)).map(|_| ()),
        Err(OpRefusal::Banned)
    );
}

#[test]
fn someone_added_again_comes_back_as_a_plain_member() {
    // A former moderator.
    let mut s = busy_room();
    s = ok(&s, kenji(), RoomOp::Kick(lina()));
    assert_eq!(s.role(&lina()), None);
    assert!(s.moderators.is_empty());
    assert_eq!(s.former, vec![lina()]);
    s = ok(&s, kenji(), add(lina()));
    assert_eq!(s.role(&lina()), Some(Role::Member));
    assert!(s.former.is_empty());

    // A former owner, after handing over then being kicked.
    let mut s = busy_room();
    s = ok(&s, kenji(), RoomOp::Transfer(sam()));
    assert_eq!(s.owner, Some(sam()));
    assert_eq!(s.moderators, vec![lina(), kenji()]);
    s = ok(&s, sam(), RoomOp::Kick(kenji()));
    s = ok(&s, lina(), add(kenji()));
    assert_eq!(s.role(&kenji()), Some(Role::Member));

    // A moderator who left on their own.
    let mut s = busy_room();
    s = ok(&s, lina(), RoomOp::Leave(lina()));
    s = ok(&s, kenji(), add(lina()));
    assert_eq!(s.role(&lina()), Some(Role::Member));
}

#[test]
fn an_identity_of_the_member_table_cannot_be_added_twice() {
    let s = busy_room();
    for who in [kenji(), lina(), sam()] {
        assert_eq!(
            s.apply(lina(), &add(who)).map(|_| ()),
            Err(OpRefusal::AlreadyMember)
        );
    }
}

#[test]
fn the_owner_hands_over_to_the_oldest_moderator() {
    let mut s = room();
    for who in [lina(), noor()] {
        s = ok(&s, kenji(), add(who));
        s = ok(&s, kenji(), RoomOp::Op(who));
    }
    assert_eq!(s.successor(), Some(lina()));
    s = ok(&s, kenji(), RoomOp::Deop(lina()));
    s = ok(&s, kenji(), RoomOp::Op(lina()));
    assert_eq!(s.moderators, vec![noor(), lina()]);
    assert_eq!(s.successor(), Some(noor()));

    let authority = s.authority();
    assert_eq!(authority.rank(&kenji()), Rank::Owner);
    assert_eq!(authority.rank(&noor()), Rank::Moderator(0));
    assert_eq!(authority.rank(&lina()), Rank::Moderator(1));
    assert_eq!(authority.rank(&sam()), Rank::Member);
    assert!(Rank::Owner < Rank::Moderator(0));
    assert!(Rank::Moderator(0) < Rank::Moderator(1));
    assert!(Rank::Moderator(31) < Rank::Member);

    // The owner cannot leave in place: the application hands over first.
    assert_eq!(
        s.apply(kenji(), &RoomOp::Leave(kenji())).map(|_| ()),
        Err(OpRefusal::OwnerMustHandOver)
    );
    s = ok(&s, kenji(), RoomOp::Transfer(s.successor().unwrap()));
    assert_eq!(s.owner, Some(noor()));
    // The former owner becomes the last moderator.
    assert_eq!(s.moderators, vec![lina(), kenji()]);
    s = ok(&s, kenji(), RoomOp::Leave(kenji()));
    assert_eq!(s.moderators, vec![lina()]);
    assert_eq!(s.role(&kenji()), None);
}

#[test]
fn an_abandoned_room_accepts_no_more_changes_but_leaves() {
    let mut s = room();
    s = ok(&s, kenji(), add(lina()));
    s = ok(&s, kenji(), add(sam()));
    assert_eq!(s.successor(), None);
    s = ok(&s, kenji(), RoomOp::Abandon);
    assert_eq!(s.owner, None);
    assert_eq!(s.role(&kenji()), Some(Role::Member));
    let ops = [
        add(noor()),
        RoomOp::Kick(sam()),
        RoomOp::Ban {
            who: sam(),
            nick: nick("sam"),
        },
        RoomOp::Op(lina()),
        RoomOp::Topic(Topic::parse("").unwrap()),
        RoomOp::History(true),
        RoomOp::MaxLifetime(Lifetime::H4),
        RoomOp::Abandon,
    ];
    for author in [kenji(), lina(), sam()] {
        for op in &ops {
            assert_eq!(
                s.apply(author, op).map(|_| ()),
                Err(OpRefusal::NotAllowed),
                "{op:?}"
            );
        }
    }
    s = ok(&s, kenji(), RoomOp::Leave(kenji()));
    s = ok(&s, sam(), RoomOp::Leave(sam()));
    assert_eq!(s.members.len(), 1);
    assert_eq!(s.former, vec![kenji(), sam()]);
}

#[test]
fn history_is_fixed_on_arrival() {
    let mut s = room();
    s = ok(&s, kenji(), add(lina()));
    s = ok(&s, kenji(), RoomOp::History(true));
    s = ok(
        &s,
        kenji(),
        RoomOp::Add {
            who: sam(),
            at: Timestamp(T.0 + 5),
            by_phrase: true,
        },
    );
    s = ok(&s, kenji(), RoomOp::History(false));
    let entry = |s: &RoomState, who: PublicIdentity| -> MemberEntry {
        s.members.iter().find(|m| m.who == who).unwrap().clone()
    };
    assert!(!entry(&s, lina()).history);
    let sam_entry = entry(&s, sam());
    assert!(sam_entry.history);
    assert!(sam_entry.by_phrase);
    assert_eq!(sam_entry.joined_at, Timestamp(T.0 + 5));
    assert_eq!(sam_entry.invited_by, Some(kenji()));
    assert_eq!(
        s.apply(kenji(), &RoomOp::History(false)).map(|_| ()),
        Err(OpRefusal::NothingToDo)
    );
}

#[test]
fn every_change_is_counted_and_recorded() {
    let s = room();
    assert_eq!(s.rev, 0);
    assert_eq!(s.last, None);
    let op = add(lina());
    let next = ok(&s, kenji(), op.clone());
    assert_eq!(next.rev, 1);
    let last = next.last.clone().unwrap();
    assert_eq!((last.author, last.op), (kenji(), op));
    // A refused change leaves the state as it was.
    assert!(next.apply(lina(), &RoomOp::Op(lina())).is_err());
    assert_eq!(next.rev, 1);
}

fn id(i: usize, tag: u8) -> PublicIdentity {
    let mut seed = [tag; 32];
    seed[0] = (i % 256) as u8;
    seed[1] = (i / 256) as u8;
    Identity::from_secret_bytes(&seed).public()
}

#[test]
fn limits_of_the_room_hold() {
    let mut s = room();
    for i in 0..MAX_MEMBERS - 1 {
        s = ok(&s, kenji(), add(id(i, 10)));
    }
    assert_eq!(s.members.len(), MAX_MEMBERS);
    assert_eq!(
        s.apply(kenji(), &add(lina())).map(|_| ()),
        Err(OpRefusal::RoomFull)
    );
    for i in 0..MAX_MODERATORS {
        s = ok(&s, kenji(), RoomOp::Op(id(i, 10)));
    }
    assert_eq!(
        s.apply(kenji(), &RoomOp::Op(id(MAX_MODERATORS, 10)))
            .map(|_| ()),
        Err(OpRefusal::TooMany)
    );

    // Former members: only the most recent are kept.
    let mut s = room();
    for i in 0..MAX_FORMER + 5 {
        s = ok(&s, kenji(), add(id(i, 11)));
        s = ok(&s, kenji(), RoomOp::Kick(id(i, 11)));
    }
    assert_eq!(s.former.len(), MAX_FORMER);
    assert_eq!(s.former.first(), Some(&id(5, 11)));
    assert_eq!(s.former.last(), Some(&id(MAX_FORMER + 4, 11)));

    // Bans.
    let mut s = room();
    for i in 0..MAX_BANS {
        s = ok(
            &s,
            kenji(),
            RoomOp::Ban {
                who: id(i, 12),
                nick: nick("sam"),
            },
        );
    }
    let ban = RoomOp::Ban {
        who: sam(),
        nick: nick("sam"),
    };
    assert_eq!(s.apply(kenji(), &ban).map(|_| ()), Err(OpRefusal::TooMany));
    assert!(s.encode().len() <= MAX_STATE_BYTES);
}

#[test]
fn a_full_room_fits_in_its_bound() {
    let long = "\u{4e00}".repeat(24);
    let mut members: Vec<MemberEntry> = (0..MAX_MEMBERS)
        .map(|i| MemberEntry {
            who: id(i, 1),
            joined_at: Timestamp(u64::MAX),
            history: true,
            invited_by: Some(id(i, 9)),
            by_phrase: true,
        })
        .collect();
    members.sort_by_key(|m| m.who.to_bytes());
    let moderators: Vec<_> = members[1..=MAX_MODERATORS].iter().map(|m| m.who).collect();
    let mut bans: Vec<Ban> = (0..MAX_BANS)
        .map(|i| Ban {
            who: id(i, 2),
            nick: nick(&long),
        })
        .collect();
    bans.sort_by_key(|b| b.who.to_bytes());
    let mut s = room();
    s.name = RoomName::parse(&"\u{4e00}".repeat(32)).unwrap();
    s.topic = Topic::parse(&"\u{4e00}".repeat(200)).unwrap();
    s.owner = Some(members[0].who);
    s.moderators = moderators;
    s.members = members;
    s.former = (0..MAX_FORMER).map(|i| id(i, 3)).collect();
    s.bans = bans;
    s.mutes = s.members[1..]
        .iter()
        .map(|m| Mute {
            who: m.who,
            until: Timestamp(u64::MAX),
        })
        .collect();
    s.settings.ephemeral_since = Some(Timestamp(u64::MAX));
    s.settings.moderator_required = true;
    s.rev = u64::MAX;
    s.last = Some(akiba_proto::room::OpRecord {
        author: id(0, 1),
        op: RoomOp::Ban {
            who: id(0, 4),
            nick: nick(&long),
        },
    });
    let bytes = s.encode();
    assert!(bytes.len() <= MAX_STATE_BYTES, "{}", bytes.len());
    assert_eq!(RoomState::decode(&bytes), Ok(s));
}

type Breakage = Box<dyn Fn(&mut RoomState)>;

#[test]
fn decode_refuses_unsorted_duplicate_or_oversized_states() {
    let good = busy_room();
    assert_eq!(RoomState::decode(&good.encode()), Ok(good.clone()));

    let broken: Vec<(&str, Breakage)> = vec![
        ("unsorted members", Box::new(|s| s.members.reverse())),
        (
            "duplicate member",
            Box::new(|s| {
                let first = s.members[0].clone();
                s.members.insert(0, first);
            }),
        ),
        (
            "duplicate moderator",
            Box::new(|s| s.moderators.push(s.moderators[0])),
        ),
        (
            "moderator not a member",
            Box::new(|s| s.moderators.push(noor())),
        ),
        (
            "owner as moderator",
            Box::new(|s| s.moderators.push(kenji())),
        ),
        ("owner not a member", Box::new(|s| s.owner = Some(noor()))),
        ("moderators without an owner", Box::new(|s| s.owner = None)),
        ("member also former", Box::new(|s| s.former.push(sam()))),
        (
            "duplicate former",
            Box::new(|s| s.former = vec![noor(), noor()]),
        ),
        (
            "banned member",
            Box::new(|s| {
                s.bans.push(Ban {
                    who: sam(),
                    nick: Nick::parse("sam").unwrap(),
                });
                s.bans.sort_by_key(|b| b.who.to_bytes());
            }),
        ),
        (
            "unsorted bans",
            Box::new(|s| {
                s.bans.push(Ban {
                    who: noor(),
                    nick: Nick::parse("noor").unwrap(),
                });
                s.bans.sort_by_key(|b| b.who.to_bytes());
                s.bans.reverse();
            }),
        ),
        (
            "too many members",
            Box::new(|s| {
                for seed in 100..(100 + MAX_MEMBERS as u8) {
                    s.members.push(MemberEntry {
                        who: person(seed),
                        joined_at: T,
                        history: false,
                        invited_by: None,
                        by_phrase: false,
                    });
                }
                s.members.sort_by_key(|m| m.who.to_bytes());
            }),
        ),
        (
            "too many former",
            Box::new(|s| s.former = (0..=MAX_FORMER).map(|i| id(i, 8)).collect()),
        ),
    ];
    for (what, change) in broken {
        let mut s = good.clone();
        change(&mut s);
        assert_eq!(
            RoomState::decode(&s.encode()),
            Err(WireError::Malformed),
            "{what}"
        );
    }

    let bytes = good.encode();
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(RoomState::decode(&longer), Err(WireError::TrailingBytes));
    assert_eq!(
        RoomState::decode(&vec![0u8; MAX_STATE_BYTES + 1]),
        Err(WireError::TooLarge)
    );
    let mut old = bytes;
    old[0] = 1;
    assert_eq!(
        RoomState::decode(&old),
        Err(WireError::UnsupportedVersion(1))
    );
}

#[test]
fn names_and_topics_follow_their_rules() {
    assert_eq!(RoomName::parse("#tea").unwrap().as_str(), "tea");
    assert_eq!(RoomName::parse("tea").unwrap().to_string(), "#tea");
    assert_eq!(RoomName::parse(""), Err(RoomNameError::Empty));
    assert_eq!(RoomName::parse("#"), Err(RoomNameError::Empty));
    assert!(RoomName::parse(&"a".repeat(32)).is_ok());
    assert_eq!(
        RoomName::parse(&"a".repeat(33)),
        Err(RoomNameError::TooLong)
    );
    assert_eq!(
        RoomName::parse("green tea"),
        Err(RoomNameError::ForbiddenChar(' '))
    );
    assert_eq!(
        RoomName::parse("##tea"),
        Err(RoomNameError::ForbiddenChar('#'))
    );
    // Latin c, Cyrillic о: two alphabets.
    assert_eq!(RoomName::parse("c\u{43e}p"), Err(RoomNameError::Misleading));

    assert!(Topic::parse("").is_ok());
    assert!(Topic::parse(&"é".repeat(200)).is_ok());
    assert_eq!(Topic::parse(&"é".repeat(201)), Err(TopicError::TooLong));
    for bad in ["a\nb", "a\u{7}", "a\u{202e}b", "a\u{2028}b"] {
        assert_eq!(Topic::parse(bad), Err(TopicError::ControlChar), "{bad:?}");
    }
}

#[test]
fn a_private_room_never_takes_the_id_of_a_conversation() {
    let group = [7u8; 32];
    assert_eq!(RoomId::private(&group), RoomId::private(&group));
    assert_ne!(RoomId::private(&group), RoomId::private(&[8u8; 32]));
    assert_ne!(RoomId::private(&group), RoomId::direct(&kenji(), &lina()));
    assert_ne!(RoomId::private(&group), RoomId(group));
}

#[derive(Debug, Clone)]
enum Pick {
    Add(usize, bool),
    Kick(usize),
    Ban(usize),
    Unban(usize),
    Op(usize),
    Deop(usize),
    Transfer(usize),
    Abandon,
    Topic(bool),
    Ephemeral(bool),
    History(bool),
    Leave(usize),
    MaxLifetime(usize),
    ModeratorRequired(bool),
    /// Who, and how many hours after `T`.
    Mute(usize, u8),
}

const POOL: usize = 7;
const LIFETIMES: [Lifetime; 5] = [
    Lifetime::H1,
    Lifetime::H4,
    Lifetime::H8,
    Lifetime::H12,
    Lifetime::H24,
];

fn pick() -> impl Strategy<Value = (usize, Pick)> {
    let who = 0..POOL;
    let op = prop_oneof![
        (who.clone(), any::<bool>()).prop_map(|(w, p)| Pick::Add(w, p)),
        who.clone().prop_map(Pick::Kick),
        who.clone().prop_map(Pick::Ban),
        who.clone().prop_map(Pick::Unban),
        who.clone().prop_map(Pick::Op),
        who.clone().prop_map(Pick::Deop),
        who.clone().prop_map(Pick::Transfer),
        Just(Pick::Abandon),
        any::<bool>().prop_map(Pick::Topic),
        any::<bool>().prop_map(Pick::Ephemeral),
        any::<bool>().prop_map(Pick::History),
        who.clone().prop_map(Pick::Leave),
        (0..LIFETIMES.len()).prop_map(Pick::MaxLifetime),
        any::<bool>().prop_map(Pick::ModeratorRequired),
        (who.clone(), 0..48u8).prop_map(|(w, h)| Pick::Mute(w, h)),
    ];
    (who, op)
}

fn op_of(p: &Pick, people: &[PublicIdentity]) -> RoomOp {
    match *p {
        Pick::Add(w, by_phrase) => RoomOp::Add {
            who: people[w],
            at: T,
            by_phrase,
        },
        Pick::Kick(w) => RoomOp::Kick(people[w]),
        Pick::Ban(w) => RoomOp::Ban {
            who: people[w],
            nick: Nick::parse("yuki").unwrap(),
        },
        Pick::Unban(w) => RoomOp::Unban(people[w]),
        Pick::Op(w) => RoomOp::Op(people[w]),
        Pick::Deop(w) => RoomOp::Deop(people[w]),
        Pick::Transfer(w) => RoomOp::Transfer(people[w]),
        Pick::Abandon => RoomOp::Abandon,
        Pick::Topic(t) => RoomOp::Topic(Topic::parse(if t { "tea" } else { "" }).unwrap()),
        Pick::Ephemeral(on) => RoomOp::EphemeralOnly(on.then_some(T)),
        Pick::History(on) => RoomOp::History(on),
        Pick::Leave(w) => RoomOp::Leave(people[w]),
        Pick::MaxLifetime(i) => RoomOp::MaxLifetime(LIFETIMES[i]),
        Pick::ModeratorRequired(on) => RoomOp::ModeratorRequired(on),
        Pick::Mute(w, hours) => RoomOp::Mute {
            who: people[w],
            until: mute_until(Timestamp(T.0 + u64::from(hours) * 3_600_000)),
        },
    }
}

proptest! {
    #[test]
    fn any_sequence_of_ops_keeps_the_state_valid(
        picks in proptest::collection::vec(pick(), 0..80)
    ) {
        let people: Vec<_> = (1..=POOL as u8).map(person).collect();
        let mut s = RoomState::create(RoomName::parse("tea").unwrap(), people[0], T);
        for (author, p) in &picks {
            let op = op_of(p, &people);
            if let Ok(next) = s.apply(people[*author], &op) {
                prop_assert_eq!(next.rev, s.rev + 1);
                s = next;
            }
            let bytes = s.encode();
            prop_assert!(bytes.len() <= MAX_STATE_BYTES);
            prop_assert_eq!(RoomState::decode(&bytes), Ok(s.clone()));
            let is_member = |who: &PublicIdentity| s.members.iter().any(|m| m.who == *who);
            if let Some(owner) = s.owner {
                prop_assert!(is_member(&owner));
            }
            prop_assert!(s.moderators.iter().all(is_member));
            prop_assert!(s.bans.iter().all(|b| !is_member(&b.who)));
            prop_assert!(s.mutes.iter().all(|m| is_member(&m.who) && Some(m.who) != s.owner));
        }
    }

    #[test]
    fn room_state_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok(s) = RoomState::decode(&bytes) {
            prop_assert_eq!(RoomState::decode(&s.encode()), Ok(s));
        }
    }

    #[test]
    fn a_valid_state_with_changed_bytes_never_panics(
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8)
    ) {
        let mut bytes = busy_room().encode();
        for (at, value) in flips {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        if let Ok(s) = RoomState::decode(&bytes) {
            prop_assert_eq!(RoomState::decode(&s.encode()), Ok(s));
        }
    }
}

#[test]
fn room_types_never_print_names_or_addresses() {
    let topic = Topic::parse("tides at dawn").unwrap();
    let state = ok(&busy_room(), kenji(), RoomOp::Topic(topic.clone()));
    let banned = ok(
        &state,
        kenji(),
        RoomOp::Ban {
            who: noor(),
            nick: nick("noor"),
        },
    );
    let printed = [
        format!("{:?}", RoomName::parse("#tea").unwrap()),
        format!("{topic:?}"),
        format!("{state:?}"),
        format!("{banned:?}"),
        format!("{:?}", banned.last),
    ];
    for text in &printed {
        for secret in ["tea", "tides", "orin", "noor"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    assert_eq!(
        printed[2],
        "RoomState { members: 4, moderators: 1, bans: 1, .. }"
    );
}

#[test]
fn only_the_owner_sets_the_max_lifetime() {
    let mut s = busy_room();
    assert_eq!(s.settings.max_lifetime, Lifetime::MAX);
    let four = RoomOp::MaxLifetime(Lifetime::H4);
    for author in [lina(), sam(), noor()] {
        assert_eq!(
            s.apply(author, &four).map(|_| ()),
            Err(OpRefusal::NotAllowed)
        );
    }
    s = ok(&s, kenji(), four.clone());
    assert_eq!(s.settings.max_lifetime, Lifetime::H4);
    assert_eq!(s.last.as_ref().map(|l| &l.op), Some(&four));
    assert_eq!(
        s.apply(kenji(), &four).map(|_| ()),
        Err(OpRefusal::NothingToDo)
    );
    assert_eq!(RoomState::decode(&s.encode()), Ok(s.clone()));
    s = ok(&s, kenji(), RoomOp::MaxLifetime(Lifetime::H24));
    assert_eq!(s.settings.max_lifetime, Lifetime::MAX);
}

/// The settings and the state as plan 4 encoded them, field by field: what
/// versions 2 and 3 keep.
#[derive(serde::Serialize)]
struct PlanFourSettings {
    ephemeral_since: Option<Timestamp>,
    history: bool,
}

#[derive(serde::Serialize)]
struct PlanFourState {
    name: RoomName,
    topic: Topic,
    owner: Option<PublicIdentity>,
    moderators: Vec<PublicIdentity>,
    members: Vec<MemberEntry>,
    former: Vec<PublicIdentity>,
    bans: Vec<Ban>,
    settings: PlanFourSettings,
    rev: u64,
    last: Option<akiba_proto::room::OpRecord>,
}

fn plan_four_bytes(version: u16, s: &RoomState) -> Vec<u8> {
    let old = PlanFourState {
        name: s.name.clone(),
        topic: s.topic.clone(),
        owner: s.owner,
        moderators: s.moderators.clone(),
        members: s.members.clone(),
        former: s.former.clone(),
        bans: s.bans.clone(),
        settings: PlanFourSettings {
            ephemeral_since: s.settings.ephemeral_since,
            history: s.settings.history,
        },
        rev: s.rev,
        last: s.last.clone(),
    };
    postcard::to_allocvec(&(version, old)).unwrap()
}

#[test]
fn a_state_of_plan_4_reads_with_a_day_as_longest_lifetime() {
    let mut s = ok(&busy_room(), kenji(), RoomOp::EphemeralOnly(Some(T)));
    s = ok(&s, kenji(), RoomOp::History(true));
    for version in [2, 3] {
        let bytes = plan_four_bytes(version, &s);
        let read = RoomState::decode(&bytes).unwrap();
        assert_eq!(read, s, "v{version}");
        assert_eq!(read.settings.max_lifetime, Lifetime::MAX);
        // What a cert of that version hashes: the bytes plan 4 wrote.
        let mut hasher = Sha256::new();
        hasher.update(b"akiba/room/state/v1");
        hasher.update(&bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(akiba_proto::chain::state_digest(version, &s), digest);

        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(RoomState::decode(&longer), Err(WireError::TrailingBytes));
    }
    // The new layout under an old version, or the old one under the new version.
    let mut new = s.encode();
    new[0] = 3;
    assert!(RoomState::decode(&new).is_err());
    assert!(RoomState::decode(&plan_four_bytes(4, &s)).is_err());
}

#[test]
fn a_state_of_plan_4_cannot_carry_a_longest_lifetime() {
    let capped = ok(&busy_room(), kenji(), RoomOp::MaxLifetime(Lifetime::H4));
    let mut back = ok(&capped, kenji(), RoomOp::MaxLifetime(Lifetime::H24));
    // Its setting is gone in the old layout, but not the change it ends with.
    assert_eq!(
        RoomState::decode(&plan_four_bytes(3, &back)),
        Err(WireError::Malformed)
    );
    back.last = None;
    assert_eq!(RoomState::decode(&plan_four_bytes(3, &back)), Ok(back));
}

#[test]
fn only_the_owner_sets_moderator_required() {
    let mut s = busy_room();
    assert!(!s.settings.moderator_required, "off by default");
    let on = RoomOp::ModeratorRequired(true);
    for author in [lina(), sam(), noor()] {
        assert_eq!(s.apply(author, &on).map(|_| ()), Err(OpRefusal::NotAllowed));
    }
    s = ok(&s, kenji(), on.clone());
    assert!(s.settings.moderator_required);
    assert_eq!(
        s.apply(kenji(), &on).map(|_| ()),
        Err(OpRefusal::NothingToDo)
    );
    assert_eq!(RoomState::decode(&s.encode()), Ok(s.clone()));
    s = ok(&s, kenji(), RoomOp::ModeratorRequired(false));
    assert!(!s.settings.moderator_required);
}

fn mute(who: PublicIdentity, at: Timestamp) -> RoomOp {
    RoomOp::Mute {
        who,
        until: mute_until(at),
    }
}

#[test]
fn a_mute_lasts_12_h_from_its_date_and_never_touches_the_owner() {
    assert_eq!(MUTE_DURATION, std::time::Duration::from_secs(12 * 3600));
    assert_eq!(mute_until(T), Timestamp(T.0 + 12 * 3_600_000));
    let s = busy_room();
    for author in [kenji(), lina()] {
        assert_eq!(
            s.apply(author, &mute(kenji(), T)).map(|_| ()),
            Err(OpRefusal::OwnerIsProtected)
        );
    }
    // A member cannot, nobody outside is muted, nor oneself.
    assert_eq!(
        s.apply(sam(), &mute(yuki(), T)).map(|_| ()),
        Err(OpRefusal::NotAllowed)
    );
    assert_eq!(
        s.apply(kenji(), &mute(noor(), T)).map(|_| ()),
        Err(OpRefusal::NotAMember)
    );
    assert_eq!(
        s.apply(lina(), &mute(lina(), T)).map(|_| ()),
        Err(OpRefusal::NotAllowed)
    );
    // No date before the epoch: an end earlier than 12 h is refused.
    let early = RoomOp::Mute {
        who: sam(),
        until: Timestamp(12 * 3_600_000 - 1),
    };
    assert_eq!(
        s.apply(kenji(), &early).map(|_| ()),
        Err(OpRefusal::NotAllowed)
    );

    // A moderator mutes a moderator too, as it may kick one.
    let s2 = ok(&s, kenji(), RoomOp::Op(sam()));
    let muted = ok(&s2, lina(), mute(sam(), T));
    assert_eq!(muted.mute_of(&sam()), Some(mute_until(T)));
    assert_eq!(muted.mute_of(&yuki()), None);
    assert_eq!(RoomState::decode(&muted.encode()), Ok(muted.clone()));

    // Longer only: the same end or an earlier one is nothing to do.
    assert_eq!(
        muted.apply(kenji(), &mute(sam(), T)).map(|_| ()),
        Err(OpRefusal::NothingToDo)
    );
    assert_eq!(
        muted
            .apply(kenji(), &mute(sam(), Timestamp(T.0 - 1)))
            .map(|_| ()),
        Err(OpRefusal::NothingToDo)
    );
    let later = ok(&muted, kenji(), mute(sam(), Timestamp(T.0 + 60_000)));
    assert_eq!(
        later.mute_of(&sam()),
        Some(mute_until(Timestamp(T.0 + 60_000)))
    );
    assert_eq!(later.mutes.len(), 1);

    // Handed the room, a muted moderator is muted no more.
    let owner = ok(&later, kenji(), RoomOp::Transfer(sam()));
    assert_eq!(owner.mute_of(&sam()), None);
    // Out of the room, the mute goes too.
    let kicked = ok(&later, kenji(), RoomOp::Kick(sam()));
    assert!(kicked.mutes.is_empty());
    let banned = ok(
        &later,
        kenji(),
        RoomOp::Ban {
            who: sam(),
            nick: nick("sam"),
        },
    );
    assert!(banned.mutes.is_empty());
    let left = ok(&later, sam(), RoomOp::Leave(sam()));
    assert!(left.mutes.is_empty());
}

#[test]
fn a_far_future_mute_lifts_no_other_mute() {
    let mut s = busy_room();
    s = ok(&s, kenji(), mute(sam(), T));
    let hour = 3_600_000;
    // Still on 11 h later.
    s = ok(&s, kenji(), mute(yuki(), Timestamp(T.0 + 11 * hour)));
    assert_eq!(s.mutes.len(), 2);
    // Over 12 h later, yet no other mute takes it away: only its member does.
    s = ok(&s, lina(), mute(yuki(), Timestamp(T.0 + 12 * hour)));
    assert_eq!(s.mute_of(&sam()), Some(mute_until(T)));
    assert_eq!(s.mutes.len(), 2);

    // A mute dated far ahead, by a wrong clock or a modified client, of yuki:
    // sam's mute stays as it was.
    for far in [Timestamp(T.0 + 48 * hour), Timestamp(u64::MAX)] {
        let s = ok(&s, lina(), mute(yuki(), far));
        assert_eq!(s.mute_of(&sam()), Some(mute_until(T)), "{far:?}");
        assert_eq!(s.mutes.len(), 2);
    }
    // And of sam: then an honest mute of sam comes in, and holds from now.
    let s = ok(&s, lina(), mute(sam(), Timestamp(u64::MAX)));
    let now = Timestamp(T.0 + 13 * hour);
    let s = ok(&s, kenji(), mute(sam(), now));
    assert_eq!(s.mute_of(&sam()), Some(mute_until(now)));
    assert_eq!(
        s.mute_of(&yuki()),
        Some(mute_until(Timestamp(T.0 + 12 * hour)))
    );
    // A running mute is never shortened, even by one that overlaps it.
    assert_eq!(
        s.apply(kenji(), &mute(sam(), Timestamp(now.0 - hour))),
        Err(OpRefusal::NothingToDo)
    );
    assert_eq!(
        s.apply(kenji(), &mute(sam(), Timestamp(now.0 - 12 * hour))),
        Err(OpRefusal::NothingToDo)
    );
    let s = ok(&s, kenji(), mute(sam(), Timestamp(now.0 + hour)));
    assert_eq!(s.mute_of(&sam()), Some(mute_until(Timestamp(now.0 + hour))));
    // Gone with its member.
    let s = ok(&s, kenji(), RoomOp::Kick(sam()));
    assert_eq!(s.mute_of(&sam()), None);
    assert_eq!(s.mutes.len(), 1);
}

#[test]
fn mutes_are_kept_sorted_and_checked_on_decode() {
    let hour = 3_600_000;
    let mut s = busy_room();
    s = ok(&s, kenji(), mute(sam(), T));
    s = ok(&s, kenji(), mute(yuki(), Timestamp(T.0 + 11 * hour)));
    s = ok(&s, lina(), mute(yuki(), Timestamp(T.0 + 12 * hour)));
    assert_eq!(s.mutes.len(), 2);
    // Sorted, unique, members, never the owner: decode checks it.
    let mut bad = s.clone();
    bad.mutes.push(bad.mutes[0].clone());
    assert_eq!(RoomState::decode(&bad.encode()), Err(WireError::Malformed));
    let mut bad = s.clone();
    bad.mutes = vec![Mute {
        who: kenji(),
        until: mute_until(T),
    }];
    assert_eq!(RoomState::decode(&bad.encode()), Err(WireError::Malformed));
    let mut bad = s.clone();
    bad.mutes = vec![Mute {
        who: noor(),
        until: mute_until(T),
    }];
    assert_eq!(RoomState::decode(&bad.encode()), Err(WireError::Malformed));
    let mut bad = ok(&s, kenji(), mute(sam(), Timestamp(T.0 + 12 * hour)));
    bad.mutes.reverse();
    assert_eq!(RoomState::decode(&bad.encode()), Err(WireError::Malformed));
}

#[test]
fn a_state_of_plan_4_carries_neither_a_mute_nor_moderator_required() {
    for (op, mut s) in [
        (RoomOp::ModeratorRequired(true), busy_room()),
        (mute(sam(), T), busy_room()),
    ] {
        s = ok(&s, kenji(), op);
        // Its change last, or only what the change left.
        assert_eq!(
            RoomState::decode(&plan_four_bytes(3, &s)),
            Err(WireError::Malformed)
        );
        // Without the change, the old layout reads, but has lost it.
        s.last = None;
        let read = RoomState::decode(&plan_four_bytes(3, &s)).unwrap();
        assert!(!read.settings.moderator_required && read.mutes.is_empty());
        assert_ne!(read, s);
        assert_eq!(RoomState::decode(&s.encode()), Ok(s));
    }
}
