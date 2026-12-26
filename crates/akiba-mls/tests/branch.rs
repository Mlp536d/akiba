mod common;

use std::collections::BTreeSet;

use akiba_mls::MlsError;
use akiba_mls::branch::{Chain, ChainError, Verdict, Winner, compare, continues};
use akiba_mls::checks::Refusal;
use akiba_mls::room::{LeaveRequest, OwnRoomCommit, RoomGroup, RoomOpened, context_extensions};
use akiba_proto::PROTOCOL_VERSION;
use akiba_proto::chain::{CertFields, CommitCert, JoinInfo, LeaveNote, state_digest};
use akiba_proto::identity::{Identity, Nick, PublicIdentity};
use akiba_proto::message::RoomId;
use akiba_proto::room::{Authority, OpRecord, Rank, RoomName, RoomOp, RoomState, Topic};
use common::room::{T0, card, expect_commit, forge_external, forge_raw};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const ROOM: RoomId = RoomId([3u8; 32]);

// ---------------------------------------------------------------------------
// Chains of certificates alone.

struct Cast {
    kenji: Identity,
    lina: Identity,
    noor: Identity,
    sam: Identity,
    yuki: Identity,
}

fn cast() -> Cast {
    let id = |b: u8| Identity::from_secret_bytes(&[b; 32]);
    Cast {
        kenji: id(1),
        lina: id(2),
        noor: id(3),
        sam: id(4),
        yuki: id(5),
    }
}

/// kenji owns the room; lina, then noor, are its moderators.
fn authority(c: &Cast) -> Authority {
    Authority {
        owner: Some(c.kenji.public()),
        moderators: vec![c.lina.public(), c.noor.public()],
    }
}

fn hash(first: u8) -> [u8; 32] {
    let mut h = [0x55u8; 32];
    h[0] = first;
    h
}

/// The cert `by` signs for a commit of hash `h` made in `epoch` on top of
/// `parent`, stating its rank by `auth`, the authority of that epoch.
fn sign(
    by: &Identity,
    (room, epoch, parent): (RoomId, u64, [u8; 32]),
    h: [u8; 32],
    external: bool,
    auth: &Authority,
) -> CommitCert {
    let rank = if external {
        Rank::Member
    } else {
        auth.rank(&by.public())
    };
    CommitCert::sign(
        by,
        CertFields {
            room,
            epoch,
            parent,
            hash: h,
            context: [0u8; 32],
            state: [0u8; 32],
            rank,
            external,
            leave: None,
        },
    )
}

/// `by` certifies a commit of hash `h` on top of `chain`, which takes it.
fn grow(chain: &mut Chain, by: &Identity, h: [u8; 32], external: bool, auth: &Authority) {
    let at = (chain.room(), chain.next_epoch(), chain.head());
    chain.push(sign(by, at, h, external, auth), auth).unwrap();
}

/// Two certs by kenji, the trunk both sides share.
fn trunk(c: &Cast) -> Chain {
    let mut chain = Chain::new(ROOM);
    grow(&mut chain, &c.kenji, hash(0xA0), false, &authority(c));
    grow(&mut chain, &c.kenji, hash(0xA1), false, &authority(c));
    chain
}

fn both(a: &Chain, b: &Chain, fork: u64) -> (Verdict, Verdict) {
    (compare(a, b.since(fork)), compare(b, a.since(fork)))
}

#[test]
fn a_tampered_or_reordered_chain_is_invalid() {
    let c = cast();
    let auth = authority(&c);
    let mine = trunk(&c);
    let mut longer = trunk(&c);
    for i in 0..3 {
        grow(&mut longer, &c.sam, hash(i), false, &auth);
    }
    let theirs = longer.since(0).to_vec();
    assert_eq!(compare(&mine, &theirs), Verdict::TheyAreAhead { from: 2 });
    assert_eq!(
        compare(&longer, mine.since(0)),
        Verdict::IAmAhead { from: 2 }
    );
    assert_eq!(compare(&mine, mine.since(0)), Verdict::Same);
    assert_eq!(compare(&longer, longer.since(3)), Verdict::Same);

    // A hash changed after signing.
    let mut t = theirs.clone();
    t[3].hash[1] ^= 1;
    assert_eq!(compare(&mine, &t), Verdict::Invalid);
    // Two certs swapped.
    let mut t = theirs.clone();
    t.swap(2, 3);
    assert_eq!(compare(&mine, &t), Verdict::Invalid);
    // A well-signed cert that does not follow its predecessor.
    let mut t = theirs.clone();
    t[3] = sign(&c.sam, (ROOM, 3, hash(0xEE)), hash(1), false, &auth);
    assert_eq!(compare(&mine, &t), Verdict::Invalid);
    // A well-signed cert that skips an epoch.
    let mut t = theirs.clone();
    t[4] = sign(&c.sam, (ROOM, 5, t[3].hash), hash(2), false, &auth);
    assert_eq!(compare(&mine, &t), Verdict::Invalid);
    // A cert of another room.
    let mut t = theirs.clone();
    let other = RoomId([4u8; 32]);
    t[4] = sign(&c.sam, (other, 4, t[3].hash), hash(2), false, &auth);
    assert_eq!(compare(&mine, &t), Verdict::Invalid);

    // A chain that never met this one.
    let mut stranger = Chain::new(ROOM);
    grow(&mut stranger, &c.yuki, hash(0x10), false, &auth);
    grow(&mut stranger, &c.yuki, hash(0x11), false, &auth);
    assert_eq!(compare(&mine, stranger.since(1)), Verdict::Unrelated);
    // A gap: they start after my head.
    assert_eq!(compare(&mine, longer.since(3)), Verdict::Unrelated);

    // The chain itself takes only what follows its head.
    let mut chain = trunk(&c);
    let mut wrong = theirs[2].clone();
    wrong.hash[1] ^= 1;
    assert_eq!(chain.push(wrong, &auth), Err(ChainError::BadCert));
    assert_eq!(
        chain.push(theirs[3].clone(), &auth),
        Err(ChainError::NotNext)
    );
    assert_eq!(
        chain.push(theirs[0].clone(), &auth),
        Err(ChainError::NotNext)
    );
    let other_room = sign(&c.sam, (other, 2, chain.head()), hash(1), false, &auth);
    assert_eq!(chain.push(other_room, &auth), Err(ChainError::BadCert));
    assert_eq!(chain.next_epoch(), 2);
    chain.push(theirs[2].clone(), &auth).unwrap();
    assert_eq!(chain.head(), theirs[2].hash);
    assert_eq!(chain.at(2), Some(&theirs[2]));
    assert_eq!(chain.at(3), None);
}

/// A trunk, then one cert on each side.
fn duel(a: (&Identity, u8, bool), b: (&Identity, u8, bool)) -> (Verdict, Verdict) {
    let c = cast();
    let auth = authority(&c);
    let mut left = trunk(&c);
    let mut right = trunk(&c);
    grow(&mut left, a.0, hash(a.1), a.2, &auth);
    grow(&mut right, b.0, hash(b.1), b.2, &auth);
    both(&left, &right, 2)
}

const LEFT_WINS: (Verdict, Verdict) = (
    Verdict::KeepMine { fork: 2 },
    Verdict::TakeTheirs { fork: 2 },
);
const RIGHT_WINS: (Verdict, Verdict) = (
    Verdict::TakeTheirs { fork: 2 },
    Verdict::KeepMine { fork: 2 },
);

#[test]
fn one_commit_each_side_follows_the_rule_of_the_design() {
    let c = cast();
    // The owner first, whatever the hashes.
    assert_eq!(
        duel((&c.kenji, 0xFF, false), (&c.lina, 0x00, false)),
        LEFT_WINS
    );
    // Then the moderator appointed first.
    assert_eq!(
        duel((&c.noor, 0x00, false), (&c.lina, 0xFF, false)),
        RIGHT_WINS
    );
    // Any moderator before a plain member.
    assert_eq!(
        duel((&c.noor, 0xFF, false), (&c.sam, 0x00, false)),
        LEFT_WINS
    );
    // Between plain members, the smaller hash.
    assert_eq!(
        duel((&c.sam, 0x05, false), (&c.yuki, 0x06, false)),
        LEFT_WINS
    );
    assert_eq!(
        duel((&c.sam, 0x06, false), (&c.yuki, 0x05, false)),
        RIGHT_WINS
    );
    // A return by external commit counts as a plain member, even a moderator's.
    assert_eq!(
        duel((&c.lina, 0x05, true), (&c.sam, 0x06, false)),
        LEFT_WINS
    );
    assert_eq!(
        duel((&c.lina, 0x06, true), (&c.sam, 0x05, false)),
        RIGHT_WINS
    );
}

#[test]
fn a_branch_with_the_owners_kick_beats_any_number_of_renewals() {
    let c = cast();
    let auth = authority(&c);
    let mut kick = trunk(&c);
    grow(&mut kick, &c.sam, hash(0xFF), false, &auth);
    grow(&mut kick, &c.kenji, hash(0xFF), false, &auth);
    let mut renewals = trunk(&c);
    for i in 0..50u8 {
        let by = if i % 2 == 0 { &c.sam } else { &c.yuki };
        grow(&mut renewals, by, hash(i % 3), false, &auth);
    }
    assert_eq!(
        both(&kick, &renewals, 2),
        (
            Verdict::KeepMine { fork: 2 },
            Verdict::TakeTheirs { fork: 2 }
        )
    );
    // The same with whole chains.
    assert_eq!(
        compare(&renewals, kick.since(0)),
        Verdict::TakeTheirs { fork: 2 }
    );
}

#[test]
fn an_old_fork_with_a_small_hash_cannot_undo_a_moderators_change() {
    let c = cast();
    let auth = authority(&c);
    let mut change = trunk(&c);
    grow(&mut change, &c.noor, hash(0xFF), false, &auth);

    // The other side renews with a tiny hash, then sam becomes a moderator
    // there and commits, his certs saying so: at the fork sam was a plain
    // member, so he counts as one.
    let mut old = trunk(&c);
    grow(&mut old, &c.yuki, hash(0x00), false, &auth);
    let promoted = Authority {
        owner: Some(c.kenji.public()),
        moderators: vec![c.sam.public(), c.lina.public(), c.noor.public()],
    };
    grow(&mut old, &c.sam, hash(0x00), false, &promoted);
    grow(&mut old, &c.sam, hash(0x00), false, &promoted);
    assert_eq!(old.authority_at(4), Some(&promoted));
    assert_eq!(old.authority_at(2), Some(&auth));
    assert_eq!(
        both(&change, &old, 2),
        (
            Verdict::KeepMine { fork: 2 },
            Verdict::TakeTheirs { fork: 2 }
        )
    );
}

#[test]
fn a_role_lost_after_the_split_does_not_count() {
    // lina, the first moderator, leaves at epoch 2 (sam commits it), is added
    // back, and commits as a plain member on one of two branches that part at
    // 3. A third branch parted at 2. Read in the authority of epoch 2 alone,
    // lina would still rank first moderator there, and the three branches
    // would each beat another.
    let c = cast();
    let auth = authority(&c);
    let after_leave = Authority {
        owner: Some(c.kenji.public()),
        moderators: vec![c.noor.public()],
    };
    let mut shared = trunk(&c);
    grow(&mut shared, &c.sam, hash(0x80), false, &auth);
    let mut back = shared.clone();
    grow(&mut back, &c.lina, hash(0x90), false, &after_leave);
    let mut other = shared;
    grow(&mut other, &c.yuki, hash(0x10), false, &after_leave);
    let mut apart = trunk(&c);
    grow(&mut apart, &c.yuki, hash(0x40), false, &auth);

    let chains = [back, other, apart];
    assert_eq!(
        compare(&chains[0], chains[2].since(2)),
        Verdict::TakeTheirs { fork: 2 }
    );
    assert_eq!(
        compare(&chains[1], chains[2].since(2)),
        Verdict::TakeTheirs { fork: 2 }
    );
    assert_eq!(
        compare(&chains[0], chains[1].since(3)),
        Verdict::TakeTheirs { fork: 3 }
    );
    for order in permutations(3) {
        let w = order[1..].iter().fold(order[0], |w, &next| {
            winner(compare(&chains[w], chains[next].since(0)), w, next)
        });
        assert_eq!(w, 2, "{order:?}");
    }
}

/// One step of a random history: the committer, what it does, whether it
/// comes back by external commit, the first byte of its hash.
type Step = (u8, u8, bool, u8);

/// The authority after `by` commits `what` under `auth`, by the rules of the
/// room (task 7): only the owner appoints, demotes or hands over; the owner or
/// a moderator takes a moderator out; anyone commits a departure, the
/// earliest moderator succeeding a departing owner.
fn evolve(
    auth: &Authority,
    by: &PublicIdentity,
    what: u8,
    everyone: &[PublicIdentity],
) -> Authority {
    let mut next = auth.clone();
    let is_owner = auth.owner.as_ref() == Some(by);
    let in_charge = is_owner || auth.moderators.contains(by);
    let pick = |list: &[PublicIdentity]| list[usize::from(what / 8) % list.len()];
    match what % 8 {
        // Op
        1 if is_owner => {
            let free: Vec<_> = everyone
                .iter()
                .filter(|p| Some(*p) != auth.owner.as_ref() && !auth.moderators.contains(p))
                .copied()
                .collect();
            if !free.is_empty() {
                next.moderators.push(pick(&free));
            }
        }
        // Deop, or a moderator kicked or banned
        2 if in_charge && !auth.moderators.is_empty() => {
            let gone = pick(&auth.moderators);
            next.moderators.retain(|m| *m != gone);
        }
        // Owner hands over: the former owner becomes the last moderator
        3 if is_owner => {
            let others: Vec<_> = everyone.iter().filter(|p| *p != by).copied().collect();
            let heir = pick(&others);
            next.moderators.retain(|m| *m != heir);
            next.moderators.push(*by);
            next.owner = Some(heir);
        }
        // The owner leaves, committed by anyone
        4 if auth.owner.is_some() => {
            next.owner = if next.moderators.is_empty() {
                None
            } else {
                Some(next.moderators.remove(0))
            };
        }
        // A moderator leaves, committed by anyone
        5 if !auth.moderators.is_empty() => {
            let gone = pick(&auth.moderators);
            next.moderators.retain(|m| *m != gone);
        }
        _ => {}
    }
    next
}

/// A cert per step, with the authority of its epoch, on top of `certs`.
fn extend(c: &Cast, certs: &mut Vec<(CommitCert, Authority)>, branch: u8, steps: &[Step]) {
    let people = [&c.kenji, &c.lina, &c.noor, &c.sam, &c.yuki];
    let everyone: Vec<PublicIdentity> = people.iter().map(|p| p.public()).collect();
    for &(who, what, external, h) in steps {
        let by = people[usize::from(who % 5)];
        let (parent, auth) = match certs.last() {
            Some((cert, before)) => (cert.hash, after(c, cert, before, &everyone)),
            None => (CommitCert::genesis(ROOM), authority(c)),
        };
        let epoch = certs.len() as u64;
        let mut digest = hash(h);
        digest[1] = branch;
        digest[2] = epoch as u8;
        // The kind of change travels in the hash, so the authority after a
        // cert follows from the cert alone.
        digest[3] = if external { 0 } else { what };
        let cert = sign(by, (ROOM, epoch, parent), digest, external, &auth);
        certs.push((cert, auth));
    }
}

/// The authority after `cert`, made under `before`.
fn after(
    _: &Cast,
    cert: &CommitCert,
    before: &Authority,
    everyone: &[PublicIdentity],
) -> Authority {
    evolve(before, &cert.committer, cert.hash[3], everyone)
}

fn build_chain(certs: &[(CommitCert, Authority)]) -> Chain {
    let mut chain = Chain::new(ROOM);
    for (cert, auth) in certs {
        chain.push(cert.clone(), auth).unwrap();
    }
    chain
}

/// Who wins when `a` meets `b`, from `a`'s verdict: the one whose chain both keep.
fn winner(verdict: Verdict, a: usize, b: usize) -> usize {
    match verdict {
        Verdict::Same | Verdict::KeepMine { .. } | Verdict::IAmAhead { .. } => a,
        Verdict::TakeTheirs { .. } | Verdict::TheyAreAhead { .. } => b,
        other => panic!("{a} meets {b}: {other:?}"),
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for i in 0..=p.len() {
            let mut q = p.clone();
            q.insert(i, n - 1);
            out.push(q);
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn both_sides_reach_the_same_verdict(
        trunk in proptest::collection::vec((0u8..5, any::<u8>(), Just(false), 0u8..4), 0..4),
        branches in proptest::collection::vec(
            (any::<u8>(), any::<u8>(), proptest::collection::vec((0u8..5, any::<u8>(), any::<bool>(), 0u8..4), 1..5)),
            2..=4,
        ),
    ) {
        let c = cast();
        let mut base = Vec::new();
        extend(&c, &mut base, 9, &trunk);
        let mut full: Vec<Vec<(CommitCert, Authority)>> = Vec::new();
        for (k, (parent_sel, fork_sel, tail)) in branches.iter().enumerate() {
            let mut certs = if k == 0 {
                base.clone()
            } else {
                let parent = &full[usize::from(*parent_sel) % k];
                let room = parent.len() - base.len() + 1;
                parent[..base.len() + usize::from(*fork_sel) % room].to_vec()
            };
            extend(&c, &mut certs, k as u8, tail);
            full.push(certs);
        }
        let chains: Vec<Chain> = full.iter().map(|l| build_chain(l)).collect();
        let lists: Vec<Vec<CommitCert>> = full
            .iter()
            .map(|l| l.iter().map(|(cert, _)| cert.clone()).collect())
            .collect();

        // Signatures are checked on every call: each pair is compared once.
        let n = chains.len();
        let verdicts: Vec<Vec<Verdict>> = (0..n)
            .map(|a| (0..n).map(|b| compare(&chains[a], &lists[b])).collect())
            .collect();
        for a in 0..n {
            for b in 0..n {
                let (va, vb) = (verdicts[a][b], verdicts[b][a]);
                let paired = match (va, vb) {
                    (Verdict::Same, Verdict::Same) => true,
                    (Verdict::KeepMine { fork: f }, Verdict::TakeTheirs { fork: g })
                    | (Verdict::TakeTheirs { fork: f }, Verdict::KeepMine { fork: g })
                    | (Verdict::TheyAreAhead { from: f }, Verdict::IAmAhead { from: g })
                    | (Verdict::IAmAhead { from: f }, Verdict::TheyAreAhead { from: g }) => f == g,
                    _ => false,
                };
                prop_assert!(paired, "{a} vs {b}: {va:?} / {vb:?}");
                // Sending only what follows the common part gives the same verdict.
                if a != b {
                    let common = lists[a].iter().zip(&lists[b]).take_while(|(x, y)| x == y).count();
                    let from = common.min(lists[b].len() - 1) as u64;
                    prop_assert_eq!(compare(&chains[a], chains[b].since(from)), va);
                }
            }
        }

        let winners: BTreeSet<Vec<u8>> = permutations(n)
            .into_iter()
            .map(|order| {
                let w = order[1..]
                    .iter()
                    .fold(order[0], |w, &next| winner(verdicts[w][next], w, next));
                chains[w].head().to_vec()
            })
            .collect();
        prop_assert_eq!(winners.len(), 1);
    }
}

// ---------------------------------------------------------------------------
// Real rooms, every commit certified.

struct Member {
    nick: &'static str,
    id: Identity,
    group: RoomGroup,
    chain: Chain,
}

impl Member {
    fn who(&self) -> PublicIdentity {
        self.id.public()
    }

    fn commit(&mut self, op: RoomOp, key_package: Option<&[u8]>) -> OwnRoomCommit {
        self.group.commit_op(&self.id, op, key_package).unwrap()
    }

    fn renew(&mut self) -> OwnRoomCommit {
        self.group.renew(&self.id, None).unwrap()
    }
}

/// kenji creates `#den`, then adds each of `others`, each newcomer getting
/// the chain from a [`JoinInfo`].
fn found(others: &[&'static str]) -> Vec<Member> {
    let id = Identity::generate();
    let group =
        RoomGroup::create(&id, card("kenji"), RoomName::parse("#den").unwrap(), T0).unwrap();
    let mut chain = Chain::new(group.room());
    chain.set_state(group.state()).unwrap();
    assert!(chain.fits(&group));
    let mut people = vec![Member {
        nick: "kenji",
        id,
        group,
        chain,
    }];
    for nick in others {
        let everyone: Vec<usize> = (0..people.len()).collect();
        let id = Identity::generate();
        let room = people[0].group.room();
        let (pending, key_package) = RoomGroup::start_join(&id, card(nick), room).unwrap();
        let op = RoomOp::Add {
            who: id.public(),
            at: T0,
            by_phrase: false,
        };
        let own = people[0].commit(op, Some(&key_package));
        spread(&mut people, 0, &own, &everyone);
        let info = people[0].chain.join_info(own.welcome.clone().unwrap());
        let info = JoinInfo::decode(&info.encode()).unwrap();
        let group = pending.finish(&id, &info.welcome, people[0].who()).unwrap();
        let mut chain = Chain::from_join(group.room(), info.certs, info.authorities).unwrap();
        chain.set_state(group.state()).unwrap();
        assert!(chain.fits(&group));
        people.push(Member {
            nick,
            id,
            group,
            chain,
        });
    }
    people
}

/// `by` certifies `own`; each member of `to` opens it, checks its cert,
/// merges it and takes the cert; then `by` merges.
fn spread(people: &mut [Member], by: usize, own: &OwnRoomCommit, to: &[usize]) -> CommitCert {
    let author = &people[by];
    let cert = own.certify(&author.id, author.group.room(), author.chain.head());
    for &i in to.iter().filter(|i| **i != by) {
        let person = &mut people[i];
        let incoming = expect_commit(person.group.open(&own.bytes));
        incoming.check_cert(&cert, &person.chain.head()).unwrap();
        let authority = person.group.state().authority();
        person.group.merge_incoming(incoming).unwrap();
        person.chain.push(cert.clone(), &authority).unwrap();
        person.chain.set_state(person.group.state()).unwrap();
    }
    let author = &mut people[by];
    let authority = author.group.state().authority();
    author.group.merge_own().unwrap();
    author.chain.push(cert.clone(), &authority).unwrap();
    author.chain.set_state(author.group.state()).unwrap();
    cert
}

/// The winning branch of `from`, its certs sent since `fork`, as `who`
/// checks it: with the states `from` reached after the fork its own
/// comparison finds.
fn winner_for(people: &[Member], who: usize, from: usize, fork: u64) -> Winner {
    let theirs = people[from].chain.since(fork);
    let Verdict::KeepMine { fork: real } =
        compare(&people[from].chain, people[who].chain.since(fork))
    else {
        panic!("{} does not win", people[from].nick);
    };
    let changes = people[from].chain.changes(real);
    let winner = people[who].chain.check_winner(theirs, &changes).unwrap();
    assert_eq!(winner.fork(), real);
    winner
}

/// `who` comes back from the group info of `from`: a new group, already
/// active, and the chain of `from` since `fork`, then its own cert.
fn rejoin(
    people: &mut [Member],
    who: usize,
    from: usize,
    fork: u64,
) -> (OwnRoomCommit, CommitCert) {
    let info = people[from].group.group_info(&people[from].id).unwrap();
    let expected = people[from].chain.last().unwrap().clone();
    let winner = winner_for(people, who, from, fork);
    assert_eq!(winner.head(), &expected);
    assert_eq!(winner.state(), people[from].group.state());
    let person = &mut people[who];
    let (group, own) = RoomGroup::rejoin(&person.id, card(person.nick), &info, &winner).unwrap();
    assert_eq!(own.epoch, expected.epoch + 1);
    assert_eq!(group.epoch(), own.epoch + 1);
    assert_eq!(group.pending_commit_hash(), None);
    assert_eq!(group.last_commit_hash(), Some(own.hash));
    assert!(own.external);
    person.chain.adopt(&winner).unwrap();
    let cert = own.certify(&person.id, group.room(), person.chain.head());
    assert!(cert.external);
    person
        .chain
        .push(cert.clone(), &group.state().authority())
        .unwrap();
    person.chain.set_state(group.state()).unwrap();
    person.group = group;
    (own, cert)
}

/// `cert`'s rejoin is opened by every member of `to`, checked and merged.
fn accept_rejoin(people: &mut [Member], own: &OwnRoomCommit, cert: &CommitCert, to: &[usize]) {
    for &i in to {
        let person = &mut people[i];
        let incoming = expect_commit(person.group.open(&own.bytes));
        assert!(incoming.external);
        assert_eq!(incoming.change, None);
        assert_eq!(incoming.committer, cert.committer);
        assert_eq!(incoming.rank, Rank::Member);
        incoming.check_cert(cert, &person.chain.head()).unwrap();
        let authority = person.group.state().authority();
        person.group.merge_incoming(incoming).unwrap();
        person.chain.push(cert.clone(), &authority).unwrap();
        person.chain.set_state(person.group.state()).unwrap();
    }
}

fn talk(people: &mut [Member], from: usize, payload: &[u8]) {
    let sender = people[from].who();
    let bytes = {
        let p = &mut people[from];
        p.group.seal(&p.id, payload).unwrap()
    };
    for (i, person) in people.iter_mut().enumerate() {
        if i == from {
            continue;
        }
        match person.group.open(&bytes).unwrap() {
            RoomOpened::Application {
                sender: s,
                payload: p,
            } => {
                assert_eq!(s, sender);
                assert_eq!(p.as_slice(), payload);
            }
            other => panic!("expected a message, got {other:?}"),
        }
    }
}

fn assert_agree(people: &[Member]) {
    let first = &people[0];
    for person in &people[1..] {
        assert_eq!(person.group.state(), first.group.state(), "{}", person.nick);
        assert_eq!(person.group.context_hash(), first.group.context_hash());
        assert_eq!(person.group.epoch(), first.group.epoch());
        assert_eq!(person.chain.head(), first.chain.head(), "{}", person.nick);
        assert!(person.chain.fits(&person.group), "{}", person.nick);
    }
}

#[test]
fn the_losing_member_comes_back_and_reads_and_writes() {
    let mut p = found(&["lina", "noor", "sam"]);
    let (kenji, lina, noor, sam) = (0, 1, 2, 3);
    assert_agree(&p);
    let fork = p[kenji].chain.next_epoch();

    // The room splits: kenji and lina on one side, noor and sam on the other.
    let topic = RoomOp::Topic(Topic::parse("one side").unwrap());
    let own = p[kenji].commit(topic, None);
    spread(&mut p, kenji, &own, &[kenji, lina]);
    let own = p[sam].renew();
    let late_copy = own.bytes.clone();
    spread(&mut p, sam, &own, &[noor, sam]);

    // They meet: the owner's side wins, on both sides.
    assert_eq!(
        compare(&p[lina].chain, p[noor].chain.since(fork)),
        Verdict::KeepMine { fork }
    );
    assert_eq!(
        compare(&p[noor].chain, p[lina].chain.since(fork)),
        Verdict::TakeTheirs { fork }
    );
    assert!(matches!(
        p[lina].group.open(&late_copy),
        Err(MlsError::WrongEpoch)
    ));

    // noor and sam come back at the same time, from lina's group info.
    let (noor_own, noor_cert) = rejoin(&mut p, noor, lina, fork);
    let (sam_own, sam_cert) = rejoin(&mut p, sam, lina, fork);
    let rejoin_epoch = noor_own.epoch;
    // kenji and lina keep the smaller hash (the window of task 9 does so).
    let (win, lose, own, cert) = if noor_own.hash < sam_own.hash {
        (noor, sam, noor_own, noor_cert)
    } else {
        (sam, noor, sam_own, sam_cert)
    };
    accept_rejoin(&mut p, &own, &cert, &[kenji, lina]);
    assert_eq!(
        compare(&p[win].chain, p[lina].chain.since(fork)),
        Verdict::Same
    );
    // The other one learns it lost, and comes back again.
    assert_eq!(
        compare(&p[lose].chain, p[lina].chain.since(fork)),
        Verdict::TakeTheirs { fork: rejoin_epoch }
    );
    let (own, cert) = rejoin(&mut p, lose, kenji, fork);
    accept_rejoin(&mut p, &own, &cert, &[kenji, lina, win]);

    assert_agree(&p);
    assert_eq!(p[noor].group.state().topic.as_str(), "one side");
    for i in [noor, sam, kenji, lina] {
        let line = format!("back from {}", p[i].nick);
        talk(&mut p, i, line.as_bytes());
    }
    // And the room goes on.
    let own = p[noor].renew();
    spread(&mut p, noor, &own, &[kenji, lina, noor, sam]);
    assert_agree(&p);
    talk(&mut p, sam, b"still here");
}

#[test]
fn a_stranger_a_kicked_or_a_banned_person_cannot_come_back() {
    let mut p = found(&["lina", "noor", "sam", "yuki"]);
    let (kenji, lina, noor, sam, yuki) = (0, 1, 2, 3, 4);
    // sam keeps the group info of a time he was a member, then renews alone
    // while kenji kicks him: kenji's branch wins.
    let old_info = p[sam].group.group_info(&p[sam].id).unwrap();
    let fork = p[sam].chain.next_epoch();
    let alone = p[sam].renew();
    spread(&mut p, sam, &alone, &[sam]);

    let kick = RoomOp::Kick(p[sam].who());
    let own = p[kenji].commit(kick, None);
    spread(&mut p, kenji, &own, &[kenji, lina, noor, yuki]);
    let ban = RoomOp::Ban {
        who: p[yuki].who(),
        nick: Nick::parse("yuki").unwrap(),
    };
    let own = p[kenji].commit(ban, None);
    spread(&mut p, kenji, &own, &[kenji, lina, noor]);
    let stayed = [kenji, lina, noor];

    // lina leaks the current group info. The branch checks out for sam, but
    // he is no member of its state.
    let info = p[lina].group.group_info(&p[lina].id).unwrap();
    let winner = winner_for(&p, sam, lina, fork);
    assert!(matches!(
        RoomGroup::rejoin(&p[sam].id, card("sam"), &info, &winner),
        Err(MlsError::Refused(Refusal::UnexpectedMember))
    ));
    let orin = Identity::generate();
    let outsiders = [(&orin, "orin"), (&p[sam].id, "sam"), (&p[yuki].id, "yuki")];
    let mut forged = Vec::new();
    for (id, nick) in outsiders {
        forged.push(forge_external(id, card(nick), &info, Vec::new()).unwrap());
    }
    for bytes in &forged {
        for &i in &stayed {
            assert!(
                matches!(
                    p[i].group.open(bytes),
                    Err(MlsError::Refused(Refusal::UnexpectedMember))
                ),
                "{}",
                p[i].nick
            );
        }
    }

    // sam's old group info still lets him build an external commit, but of a
    // past epoch: refused before anything is read.
    let old_bytes = forge_external(&p[sam].id, card("sam"), &old_info, Vec::new()).unwrap();
    for &i in &stayed {
        assert!(matches!(
            p[i].group.open(&old_bytes),
            Err(MlsError::WrongEpoch)
        ));
    }
    let mut stayed_people: Vec<Member> = p.into_iter().take(3).collect();
    assert_agree(&stayed_people);
    talk(&mut stayed_people, lina, b"just us");
}

#[test]
fn a_group_info_that_does_not_match_the_chain_is_refused() {
    let mut p = found(&["lina", "noor"]);
    let (kenji, lina, noor) = (0, 1, 2);
    // kenji's group info from before the split.
    let old_info = p[kenji].group.group_info(&p[kenji].id).unwrap();
    let fork = p[lina].chain.next_epoch();
    let alone = p[lina].renew();
    spread(&mut p, lina, &alone, &[lina]);
    let topic = RoomOp::Topic(Topic::parse("kept").unwrap());
    let own = p[kenji].commit(topic, None);
    spread(&mut p, kenji, &own, &[kenji, noor]);
    let info = p[kenji].group.group_info(&p[kenji].id).unwrap();
    let winner = winner_for(&p, lina, kenji, fork);
    let lina_id = &p[lina].id;
    let refused = |result: Result<(RoomGroup, OwnRoomCommit), MlsError>| {
        assert!(
            matches!(result, Err(MlsError::Refused(Refusal::CertMismatch))),
            "{result:?}"
        );
    };

    // A context other than the one the group info has: kenji's cert signed
    // again with another one checks out as a branch, not against the group.
    let expected = p[kenji].chain.last().unwrap().clone();
    let mut fields = fields_of(&expected);
    fields.context[0] ^= 1;
    let resigned = CommitCert::sign(&p[kenji].id, fields);
    let wrong = p[lina]
        .chain
        .check_winner(&[resigned], &p[kenji].chain.changes(fork))
        .unwrap();
    refused(RoomGroup::rejoin(lina_id, card("lina"), &info, &wrong));
    // A group info of before the split, and one of another room.
    refused(RoomGroup::rejoin(lina_id, card("lina"), &old_info, &winner));
    let other = found(&["lina"]);
    let other_info = other[0].group.group_info(&other[0].id).unwrap();
    refused(RoomGroup::rejoin(
        lina_id,
        card("lina"),
        &other_info,
        &winner,
    ));
    // Bytes that are no group info.
    assert!(matches!(
        RoomGroup::rejoin(lina_id, card("lina"), &own.bytes, &winner),
        Err(MlsError::Malformed)
    ));
    assert!(matches!(
        RoomGroup::rejoin(lina_id, card("lina"), b"nonsense", &winner),
        Err(MlsError::Malformed)
    ));

    // The right pair works, and nothing above reached the others.
    let (own, cert) = rejoin(&mut p, lina, kenji, fork);
    accept_rejoin(&mut p, &own, &cert, &[kenji, noor]);
    assert_agree(&p);
}

/// What `cert` signs, to sign it again with a field changed.
fn fields_of(cert: &CommitCert) -> CertFields {
    CertFields {
        room: cert.room,
        epoch: cert.epoch,
        parent: cert.parent,
        hash: cert.hash,
        context: cert.context,
        state: cert.state,
        rank: cert.rank,
        external: cert.external,
        leave: cert.leave,
    }
}

#[test]
fn a_forged_branch_cannot_hand_the_room_to_a_plain_member() {
    let mut p = found(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let fork = p[lina].chain.next_epoch();
    let room = p[sam].group.room();
    let parent = p[sam].chain.head();
    let before = p[sam].group.state().clone();
    // lina renews; kenji takes it, sam does not.
    let own = p[lina].renew();
    spread(&mut p, lina, &own, &[kenji, lina]);

    // sam, on his own copy of the fork, puts himself in charge: a context
    // the rules refuse him, merged by him alone.
    let transfer = RoomOp::Transfer(p[sam].who());
    let forged = before.apply(p[kenji].who(), &transfer).unwrap();
    assert_eq!(forged.owner, Some(p[sam].who()));
    let extensions = context_extensions(&forged).unwrap();
    {
        let s = &mut p[sam];
        forge_raw(&s.id, &mut s.group, true, |b| {
            b.propose_group_context_extensions(extensions).unwrap()
        });
    }
    assert_eq!(p[sam].group.state(), &forged);
    let info = p[sam].group.group_info(&p[sam].id).unwrap();
    let context = p[sam].group.context_hash();
    let sam_id = &p[sam].id;
    let cert = |state: [u8; 32]| {
        CommitCert::sign(
            sam_id,
            CertFields {
                room,
                epoch: fork,
                parent,
                hash: [0u8; 32],
                context,
                state,
                rank: Rank::Member,
                external: false,
                leave: None,
            },
        )
    };
    // His tiny hash wins the tie against lina's renewal.
    let says_kenji = cert(state_digest(PROTOCOL_VERSION, &forged));
    for i in [kenji, lina] {
        assert_eq!(
            compare(&p[i].chain, std::slice::from_ref(&says_kenji)),
            Verdict::TakeTheirs { fork }
        );
    }

    for i in [kenji, lina] {
        let chain = &p[i].chain;
        // The change, made by kenji as sam's state says: not by its committer.
        assert_eq!(
            chain.check_winner(
                std::slice::from_ref(&says_kenji),
                std::slice::from_ref(&forged)
            ),
            Err(ChainError::BadBranch)
        );
        // Made by sam: the rules refuse it.
        let mut his = forged.clone();
        his.last = Some(OpRecord {
            author: sam_id.public(),
            op: transfer.clone(),
        });
        let says_sam = cert(state_digest(PROTOCOL_VERSION, &his));
        assert_eq!(
            chain.check_winner(&[says_sam], &[his]),
            Err(ChainError::BadBranch)
        );
        // A change whose state he keeps for himself.
        assert_eq!(
            chain.check_winner(std::slice::from_ref(&says_kenji), &[]),
            Err(ChainError::BadBranch)
        );
        // He says nothing changed: the branch replays to the state of the
        // fork, and his group info, whose state differs, is refused.
        let says_nothing = cert(state_digest(PROTOCOL_VERSION, &before));
        let winner = chain.check_winner(&[says_nothing], &[]).unwrap();
        assert_eq!(winner.state(), &before);
        assert!(matches!(
            RoomGroup::rejoin(&p[i].id, card(p[i].nick), &info, &winner),
            Err(MlsError::Refused(Refusal::StateMismatch))
        ));
    }
}

#[test]
fn a_departure_needs_the_leavers_note() {
    let mut p = found(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let room = p[sam].group.room();
    let epoch = p[sam].group.epoch();
    let request = {
        let l = &mut p[lina];
        l.group.propose_leave(&l.id).unwrap()
    };
    assert!(request.note.verify(&p[lina].who(), room, epoch));
    for i in [kenji, sam] {
        assert!(matches!(
            p[i].group.open(&request.proposal),
            Ok(RoomOpened::Leave { .. })
        ));
    }
    // A note by someone else, or for another epoch: sam does not commit.
    for note in [
        LeaveNote::sign(&p[sam].id, room, epoch),
        LeaveNote::sign(&p[lina].id, room, epoch + 1),
    ] {
        let bad = LeaveRequest {
            proposal: request.proposal.clone(),
            note,
        };
        let s = &mut p[sam];
        assert!(matches!(
            s.group.commit_leave(&s.id, &bad),
            Err(MlsError::Refused(Refusal::CertMismatch))
        ));
    }
    let own = {
        let s = &mut p[sam];
        s.group.commit_leave(&s.id, &request).unwrap()
    };
    assert_eq!(own.leave, Some(request.note));
    let cert = own.certify(&p[sam].id, room, p[sam].chain.head());

    // kenji refuses the cert without the note, or with another one.
    let head = p[kenji].chain.head();
    let incoming = expect_commit(p[kenji].group.open(&own.bytes));
    for leave in [None, Some(LeaveNote::sign(&p[sam].id, room, epoch))] {
        let other = CommitCert::sign(
            &p[sam].id,
            CertFields {
                leave,
                ..fields_of(&cert)
            },
        );
        assert!(matches!(
            incoming.check_cert(&other, &head),
            Err(MlsError::Refused(Refusal::CertMismatch))
        ));
    }
    // Nor a state other than the one after the commit.
    let mut state = fields_of(&cert);
    state.state[0] ^= 1;
    let other = CommitCert::sign(&p[sam].id, state);
    assert!(matches!(
        incoming.check_cert(&other, &head),
        Err(MlsError::Refused(Refusal::CertMismatch))
    ));
    incoming.check_cert(&cert, &head).unwrap();
}

/// One side of a split room, its certs signed by hand: its chain and state,
/// and the version its next certs are signed in.
#[derive(Clone)]
struct Side {
    chain: Chain,
    state: RoomState,
    version: u16,
}

/// The state digest of a cert of `version`: SHA-256 of the domain and the
/// state encoded as that version encodes it.
fn digest_in(version: u16, state: &RoomState) -> [u8; 32] {
    let bytes = postcard::to_allocvec(&(version, state)).unwrap();
    Sha256::new()
        .chain_update(b"akiba/room/state/v1")
        .chain_update(bytes)
        .finalize()
        .into()
}

impl Side {
    /// kenji's room: lina, noor and sam added, noor a moderator.
    fn new(c: &Cast) -> Side {
        Side::new_in(c, PROTOCOL_VERSION)
    }

    /// The same, its certs signed in `version`.
    fn new_in(c: &Cast, version: u16) -> Side {
        let state = RoomState::create(RoomName::parse("#den").unwrap(), c.kenji.public(), T0);
        let mut chain = Chain::new(ROOM);
        chain.set_state(&state).unwrap();
        let mut side = Side {
            chain,
            state,
            version,
        };
        for who in [&c.lina, &c.noor, &c.sam] {
            let add = RoomOp::Add {
                who: who.public(),
                at: T0,
                by_phrase: false,
            };
            side.step(&c.kenji, 0xB0, Some((c.kenji.public(), add)));
        }
        side.step(
            &c.kenji,
            0xB1,
            Some((c.kenji.public(), RoomOp::Op(c.noor.public()))),
        );
        side
    }

    /// The cert by `by` of a commit of hash `h` leading to `after`.
    fn cert(
        &self,
        by: &Identity,
        h: u8,
        after: &RoomState,
        rank: Rank,
        leave: Option<LeaveNote>,
    ) -> CommitCert {
        CommitCert::sign_as(
            self.version,
            by,
            CertFields {
                room: ROOM,
                epoch: self.chain.next_epoch(),
                parent: self.chain.head(),
                hash: hash(h),
                context: [0u8; 32],
                state: digest_in(self.version, after),
                rank,
                external: false,
                leave,
            },
        )
    }

    /// `by` commits `change` (its author and op), or renews its keys.
    fn step(&mut self, by: &Identity, h: u8, change: Option<(PublicIdentity, RoomOp)>) {
        let next = match &change {
            Some((author, op)) => self.state.apply(*author, op).unwrap(),
            None => self.state.clone(),
        };
        let rank = self.state.authority().rank(&by.public());
        let cert = self.cert(by, h, &next, rank, None);
        let authority = self.state.authority();
        self.chain.push(cert, &authority).unwrap();
        self.chain.set_state(&next).unwrap();
        self.state = next;
    }
}

#[test]
fn a_winning_branch_must_follow_the_rules_of_the_room() {
    let c = cast();
    let trunk = Side::new(&c);
    let fork = trunk.chain.next_epoch();
    // Mine: sam renews, with a hash larger than any of theirs.
    let mut mine = trunk.clone();
    mine.step(&c.sam, 0xF0, None);
    let at_fork = &trunk.state;
    let check = |theirs: CommitCert, changes: &[RoomState]| {
        assert_eq!(
            compare(&mine.chain, std::slice::from_ref(&theirs)),
            Verdict::TakeTheirs { fork }
        );
        mine.chain.check_winner(&[theirs], changes)
    };

    // A stranger's renewal.
    let theirs = trunk.cert(&c.yuki, 0x01, at_fork, Rank::Member, None);
    assert_eq!(check(theirs, &[]), Err(ChainError::BadBranch));
    // lina stating a rank she does not have.
    let theirs = trunk.cert(&c.lina, 0x01, at_fork, Rank::Owner, None);
    assert_eq!(check(theirs, &[]), Err(ChainError::BadBranch));

    // noor's departure, committed by sam: only with noor's note for the fork.
    let gone = at_fork
        .apply(c.noor.public(), &RoomOp::Leave(c.noor.public()))
        .unwrap();
    let notes = [
        None,
        Some(LeaveNote::sign(&c.sam, ROOM, fork)),
        Some(LeaveNote::sign(&c.noor, ROOM, fork + 1)),
        Some(LeaveNote::sign(&c.noor, RoomId([4u8; 32]), fork)),
    ];
    for note in notes {
        let theirs = trunk.cert(&c.sam, 0x01, &gone, Rank::Member, note);
        assert_eq!(
            check(theirs, std::slice::from_ref(&gone)),
            Err(ChainError::BadBranch)
        );
    }
    let note = Some(LeaveNote::sign(&c.noor, ROOM, fork));
    let theirs = trunk.cert(&c.sam, 0x01, &gone, Rank::Member, note);
    // One state too many, then the right ones.
    assert_eq!(
        check(theirs.clone(), &[gone.clone(), gone.clone()]),
        Err(ChainError::BadBranch)
    );
    let winner = check(theirs.clone(), std::slice::from_ref(&gone)).unwrap();
    assert_eq!(winner.state(), &gone);
    assert_eq!(winner.head(), &theirs);
    assert_eq!(winner.fork(), fork);

    // A renewal note on a commit that changes nothing.
    let note = Some(LeaveNote::sign(&c.sam, ROOM, fork));
    let theirs = trunk.cert(&c.sam, 0x01, at_fork, Rank::Member, note);
    assert_eq!(check(theirs, &[]), Err(ChainError::BadBranch));

    // Mine wins against mine, and a chain that never kept its state cannot
    // check anything.
    assert_eq!(
        mine.chain.check_winner(mine.chain.since(fork), &[]),
        Err(ChainError::NotWinner)
    );
    let mut without = Chain::new(ROOM);
    for cert in trunk.chain.since(0) {
        without.push(cert.clone(), &authority(&c)).unwrap();
    }
    let renewal = trunk.cert(&c.sam, 0xF0, at_fork, Rank::Member, None);
    without.push(renewal, &authority(&c)).unwrap();
    let theirs = trunk.cert(&c.lina, 0x01, at_fork, Rank::Member, None);
    assert_eq!(
        without.check_winner(std::slice::from_ref(&theirs), &[]),
        Err(ChainError::BadBranch)
    );

    // The winner taken: my chain now holds their branch and its state.
    let mut taken = mine.chain.clone();
    taken.adopt(&winner).unwrap();
    assert_eq!(taken.head(), winner.head().hash);
    assert_eq!(taken.changes(fork), vec![gone.clone()]);
    assert_eq!(taken.authority_at(fork + 1), Some(&gone.authority()));
}

/// Certs kept from version 3, before the fork and in the winning branch, are
/// still checked after the bump to 4: a state digest is taken under the
/// version signed with its cert.
#[test]
fn a_branch_with_v3_certs_still_verifies_after_the_bump() {
    let c = cast();
    // Written by version 3, its states kept as each cert named them.
    let trunk = Side::new_in(&c, 3);
    assert!(trunk.chain.since(0).iter().all(|cert| cert.version == 3));
    let fork = trunk.chain.next_epoch();
    let at_fork = trunk.state.clone();
    // Mine, after the bump: sam renews, with a large hash.
    let mut mine = trunk.clone();
    mine.version = PROTOCOL_VERSION;
    mine.step(&c.sam, 0xF0, None);
    assert_eq!(mine.chain.last().map(|h| h.version), Some(PROTOCOL_VERSION));

    // Theirs, begun before the bump: noor's departure committed by sam with
    // noor's note, both of version 3, then a renewal of version 4.
    let gone = at_fork
        .apply(c.noor.public(), &RoomOp::Leave(c.noor.public()))
        .unwrap();
    let note_bytes =
        postcard::to_allocvec(&(3u16, ROOM, fork, c.noor.public().to_bytes())).unwrap();
    let note = LeaveNote(c.noor.sign(b"akiba/room/leave/v1", &note_bytes));
    let departure = trunk.cert(&c.sam, 0x01, &gone, Rank::Member, Some(note));
    assert_eq!(departure.version, 3);
    let mut after = trunk.clone();
    after
        .chain
        .push(departure.clone(), &at_fork.authority())
        .unwrap();
    after.chain.set_state(&gone).unwrap();
    after.state = gone.clone();
    after.version = PROTOCOL_VERSION;
    let rank = gone.authority().rank(&c.lina.public());
    let renewal = after.cert(&c.lina, 0x02, &gone, rank, None);
    let theirs = [departure.clone(), renewal.clone()];
    let winner = mine
        .chain
        .check_winner(&theirs, std::slice::from_ref(&gone))
        .unwrap();
    assert_eq!(winner.state(), &gone);
    assert_eq!(winner.head(), &renewal);
    assert_eq!(winner.fork(), fork);

    // The digest is bound to the version signed with it: a cert of version 3
    // naming the state as version 4 hashes it is refused.
    let misnamed = CommitCert::sign_as(
        3,
        &c.sam,
        CertFields {
            state: digest_in(PROTOCOL_VERSION, &gone),
            ..fields_of(&departure)
        },
    );
    assert_eq!(
        mine.chain
            .check_winner(&[misnamed], std::slice::from_ref(&gone)),
        Err(ChainError::BadBranch)
    );
}

/// The commits are gone (too old): a member behind comes back by an external
/// commit, after the same checks as from a losing branch.
#[test]
fn a_member_behind_comes_back_without_the_commits_it_missed() {
    let mut p = found(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let fork = p[sam].chain.next_epoch();
    for i in 0..3 {
        let topic = RoomOp::Topic(Topic::parse(&format!("round {i}")).unwrap());
        let own = p[kenji].commit(topic, None);
        spread(&mut p, kenji, &own, &[kenji, lina]);
    }
    let theirs = p[lina].chain.since(fork);
    assert_eq!(
        compare(&p[sam].chain, theirs),
        Verdict::TheyAreAhead { from: fork }
    );
    // The states they reached are needed, and must follow the rules.
    assert_eq!(
        p[sam].chain.check_winner(theirs, &[]),
        Err(ChainError::BadBranch)
    );
    let changes = p[lina].chain.changes(fork);
    let winner = p[sam].chain.check_winner(theirs, &changes).unwrap();
    assert_eq!(winner.fork(), fork);
    assert_eq!(winner.state(), p[lina].group.state());

    let info = p[lina].group.group_info(&p[lina].id).unwrap();
    let (group, own) = RoomGroup::rejoin(&p[sam].id, card("sam"), &info, &winner).unwrap();
    p[sam].chain.adopt(&winner).unwrap();
    let cert = own.certify(&p[sam].id, group.room(), p[sam].chain.head());
    p[sam]
        .chain
        .push(cert.clone(), &group.state().authority())
        .unwrap();
    p[sam].chain.set_state(group.state()).unwrap();
    p[sam].group = group;
    accept_rejoin(&mut p, &own, &cert, &[kenji, lina]);
    assert_agree(&p);
}

#[test]
fn a_member_100_commits_late_catches_up_in_order() {
    let mut p = found(&["lina", "sam"]);
    let (kenji, lina, sam) = (0, 1, 2);
    let mut missed = Vec::new();
    for i in 0..100 {
        let (by, own) = if i % 2 == 0 {
            (lina, p[lina].renew())
        } else {
            let topic = RoomOp::Topic(Topic::parse(&format!("round {i}")).unwrap());
            (kenji, p[kenji].commit(topic, None))
        };
        let cert = spread(&mut p, by, &own, &[kenji, lina]);
        missed.push((own.bytes, cert));
    }
    let start = p[sam].chain.next_epoch();
    assert_eq!(
        compare(&p[sam].chain, p[lina].chain.since(start)),
        Verdict::TheyAreAhead { from: start }
    );
    assert_eq!(
        compare(&p[lina].chain, p[sam].chain.since(0)),
        Verdict::IAmAhead { from: start }
    );

    // kenji's own cert of his topic change, stating a lower rank than his.
    let topic_cert = &missed[1].1;
    assert_eq!(topic_cert.rank, Rank::Owner);
    let lowered = CommitCert::sign(
        &p[kenji].id,
        CertFields {
            room: topic_cert.room,
            epoch: topic_cert.epoch,
            parent: topic_cert.parent,
            hash: topic_cert.hash,
            context: topic_cert.context,
            state: topic_cert.state,
            rank: Rank::Member,
            external: false,
            leave: None,
        },
    );

    // Out of order: a later commit waits; a cert of another commit is refused.
    assert!(matches!(
        p[sam].group.open(&missed[1].0),
        Err(MlsError::EarlyEpoch)
    ));
    for (n, (bytes, cert)) in missed.iter().enumerate() {
        let person = &mut p[sam];
        let incoming = expect_commit(person.group.open(bytes));
        if n == 1 {
            assert!(matches!(
                incoming.check_cert(&lowered, &person.chain.head()),
                Err(MlsError::Refused(Refusal::CertMismatch))
            ));
        }
        if let Some((_, next)) = missed.get(n + 1) {
            assert!(matches!(
                incoming.check_cert(next, &person.chain.head()),
                Err(MlsError::Refused(Refusal::CertMismatch))
            ));
        }
        incoming.check_cert(cert, &person.chain.head()).unwrap();
        let authority = person.group.state().authority();
        person.group.merge_incoming(incoming).unwrap();
        person.chain.push(cert.clone(), &authority).unwrap();
        person.chain.set_state(person.group.state()).unwrap();
    }
    assert_agree(&p);
    assert_eq!(
        compare(&p[sam].chain, p[kenji].chain.since(start)),
        Verdict::Same
    );
    assert_eq!(p[sam].group.state().topic.as_str(), "round 99");
    talk(&mut p, sam, b"caught up");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever a member of the other side signs and sends, checking its
    /// branch returns a verdict and never panics; a branch that passes leads
    /// to a state the rules allow from the fork.
    #[test]
    fn checking_any_signed_branch_never_panics(
        steps in proptest::collection::vec(
            (0usize..5, 0usize..3, 0usize..4, 0usize..3, any::<u8>()),
            1..5,
        ),
        extra in 0usize..3,
    ) {
        let c = cast();
        let people = [&c.kenji, &c.lina, &c.noor, &c.sam, &c.yuki];
        let trunk = Side::new(&c);
        let fork = trunk.chain.next_epoch();
        let mut mine = trunk.clone();
        mine.step(&c.sam, 0xFF, None);
        let mut theirs = trunk.clone();
        let mut certs = Vec::new();
        let mut changes = Vec::new();
        for (who, rank, state, leave, h) in steps {
            let by = people[who];
            let gone = theirs
                .state
                .apply(c.lina.public(), &RoomOp::Leave(c.lina.public()))
                .unwrap_or_else(|_| theirs.state.clone());
            let after = match state {
                0 => theirs.state.clone(),
                1 => gone.clone(),
                _ => {
                    let mut odd = theirs.state.clone();
                    odd.rev = odd.rev.wrapping_add(7);
                    odd
                }
            };
            let rank = [Rank::Owner, Rank::Moderator(0), Rank::Member][rank];
            let note = match leave {
                0 => None,
                1 => Some(LeaveNote::sign(&c.lina, ROOM, theirs.chain.next_epoch())),
                _ => Some(LeaveNote::sign(by, ROOM, theirs.chain.next_epoch())),
            };
            let cert = theirs.cert(by, h.min(0xFE), &after, rank, note);
            let authority = theirs.state.authority();
            theirs.chain.push(cert.clone(), &authority).unwrap();
            if after != theirs.state {
                changes.push(after.clone());
            }
            theirs.state = after;
            certs.push(cert);
        }
        for _ in 0..extra {
            changes.push(theirs.state.clone());
        }
        if let Ok(winner) = mine.chain.check_winner(&certs, &changes) {
            prop_assert_eq!(winner.fork(), fork);
            prop_assert!(winner.state() == &trunk.state || winner.state().rev > trunk.state.rev);
        }
    }
}

#[test]
fn a_chain_read_back_from_its_parts_is_the_same_chain() {
    let mut p = found(&["lina", "sam"]);
    let topic = RoomOp::Topic(Topic::parse("tides").unwrap());
    let own = p[0].commit(topic, None);
    spread(&mut p, 0, &own, &[1, 2]);
    // The creator's chain starts at 0, sam's when it was added.
    for person in &p {
        let chain = &person.chain;
        let restore =
            |certs, authorities, states| Chain::restore(chain.room(), certs, authorities, states);
        let certs = chain.since(0).to_vec();
        let (authorities, states) = (chain.authorities().to_vec(), chain.states().to_vec());
        let back = restore(certs.clone(), authorities.clone(), states.clone()).unwrap();
        assert_eq!(&back, chain, "{}", person.nick);
        assert!(back.fits(&person.group));

        if certs.len() > 1 {
            let mut reversed = certs.clone();
            reversed.reverse();
            assert_eq!(
                restore(reversed, authorities.clone(), states.clone()),
                Err(ChainError::NotNext)
            );
        }
        let twice = [authorities.clone(), authorities.clone()].concat();
        if !authorities.is_empty() {
            assert_eq!(
                restore(certs.clone(), twice, states),
                Err(ChainError::BadAuthorities)
            );
        }
    }
    // A room just created: nothing yet but its state.
    let alone = found(&[]);
    let chain = &alone[0].chain;
    let back = Chain::restore(
        chain.room(),
        Vec::new(),
        Vec::new(),
        chain.states().to_vec(),
    );
    assert_eq!(back.as_ref(), Ok(chain));
}

#[test]
fn the_removed_member_accepts_the_certificate_of_its_removal() {
    let mut p = found(&["lina", "sam"]);
    let sam = p[2].who();
    let own = p[0].commit(RoomOp::Kick(sam), None);
    let cert = spread(&mut p, 0, &own, &[1]);
    let person = &mut p[2];
    let incoming = expect_commit(person.group.open(&own.bytes));
    assert!(incoming.removes_me);
    // It has no secrets of the next epoch: the context cannot be checked, all
    // the rest still is.
    incoming.check_cert(&cert, &person.chain.head()).unwrap();
    let mut fields = fields_of(&cert);
    fields.hash[0] ^= 1;
    let other = CommitCert::sign(&p[0].id, fields);
    let person = &p[2];
    assert!(matches!(
        incoming.check_cert(&other, &person.chain.head()),
        Err(MlsError::Refused(Refusal::CertMismatch))
    ));
}

/// The chain a newcomer gets from `chain`'s certs from `from` on.
fn joined_from(chain: &Chain, from: u64) -> Chain {
    let (certs, authorities) = chain.export(from);
    Chain::from_join(chain.room(), certs, authorities).unwrap()
}

#[test]
fn a_room_taken_back_continues_only_by_certs_that_follow() {
    let c = cast();
    let former = trunk(&c);
    let mut real = former.clone();
    for h in 0xB0..0xB6 {
        grow(&mut real, &c.lina, hash(h), false, &authority(&c));
    }
    // Certs that follow on from where it left: taken back.
    assert!(continues(&former, &joined_from(&real, 2)));
    assert!(continues(&former, &joined_from(&real, 1)));

    // sam, a plain member who left too, forges the room past the end of the
    // chain kept, and writes in kenji as its owner: nothing signed by the
    // room links the two.
    let mut forged = Vec::new();
    let mut parent = hash(0xEE);
    for (epoch, h) in [(5, 0xC0), (6, 0xC1)] {
        let cert = sign(
            &c.sam,
            (ROOM, epoch, parent),
            hash(h),
            false,
            &authority(&c),
        );
        parent = cert.hash;
        forged.push(cert);
    }
    let forged = Chain::from_join(ROOM, forged, vec![(5, authority(&c))]).unwrap();
    assert!(!continues(&former, &forged), "a forged room past a gap");
    // The real room past the same gap cannot be told from it: refused too.
    assert!(!continues(&former, &joined_from(&real, 5)));
}
