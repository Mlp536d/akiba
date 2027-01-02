//! Proof of work: Equi-X (Tor Project, `equix` crate) with the effort test of
//! Tor's onion service proof of work, hs-pow v1, SHA-256 in place of Blake2b
//! (ADR 0019).
//!
//! A work is bound to a 32-byte [`challenge`], the SHA-256 of a domain and of
//! the signed content it is for. For each nonce, the Equi-X challenge string is
//! `challenge || nonce (u64 LE) || effort (u32 LE)`; one of its Equi-X
//! solutions `S` is kept when the first 4 bytes of
//! `SHA-256(challenge || nonce || effort || S)`, read big-endian, times the
//! effort, are at most `u32::MAX`. Finding one takes about `effort / 2`
//! Equi-X solves (about 2 solutions per nonce); checking one, a SHA-256 and
//! one Equi-X verification, a few microseconds. [`verify`] never solves.

use equix::{EquiXBuilder, RuntimeOption, SolverMemory};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::PublicIdentity;

/// Domain of the profile's work, over the public identity key.
const PROFILE_DOMAIN: &[u8] = b"akiba/pow/profile/v1";

/// Efforts, calibrated with `cargo run --release -p akiba-proto --example
/// pow_bench` for about 0.2 s, 3 s and 1 min on average (ADR 0019).
pub const MESSAGE_EFFORT: u32 = 62;
pub const REQUEST_EFFORT: u32 = 930;
pub const PROFILE_EFFORT: u32 = 18_600;
// Each sort costs more than the one before.
const _: () = assert!(MESSAGE_EFFORT < REQUEST_EFFORT && REQUEST_EFFORT < PROFILE_EFFORT);

/// Length of an encoded [`Work`]: nonce (8) and Equi-X solution (16).
pub const WORK_BYTES: usize = 24;
/// Equi-X challenge string: challenge (32), nonce (8), effort (4).
const INPUT_BYTES: usize = 44;

/// What a work is for, each with its own effort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effort {
    /// A message in a public room: about 0.2 s.
    Message,
    /// A request to join a room or to become a contact, or an entry of the
    /// room list: about 3 s.
    Request,
    /// The profile's work, made once: about 1 min.
    Profile,
}

impl Effort {
    pub fn value(self) -> u32 {
        match self {
            Effort::Message => message_effort(),
            Effort::Request => request_effort(),
            Effort::Profile => profile_effort(),
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
fn profile_effort() -> u32 {
    PROFILE_EFFORT
}

#[cfg(not(feature = "test-hooks"))]
fn request_effort() -> u32 {
    REQUEST_EFFORT
}

#[cfg(not(feature = "test-hooks"))]
fn message_effort() -> u32 {
    MESSAGE_EFFORT
}

#[cfg(feature = "test-hooks")]
static TEST_MESSAGE_EFFORT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "test-hooks")]
fn message_effort() -> u32 {
    match TEST_MESSAGE_EFFORT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => MESSAGE_EFFORT,
        effort => effort,
    }
}

/// For tests: the work of the messages of public rooms at a tiny effort, in
/// the whole process, for [`solve`] and [`verify`] alike. Only with the
/// `test-hooks` feature, never in a build of the app.
#[cfg(feature = "test-hooks")]
pub fn fast_message_work_for_tests() {
    TEST_MESSAGE_EFFORT.store(4, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(feature = "test-hooks")]
static TEST_PROFILE_EFFORT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "test-hooks")]
static TEST_REQUEST_EFFORT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "test-hooks")]
fn profile_effort() -> u32 {
    match TEST_PROFILE_EFFORT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => PROFILE_EFFORT,
        effort => effort,
    }
}

#[cfg(feature = "test-hooks")]
fn request_effort() -> u32 {
    match TEST_REQUEST_EFFORT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => REQUEST_EFFORT,
        effort => effort,
    }
}

/// For tests: the profile's work at a tiny effort, in the whole process, so
/// that making and opening profiles takes milliseconds. Only with the
/// `test-hooks` feature, never in a build of the app. Call it before any
/// test creates or opens a profile: one that runs without it solves at the
/// real effort (about a minute in release, far longer in debug).
#[cfg(feature = "test-hooks")]
pub fn fast_profile_work_for_tests() {
    TEST_PROFILE_EFFORT.store(4, std::sync::atomic::Ordering::Relaxed);
}

/// For tests: the work of requests and directory entries at a tiny effort, in
/// the whole process, for [`solve`] and [`verify`] alike: a directory of 2 000
/// entries is filled in seconds. Only with the `test-hooks` feature, never in
/// a build of the app. Call it before any test solves or checks such a work.
#[cfg(feature = "test-hooks")]
pub fn fast_request_work_for_tests() {
    TEST_REQUEST_EFFORT.store(4, std::sync::atomic::Ordering::Relaxed);
}

/// A proof of work: the nonce and the Equi-X solution in its 16-byte form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Work {
    nonce: u64,
    solution: [u8; 16],
}

impl Work {
    pub fn to_bytes(&self) -> [u8; WORK_BYTES] {
        let mut out = [0u8; WORK_BYTES];
        out[..8].copy_from_slice(&self.nonce.to_le_bytes());
        out[8..].copy_from_slice(&self.solution);
        out
    }

    /// Any 24 bytes: whether they prove anything is for [`verify`].
    pub fn from_bytes(bytes: &[u8; WORK_BYTES]) -> Work {
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&bytes[..8]);
        let mut solution = [0u8; 16];
        solution.copy_from_slice(&bytes[8..]);
        Work {
            nonce: u64::from_le_bytes(nonce),
            solution,
        }
    }
}

/// SHA-256 of `domain`, length-prefixed (u64 LE), then of `signed`.
pub fn challenge(domain: &[u8], signed: &[u8]) -> [u8; 32] {
    let length = u64::try_from(domain.len()).unwrap_or(u64::MAX);
    Sha256::new()
        .chain_update(length.to_le_bytes())
        .chain_update(domain)
        .chain_update(signed)
        .finalize()
        .into()
}

/// Searches nonces from 0 until one has a solution that meets `effort`.
/// Slow on purpose: never on the interface thread nor in the runtime's task.
pub fn solve(challenge: &[u8; 32], effort: Effort) -> Work {
    solve_at(challenge, effort.value())
}

/// Whether `work` proves `effort` for `challenge`.
pub fn verify(challenge: &[u8; 32], effort: Effort, work: &Work) -> bool {
    verify_at(challenge, effort.value(), work)
}

fn input(challenge: &[u8; 32], nonce: u64, effort: u32) -> [u8; INPUT_BYTES] {
    let mut out = [0u8; INPUT_BYTES];
    out[..32].copy_from_slice(challenge);
    out[32..40].copy_from_slice(&nonce.to_le_bytes());
    out[40..].copy_from_slice(&effort.to_le_bytes());
    out
}

/// Tor's effort test: `r * effort <= u32::MAX`, without overflow.
fn within(r: u32, effort: u32) -> bool {
    u64::from(r) * u64::from(effort) <= u64::from(u32::MAX)
}

fn meets(input: &[u8; INPUT_BYTES], effort: u32, solution: &[u8; 16]) -> bool {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(input)
        .chain_update(solution)
        .finalize()
        .into();
    within(
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
        effort,
    )
}

fn solve_at(challenge: &[u8; 32], effort: u32) -> Work {
    // HashX compiled to machine code, interpreted if the system refuses: the
    // default of Tor's onion services (ADR 0019).
    let builder = EquiXBuilder::new();
    let mut memory = SolverMemory::new();
    let mut nonce = 0u64;
    loop {
        let input = input(challenge, nonce, effort);
        // A few challenge strings make no HashX program: skipped, as by Tor.
        if let Ok(equix) = builder.build(&input) {
            for solution in equix.solve_with_memory(&mut memory) {
                let solution = solution.to_bytes();
                if meets(&input, effort, &solution) {
                    return Work { nonce, solution };
                }
            }
        }
        nonce = nonce.wrapping_add(1);
    }
}

fn verify_at(challenge: &[u8; 32], effort: u32, work: &Work) -> bool {
    let input = input(challenge, work.nonce, effort);
    // The effort test first: one SHA-256 before any HashX program is made.
    // Then HashX interpreted: no machine code made from a challenge string
    // whose nonce the sender chose (ADR 0019).
    meets(&input, effort, &work.solution)
        && EquiXBuilder::new()
            .runtime(RuntimeOption::InterpretOnly)
            .verify_bytes(&input, &work.solution)
            .is_ok()
}

/// The profile's work, over its public identity key (plan 5, decision 13):
/// made once, kept sealed in the profile, checked once per identity by others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileWork(Work);

impl ProfileWork {
    /// About a minute: in a blocking task.
    pub fn solve(identity: &PublicIdentity) -> ProfileWork {
        ProfileWork(solve(&profile_challenge(identity), Effort::Profile))
    }

    pub fn verify(&self, identity: &PublicIdentity) -> bool {
        verify(&profile_challenge(identity), Effort::Profile, &self.0)
    }

    pub fn work(&self) -> &Work {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; WORK_BYTES] {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8; WORK_BYTES]) -> ProfileWork {
        ProfileWork(Work::from_bytes(bytes))
    }
}

/// Bytes of [`Proofs`]: the work of a message, then its author's profile work.
pub const PROOFS_BYTES: usize = 2 * WORK_BYTES;

/// What a message of a public room is kept with, to be served again: its own
/// work, and its author's profile work as checked when it came (plan 5,
/// decision 13). Whether they prove anything is for their readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proofs {
    pub message: Work,
    pub profile: ProfileWork,
}

impl Proofs {
    pub fn to_bytes(&self) -> [u8; PROOFS_BYTES] {
        let mut out = [0u8; PROOFS_BYTES];
        out[..WORK_BYTES].copy_from_slice(&self.message.to_bytes());
        out[WORK_BYTES..].copy_from_slice(&self.profile.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; PROOFS_BYTES]) -> Proofs {
        let (message, profile) = bytes.split_at(WORK_BYTES);
        let mut work = [0u8; WORK_BYTES];
        work.copy_from_slice(message);
        let mut profile_work = [0u8; WORK_BYTES];
        profile_work.copy_from_slice(profile);
        Proofs {
            message: Work::from_bytes(&work),
            profile: ProfileWork::from_bytes(&profile_work),
        }
    }
}

fn profile_challenge(identity: &PublicIdentity) -> [u8; 32] {
    challenge(PROFILE_DOMAIN, &identity.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::{Duration, Instant};

    const DOMAIN: &[u8] = b"akiba/pow/test/v1";

    #[test]
    fn a_solved_work_verifies() {
        let c = challenge(DOMAIN, b"kenji: hello");
        let work = solve(&c, Effort::Message);
        assert!(verify(&c, Effort::Message, &work));
        let again = Work::from_bytes(&work.to_bytes());
        assert_eq!(again, work);
        assert!(verify(&c, Effort::Message, &again));
    }

    #[test]
    fn work_for_another_content_fails() {
        let signed = b"kenji: hello".to_vec();
        let c = challenge(DOMAIN, &signed);
        let work = solve(&c, Effort::Message);
        for i in 0..signed.len() {
            let mut other = signed.clone();
            other[i] ^= 1;
            assert!(!verify(&challenge(DOMAIN, &other), Effort::Message, &work));
        }
        assert!(!verify(
            &challenge(b"akiba/pow/other/v1", &signed),
            Effort::Message,
            &work
        ));
        // The domain is length-prefixed: no shift of bytes between the two.
        assert_ne!(challenge(b"ab", b"c"), challenge(b"a", b"bc"));
        let mut bytes = work.to_bytes();
        bytes[0] ^= 1;
        assert!(!verify(&c, Effort::Message, &Work::from_bytes(&bytes)));
        let mut bytes = work.to_bytes();
        bytes[23] ^= 1;
        assert!(!verify(&c, Effort::Message, &Work::from_bytes(&bytes)));
    }

    #[test]
    fn work_for_a_lower_effort_fails_a_higher_one() {
        let c = challenge(DOMAIN, b"sam knocks");
        let work = solve(&c, Effort::Message);
        assert!(verify(&c, Effort::Message, &work));
        assert!(!verify(&c, Effort::Request, &work));
        assert!(!verify(&c, Effort::Profile, &work));
        // Tor's test: the first 4 bytes of the hash, times the effort, at most
        // u32::MAX.
        assert!(within(u32::MAX / 1000, 1000));
        assert!(!within(u32::MAX / 1000 + 1, 1000));
        assert!(within(u32::MAX, 1));
        assert!(within(1, u32::MAX));
        assert!(!within(2, u32::MAX));
    }

    #[test]
    fn verify_takes_under_1_ms() {
        let c = challenge(DOMAIN, b"lina");
        let work = solve(&c, Effort::Message);
        let runs = 50;
        let start = Instant::now();
        for _ in 0..runs {
            assert!(verify(&c, Effort::Message, &work));
        }
        assert!(start.elapsed() / runs < Duration::from_millis(1));
    }

    proptest! {
        #[test]
        fn verify_never_panics(bytes in any::<[u8; 24]>()) {
            let work = Work::from_bytes(&bytes);
            let c = challenge(DOMAIN, &bytes);
            for effort in [Effort::Message, Effort::Request, Effort::Profile] {
                prop_assert!(!verify(&c, effort, &work));
            }
            // At effort 1 every hash passes: Equi-X checks the solution.
            prop_assert!(!verify_at(&c, 1, &work));
        }
    }
}
