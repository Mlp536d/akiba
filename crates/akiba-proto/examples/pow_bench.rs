//! Measures the proof of work on this machine (ADR 0019):
//!
//! ```text
//! cargo run -q --release -p akiba-proto --example pow_bench [--trials N] [--profile-trials N]
//! ```
//!
//! Prints the mean time of one Equi-X solve attempt (one nonce), the time each
//! effort should take from it, then the mean time of each effort over random
//! challenges: 20 trials for messages and requests, 3 for the profile (about a
//! minute each) unless told otherwise.

use std::time::{Duration, Instant};

use akiba_proto::pow::{self, Effort};
use equix::{EquiXBuilder, RuntimeOption, SolverMemory};

const ATTEMPTS: u32 = 500;
const VERIFIES: u32 = 2_000;

fn main() {
    let (trials, profile_trials) = match options() {
        Ok(options) => options,
        Err(e) => {
            eprintln!("{e}\nusage: pow_bench [--trials N] [--profile-trials N]");
            std::process::exit(2);
        }
    };

    let runtime = EquiXBuilder::new()
        .build(&random_challenge())
        .map(|equix| format!("{:?}", equix.runtime()))
        .unwrap_or_else(|_| "unknown".into());
    println!("HashX runtime for solving: {runtime}");
    let (attempt, per_nonce) = one_attempt(RuntimeOption::TryCompile);
    println!(
        "one Equi-X solve attempt: {:.3} ms, {per_nonce:.2} solutions per nonce on average",
        ms(attempt)
    );
    let (interpreted, _) = one_attempt(RuntimeOption::InterpretOnly);
    println!(
        "one attempt with HashX interpreted: {:.3} ms ({:.1} times longer)",
        ms(interpreted),
        interpreted.as_secs_f64() / attempt.as_secs_f64()
    );
    let efforts = [
        ("message", Effort::Message, trials),
        ("request", Effort::Request, trials),
        ("profile", Effort::Profile, profile_trials),
    ];
    for (name, effort, _) in efforts {
        // About `effort` solutions tried, `per_nonce` of them per attempt.
        let expected = attempt.mul_f64(f64::from(effort.value()) / per_nonce);
        println!(
            "{name}: effort {}, expected {:.3} s",
            effort.value(),
            expected.as_secs_f64()
        );
    }
    let (compiled, interpreted) = verify_times();
    println!(
        "verify: {:.1} us (HashX interpreted, used), {:.1} us (compiled)",
        us(interpreted),
        us(compiled)
    );

    for (name, effort, trials) in efforts {
        if trials == 0 {
            continue;
        }
        let mut times = Vec::new();
        for _ in 0..trials {
            let challenge = random_challenge();
            let start = Instant::now();
            let work = pow::solve(&challenge, effort);
            times.push(start.elapsed());
            assert!(pow::verify(&challenge, effort, &work));
        }
        let total: Duration = times.iter().sum();
        let mean = total / trials;
        let min = times.iter().min().copied().unwrap_or_default();
        let max = times.iter().max().copied().unwrap_or_default();
        println!(
            "{name}: mean {:.3} s over {trials} trials (min {:.3} s, max {:.3} s)",
            mean.as_secs_f64(),
            min.as_secs_f64(),
            max.as_secs_f64()
        );
    }
}

fn options() -> Result<(u32, u32), String> {
    let mut trials = 20;
    let mut profile_trials = 3;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let target = match arg.as_str() {
            "--trials" => &mut trials,
            "--profile-trials" => &mut profile_trials,
            other => return Err(format!("unknown option {other}")),
        };
        let value = args.next().ok_or(format!("{arg} needs a number"))?;
        *target = value
            .parse()
            .map_err(|_| format!("{arg}: not a number: {value}"))?;
    }
    Ok((trials, profile_trials))
}

/// Mean time of building and solving one Equi-X challenge string, as the
/// solver does for each nonce, and the mean number of solutions found, with
/// HashX compiled or interpreted.
fn one_attempt(runtime: RuntimeOption) -> (Duration, f64) {
    let mut builder = EquiXBuilder::new();
    builder.runtime(runtime);
    let mut memory = SolverMemory::new();
    let mut solutions = 0usize;
    let start = Instant::now();
    for _ in 0..ATTEMPTS {
        if let Ok(equix) = builder.build(&random_challenge()) {
            solutions += equix.solve_with_memory(&mut memory).len();
        }
    }
    let per_nonce = solutions as f64 / f64::from(ATTEMPTS);
    (start.elapsed() / ATTEMPTS, per_nonce)
}

/// Mean time of one Equi-X verification, HashX compiled then interpreted.
fn verify_times() -> (Duration, Duration) {
    let builder = EquiXBuilder::new();
    let (input, solution) = loop {
        let input = random_challenge();
        if let Ok(equix) = builder.build(&input)
            && let Some(solution) = equix.solve().first()
        {
            break (input, solution.to_bytes());
        }
    };
    let time = |runtime: RuntimeOption| {
        let mut builder = EquiXBuilder::new();
        builder.runtime(runtime);
        let start = Instant::now();
        for _ in 0..VERIFIES {
            assert!(builder.verify_bytes(&input, &solution).is_ok());
        }
        start.elapsed() / VERIFIES
    };
    (
        time(RuntimeOption::TryCompile),
        time(RuntimeOption::InterpretOnly),
    )
}

fn random_challenge() -> [u8; 32] {
    let mut challenge = [0u8; 32];
    getrandom::fill(&mut challenge).unwrap_or_else(|_| {
        eprintln!("no system randomness");
        std::process::exit(1)
    });
    challenge
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000_000.0
}
