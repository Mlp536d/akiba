//! What the two simulated benches share: the delay of a hop, the simulated
//! clock and its queue of events, the numbers drawn from a seed, and the
//! report of one burst.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Duration;

use sha2::{Digest, Sha256};

pub const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The delay of one hop, drawn uniformly in `low..=high`.
#[derive(Clone, Copy, Debug)]
pub struct HopModel {
    pub low: Duration,
    pub high: Duration,
}

impl Default for HopModel {
    /// From `three_runtimes_in_a_room_over_real_tor` (`docs/spikes/tor.md`):
    /// 12 hops measured between 0.12 s and 0.37 s on links already up, so
    /// 0.1 s at the least. The most is kept at 2.5 s, seven times the
    /// slowest measured, for the slow circuits a few hops on one PC do not
    /// show.
    fn default() -> HopModel {
        HopModel {
            low: Duration::from_millis(100),
            high: Duration::from_millis(2_500),
        }
    }
}

/// Over the honest messages of one burst, among the members online but the
/// author.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    pub delivered: f64,
    pub p95: Duration,
    pub max: Duration,
    /// Copies received over live links per message taken.
    pub copies_per_node: f64,
    /// Messages taken by a node not member of their room.
    pub outsiders_reached: usize,
    /// For a new listing to reach every node of the directory.
    pub directory_converged: Duration,
    /// (node, private room) pairs where a node that is not a member received
    /// an id of the room or of one of its members.
    pub outsider_ids_seen: usize,
}

impl Report {
    /// Of the delays of the messages taken, out of `wanted` deliveries, with
    /// `copies` received.
    pub fn of(mut delays: Vec<Duration>, wanted: usize, copies: usize) -> Report {
        delays.sort();
        let p95 = (delays.len() * 95).div_ceil(100);
        Report {
            delivered: delays.len() as f64 / wanted.max(1) as f64,
            p95: delays
                .get(p95.saturating_sub(1))
                .copied()
                .unwrap_or_default(),
            max: delays.last().copied().unwrap_or_default(),
            copies_per_node: copies as f64 / delays.len().max(1) as f64,
            ..Report::default()
        }
    }
}

pub fn print(name: &str, r: &Report) {
    println!(
        "{name}: delivered {:.4}, p95 {:.2} s, max {:.2} s, copies per node {:.2}, \
         outsiders reached {}, directory converged {:.2} s, outsider ids seen {}",
        r.delivered,
        r.p95.as_secs_f64(),
        r.max.as_secs_f64(),
        r.copies_per_node,
        r.outsiders_reached,
        r.directory_converged.as_secs_f64(),
        r.outsider_ids_seen,
    );
}

/// The clock, the queue and the numbers of one run. Every number comes from
/// `SHA-256(seed ‖ counter)`.
pub struct Model<E> {
    pub hop: HopModel,
    pub now: Duration,
    seed: [u8; 32],
    counter: u64,
    queue: BinaryHeap<Reverse<(Duration, u64, E)>>,
    order: u64,
}

impl<E: Ord> Model<E> {
    pub fn new(seed: [u8; 32], hop: HopModel) -> Model<E> {
        Model {
            hop,
            now: Duration::ZERO,
            seed,
            counter: 0,
            queue: BinaryHeap::new(),
            order: 0,
        }
    }

    pub fn draw(&mut self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.seed);
        hash.update(self.counter.to_le_bytes());
        self.counter += 1;
        hash.finalize().into()
    }

    pub fn unit(&mut self) -> f64 {
        let bytes = self.draw();
        let mut word = [0u8; 8];
        word.copy_from_slice(&bytes[..8]);
        (u64::from_le_bytes(word) >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn below(&mut self, n: usize) -> usize {
        ((self.unit() * n as f64) as usize).min(n.saturating_sub(1))
    }

    pub fn within(&mut self, span: Duration) -> Duration {
        span.mul_f64(self.unit())
    }

    pub fn hop(&mut self) -> Duration {
        let HopModel { low, high } = self.hop;
        low + (high - low).mul_f64(self.unit())
    }

    pub fn hops(&mut self, n: u32) -> Duration {
        (0..n).map(|_| self.hop()).sum()
    }

    pub fn at(&mut self, at: Duration, event: E) {
        self.order += 1;
        self.queue.push(Reverse((at, self.order, event)));
    }

    pub fn after(&mut self, delay: Duration, event: E) {
        self.at(self.now + delay, event);
    }

    /// The next event up to `until`, with the clock moved to it.
    pub fn next(&mut self, until: Duration) -> Option<E> {
        let Reverse((at, _, event)) = self.queue.pop()?;
        if at > until {
            return None;
        }
        self.now = at;
        Some(event)
    }
}

/// `count` distinct nodes out of `nodes`, drawn from `seed`.
pub fn pick(nodes: usize, count: usize, seed: &[u8; 32], room: usize) -> Vec<usize> {
    let mut ranked: Vec<([u8; 32], usize)> = (0..nodes)
        .map(|n| {
            let mut hash = Sha256::new();
            hash.update(seed);
            hash.update(b"room");
            hash.update((room as u64).to_le_bytes());
            hash.update((n as u64).to_le_bytes());
            (hash.finalize().into(), n)
        })
        .collect();
    ranked.sort_unstable();
    let mut members: Vec<usize> = ranked.into_iter().take(count).map(|(_, n)| n).collect();
    members.sort_unstable();
    members
}
