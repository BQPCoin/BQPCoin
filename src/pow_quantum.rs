//! A quantum resource model for mining SeqMem-SHAKE with Grover.
//!
//! Every input is an explicit, sourced assumption ([`QuantumAssumptions`]),
//! and every output is computed from them, so the estimate can be re-run
//! when better figures appear. Nothing here is consensus code.
//!
//! # The oracle
//!
//! One PoW evaluation is `M + R` chained hash calls (`pow.rs`). A Grover
//! oracle must run all of them reversibly, then undo them:
//!
//! * **Hashing.** A fill or mix call hashes a domain tag (a length byte and
//!   about 19 bytes) and two 64-byte blocks: 148 bytes, more than SHAKE256's
//!   136-byte rate, so **two Keccak-f\[1600\] permutations per call**.
//!   [`keccak_calls_per_evaluation`] counts them exactly.
//! * **Memory.** Every call reads a block at an address that depends on the
//!   current state, and the mix phase writes the result back. The
//!   scratchpad is therefore *quantum* data (it depends on the superposed
//!   nonce), so a read-only lookup table (QROM) does not apply: each access
//!   is a controlled-swap network over all `M` blocks of 512 qubits, whose
//!   gate count grows with `M · 512` and whose depth grows with `log M`.
//! * **Width.** The scratchpad itself is `M · 512` logical qubits, and the
//!   mix phase's overwrites destroy information, so a reversible circuit
//!   keeps each overwritten block: `R · 512` more.
//!
//! # Sources
//!
//! * Keccak-f T-depth and T-count: derived from Amy, Di Matteo, Gheorghiu,
//!   Mosca, Parent and Schanck, *Estimating the cost of generic quantum
//!   pre-image attacks on SHA-2 and SHA-3* (SAC 2016; arXiv:1603.09383).
//!   Their SHA3-256 Grover circuit has total T-depth 2.31e41 and T-count
//!   2.71e44 over ⌊π/4 · 2^128⌋ iterations: per iteration (one permutation
//!   computed and uncomputed) T-depth 864 and T-count 1.01e6, i.e. **432**
//!   and **5.07e5 per permutation** (432 = 24 rounds × 18).
//! * Table lookups: Babbush et al., *Encoding electronic spectra in quantum
//!   circuits with linear T complexity* (arXiv:1805.03662): a QROM over `L`
//!   classical words costs 4L − 4 T gates. Ours must address quantum data,
//!   which costs at least as much; here a controlled swap is counted as 4 T
//!   (a temporary logical AND), an optimistic floor.
//! * Active QRAM in general: Jaques and Rattew, *QRAM: a survey and
//!   critique* (Quantum 9, 1922, 2025; arXiv:2305.10310): error-corrected
//!   ("active") QRAM costs gates proportional to its size on every access.
//! * Hardware timing: Gidney and Ekerå, *How to factor 2048 bit RSA
//!   integers in 8 hours using 20 million noisy qubits* (2019), assume a
//!   1 µs surface-code cycle and a 10 µs reaction time; a sequence of
//!   dependent T layers runs at about the reaction time.

use crate::pow::PowParams;

/// SHAKE256's rate in bytes.
pub const SHAKE256_RATE: usize = 136;

/// Keccak-f\[1600\] permutations one `tagged_hash(tag, parts)` call runs,
/// absorbing `1 + tag.len() + input` bytes plus padding, for a 64-byte
/// output (which fits one squeeze).
pub fn permutations_per_call(tag: &str, input: usize) -> u64 {
    // SHAKE padding adds at least one byte.
    (1 + tag.len() + input + 1).div_ceil(SHAKE256_RATE) as u64
}

/// Keccak-f permutations in one PoW evaluation, in sequence.
pub fn keccak_calls_per_evaluation(p: &PowParams) -> u64 {
    let (m, r) = (p.memory_blocks as u64, p.rounds as u64);
    // The seed hashes the encoded header.
    let mut w = crate::encoding::Writer::new();
    crate::block::BlockHeader {
        version: 0,
        prev: crate::hash::Hash512::ZERO,
        merkle_root: crate::hash::Hash512::ZERO,
        time: 0,
        target: 0,
        nonce: 0,
    }
    .encode(&mut w);
    // seed, mem[0] (64 bytes), M-1 fills (128 each), R mixes (128 each),
    // final (128).
    permutations_per_call("BQPCOIN/pow/seed/v1", w.buf.len())
        + permutations_per_call("BQPCOIN/pow/fill/v1", 64)
        + (m - 1) * permutations_per_call("BQPCOIN/pow/fill/v1", 128)
        + r * permutations_per_call("BQPCOIN/pow/mix/v1", 128)
        + permutations_per_call("BQPCOIN/pow/final/v1", 128)
}

/// The assumptions behind an estimate. Each field says where it comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuantumAssumptions {
    pub name: &'static str,
    /// T-depth of one reversible Keccak-f (Amy et al.: 432).
    pub keccak_t_depth: f64,
    /// T-count of one reversible Keccak-f (Amy et al.: 5.07e5).
    pub keccak_t_count: f64,
    /// T-depth of one scratchpad access beyond the swap tree's `log2 M`
    /// levels (a multiplier on `log2 M`).
    pub access_depth_per_level: f64,
    /// T gates per controlled swap of one qubit (4: a temporary AND).
    pub t_per_cswap: f64,
    /// Seconds per layer of dependent T gates.
    pub t_layer_seconds: f64,
    /// Physical qubits per logical qubit (about 2d² for distance d).
    pub physical_per_logical: f64,
}

impl QuantumAssumptions {
    /// Gidney–Ekerå-style hardware: T layers at the 10 µs reaction time,
    /// distance-27 surface code (about 1,500 physical per logical qubit).
    pub const PROJECTED: QuantumAssumptions = QuantumAssumptions {
        name: "projected (10 µs per T layer)",
        keccak_t_depth: 432.0,
        keccak_t_count: 5.07e5,
        access_depth_per_level: 2.0,
        t_per_cswap: 4.0,
        t_layer_seconds: 10e-6,
        physical_per_logical: 1_500.0,
    };

    /// Far beyond any projection: T layers at 100 ns (a hundred times
    /// faster than the reaction time above), a swap tree of depth
    /// `log2 M`, and distance-17 codes (about 600 physical per logical).
    pub const OPTIMISTIC: QuantumAssumptions = QuantumAssumptions {
        name: "optimistic (100 ns per T layer)",
        keccak_t_depth: 432.0,
        keccak_t_count: 5.07e5,
        access_depth_per_level: 1.0,
        t_per_cswap: 4.0,
        t_layer_seconds: 100e-9,
        physical_per_logical: 600.0,
    };
}

/// What one quantum miner, under some assumptions, does in a fixed
/// window (by default one target block interval).
///
/// **Timing** comes from the oracle's T-depth, dominated by the Keccak-f
/// permutations; the scratchpad accesses add little depth (`log M` per
/// access). The access network shows up instead in the **T-count** (gate
/// supply) and the **width** (qubits), which this model reports but does
/// not feed back into timing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuantumEstimate {
    /// Sequential Keccak-f permutations per evaluation.
    pub keccak_calls: u64,
    /// T-depth of one Grover oracle (computed and uncomputed).
    pub oracle_t_depth: f64,
    /// T-count of one Grover oracle.
    pub oracle_t_count: f64,
    /// Seconds for one Grover iteration.
    pub iteration_seconds: f64,
    /// Complete Grover iterations that fit in the window.
    pub iterations_in_window: f64,
    /// (2I + 1)²: the candidates' worth of probability Grover gathers. Only
    /// a low-success approximation, meaningful while far below 1/p; use
    /// [`grover_success`] for a probability.
    pub equivalent_evaluations: f64,
    /// Logical qubits of the oracle's state.
    pub logical_qubits: f64,
    pub physical_qubits: f64,
}

/// Estimate one quantum miner for PoW parameters `p` over a window of
/// `window_seconds`.
pub fn estimate(p: &PowParams, a: &QuantumAssumptions, window_seconds: f64) -> QuantumEstimate {
    let m = p.memory_blocks as f64;
    let r = p.rounds as f64;
    let accesses = m + r;
    let keccak_calls = keccak_calls_per_evaluation(p);
    let k = keccak_calls as f64;
    let log_m = m.log2().max(1.0);
    // Computed and uncomputed: twice the forward circuit.
    let oracle_t_depth = 2.0 * (k * a.keccak_t_depth + accesses * a.access_depth_per_level * log_m);
    let oracle_t_count = 2.0 * (k * a.keccak_t_count + accesses * m * 512.0 * a.t_per_cswap);
    let iteration_seconds = oracle_t_depth * a.t_layer_seconds;
    let iterations_in_window = (window_seconds / iteration_seconds).floor();
    let equivalent_evaluations = (2.0 * iterations_in_window + 1.0).powi(2);
    // Scratchpad, kept overwritten blocks, and a working state.
    let logical_qubits = (m + r) * 512.0 + 4.0 * 1600.0;
    QuantumEstimate {
        keccak_calls,
        oracle_t_depth,
        oracle_t_count,
        iteration_seconds,
        iterations_in_window,
        equivalent_evaluations,
        logical_qubits,
        physical_qubits: logical_qubits * a.physical_per_logical,
    }
}

/// Classical evaluations one core completes in a window, from a measured
/// evaluation time (whole evaluations only, like the quantum side's
/// iterations).
pub fn classical_evaluations_per_core(eval_seconds: f64, window_seconds: f64) -> f64 {
    (window_seconds / eval_seconds).floor()
}

/// The fraction of nonces meeting `target` (the leading 128 bits of the
/// PoW hash must be ≤ it): (target + 1) / 2^128.
pub fn marked_fraction(target: u128) -> f64 {
    (target as f64 + 1.0) / 2f64.powi(128)
}

/// Probability that one measurement after `iterations` Grover iterations
/// finds a marked nonce, with marked fraction `p`:
/// sin²((2I + 1)·asin √p) (Boyer, Brassard, Høyer and Tapp,
/// arXiv:quant-ph/9605034). It overshoots past the optimum, so it is not
/// clamped from the low-success approximation.
pub fn grover_success(iterations: f64, p: f64) -> f64 {
    ((2.0 * iterations + 1.0) * p.sqrt().asin()).sin().powi(2)
}

/// The best one-measurement probability a miner gets by stopping at any
/// iteration count up to `max_iterations` (so overshoot never hurts it).
///
/// The probability peaks wherever (2I + 1)·θ is near π/2 + jπ, and a later
/// peak can fall closer to an integer than the first, so every reachable
/// peak's neighbouring integers are compared, with both endpoints.
pub fn grover_best_success(max_iterations: f64, p: f64) -> f64 {
    let theta = p.sqrt().asin();
    let max = max_iterations.floor().max(0.0);
    let mut best = grover_success(0.0, p).max(grover_success(max, p));
    let mut j = 0.0;
    loop {
        // The continuous peak: (2I + 1)θ = π/2 + jπ.
        let peak = (std::f64::consts::FRAC_PI_2 + j * std::f64::consts::PI) / (2.0 * theta) - 0.5;
        if peak.floor() > max {
            break;
        }
        for i in [peak.floor(), peak.ceil()] {
            if (0.0..=max).contains(&i) {
                best = best.max(grover_success(i, p));
            }
        }
        j += 1.0;
    }
    best
}

/// Probability that `trials` classical evaluations find at least one
/// marked nonce: 1 − (1 − p)^trials. Only completed evaluations count, so
/// a fractional count is floored.
pub fn classical_success(trials: f64, p: f64) -> f64 {
    -(trials.floor().max(0.0) * (-p).ln_1p()).exp_m1()
}

/// Probability that no competing block arrives for `seconds`, if arrivals
/// are exponential with mean `mean_interval` (a block race, unlike the
/// fixed window the other figures assume).
pub fn uninterrupted(seconds: f64, mean_interval: f64) -> f64 {
    (-seconds / mean_interval).exp()
}

/// One row of a sweep over M = R = 2^k: one quantum machine and one core,
/// each over the same fixed window, one measurement for the quantum
/// machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SweepRow {
    pub log2: u32,
    /// A node's verification time per header, scaled from `base`'s
    /// measured evaluation time by M + R.
    pub verify_seconds: f64,
    pub iterations: f64,
    /// One measurement after all the iterations that fit.
    pub quantum_success: f64,
    /// One measurement at the best stopping point.
    pub quantum_best_success: f64,
    pub classical_success: f64,
    pub logical_qubits: f64,
}

/// Sweep M = R = 2^k for each `k`, scaling `base`'s measured evaluation
/// time `base_eval_seconds` by M + R, over `window_seconds`, with marked
/// fraction `p`.
pub fn sweep(
    base: &PowParams,
    base_eval_seconds: f64,
    window_seconds: f64,
    p: f64,
    a: &QuantumAssumptions,
    ks: impl IntoIterator<Item = u32>,
) -> Vec<SweepRow> {
    let base_steps = base.memory_blocks as f64 + base.rounds as f64;
    ks.into_iter()
        .map(|k| {
            let pp = PowParams {
                memory_blocks: 1 << k,
                rounds: 1 << k,
            };
            let verify_seconds = base_eval_seconds * (2.0 * (1u64 << k) as f64) / base_steps;
            let e = estimate(&pp, a, window_seconds);
            SweepRow {
                log2: k,
                verify_seconds,
                iterations: e.iterations_in_window,
                quantum_success: grover_success(e.iterations_in_window, p),
                quantum_best_success: grover_best_success(e.iterations_in_window, p),
                classical_success: classical_success(
                    classical_evaluations_per_core(verify_seconds, window_seconds),
                    p,
                ),
                logical_qubits: e.logical_qubits,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The block race
// ---------------------------------------------------------------------------

/// Probability that a miner wins a block race: it makes attempts of
/// `seconds` each, every one succeeding with probability `q` at its end,
/// starting over on a failure, while the rest of the network finds a block
/// at exponential times with mean `mean_interval`. The race is lost when a
/// competing block arrives first.
///
/// With `x = seconds / mean_interval`, each attempt survives with
/// probability `e^(−x)`, so `F = e^(−x)·q + e^(−x)·(1 − q)·F`, which gives
/// `F = q / (q + e^x − 1)`. This is computed with `expm1`, stable for short
/// attempts.
pub fn race_share(q: f64, seconds: f64, mean_interval: f64) -> f64 {
    check_race(q, seconds, mean_interval);
    let x = seconds / mean_interval;
    if x > 700.0 {
        return (-x).exp() * q; // e^x overflows; q / e^x then
    }
    q / (q + x.exp_m1())
}

/// The inputs every race function takes: a probability in [0, 1] and
/// finite, positive durations (a zero-length attempt would never end).
fn check_race(q: f64, seconds: f64, mean_interval: f64) {
    assert!(
        (0.0..=1.0).contains(&q)
            && seconds.is_finite()
            && seconds > 0.0
            && mean_interval.is_finite()
            && mean_interval > 0.0,
        "race inputs: q {q} must be in [0, 1], durations finite and positive"
    );
}

/// The natural log of [`race_share`], accurate where the share itself
/// underflows to 0 (very long attempts against a fast network), so
/// candidates can still be compared: `ln q − ln(q + e^x − 1)`, and for large
/// `x`, `ln q − x − ln(1 + (q − 1)·e^(−x))`. −∞ for `q = 0`.
pub fn log_race_share(q: f64, seconds: f64, mean_interval: f64) -> f64 {
    check_race(q, seconds, mean_interval);
    if q == 0.0 {
        return f64::NEG_INFINITY;
    }
    let x = seconds / mean_interval;
    if x > 30.0 {
        q.ln() - x - ((q - 1.0) * (-x).exp()).ln_1p()
    } else {
        q.ln() - (q + x.exp_m1()).ln()
    }
}

/// One success probability for `machines` identical machines measuring at
/// the same moments, each succeeding with `q`: `1 − (1 − q)^machines`.
pub fn fleet_success(q: f64, machines: u32) -> f64 {
    -(machines as f64 * (-q).ln_1p()).exp_m1()
}

/// The best block-race strategy for a quantum miner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RaceStrategy {
    /// Grover iterations per attempt, then a measurement (at least one).
    pub iterations: u64,
    /// Seconds per attempt: the iterations and the fixed overhead.
    pub attempt_seconds: f64,
    /// Success probability of one attempt (the whole fleet's).
    pub success: f64,
    /// Probability of winning the race ([`race_share`]); it can underflow
    /// to 0 for very long attempts, where `log_share` still holds.
    pub share: f64,
    /// Its natural log ([`log_race_share`]), which the search compares.
    pub log_share: f64,
}

/// The integer iteration count, at least one, that maximises a quantum
/// fleet's chance of winning the block race: `machines` machines, one
/// Grover iteration taking `iteration_seconds`, `overhead_seconds` per
/// attempt beyond the iterations (preparing, measuring, verifying,
/// restarting), marked fraction `p`, against a network with mean block
/// interval `mean_interval`. Every attempt keeps one template for its
/// whole length: transactions arriving meanwhile wait, and a competing
/// block ends the race.
///
/// The search stops once the chance of surviving one attempt, `e^(−x)`, an
/// upper bound on the share of that attempt length and every longer one,
/// falls to the best share found. Both are compared as logarithms, so a
/// share too small to represent still ranks correctly.
pub fn best_race(
    iteration_seconds: f64,
    overhead_seconds: f64,
    p: f64,
    mean_interval: f64,
    machines: u32,
) -> RaceStrategy {
    assert!(
        iteration_seconds.is_finite()
            && iteration_seconds > 0.0
            && overhead_seconds.is_finite()
            && overhead_seconds >= 0.0
            && (0.0..=1.0).contains(&p)
            && machines >= 1,
        "best_race: finite, positive times, p in [0, 1], at least one machine"
    );
    if p == 0.0 {
        // No attempt can succeed, so every count ties at zero: one iteration.
        // (The search below would never stop: its bound stays finite while
        // every share's log is −∞.)
        return RaceStrategy {
            iterations: 1,
            attempt_seconds: iteration_seconds + overhead_seconds,
            success: 0.0,
            share: 0.0,
            log_share: f64::NEG_INFINITY,
        };
    }
    let mut best: Option<RaceStrategy> = None;
    let mut i = 1u64;
    loop {
        let seconds = i as f64 * iteration_seconds + overhead_seconds;
        // ln e^(−x) = −x: the upper bound, as a logarithm.
        if let Some(b) = best
            && -seconds / mean_interval <= b.log_share
        {
            return b;
        }
        let success = fleet_success(grover_success(i as f64, p), machines);
        let log_share = log_race_share(success, seconds, mean_interval);
        if best.is_none_or(|b| log_share > b.log_share) {
            best = Some(RaceStrategy {
                iterations: i,
                attempt_seconds: seconds,
                success,
                share: race_share(success, seconds, mean_interval),
                log_share,
            });
        }
        i += 1;
    }
}

/// A classical miner's chance in the same race: `cores` cores, each
/// evaluating one nonce per `eval_seconds` (each evaluation an attempt).
pub fn classical_race_share(eval_seconds: f64, p: f64, mean_interval: f64, cores: u32) -> f64 {
    race_share(fleet_success(p, cores), eval_seconds, mean_interval)
}

/// Simulate `trials` block races (independently of [`race_share`]'s
/// algebra): draw the competing block's arrival, and the attempt that
/// first succeeds (geometric, `k ≥ 1`); the race is won if that attempt
/// ends, at `k · seconds`, before the arrival. Drawing the attempt rather
/// than stepping through them keeps each race one draw long however short
/// an attempt or small its chance. Seeded, so a run is reproducible.
/// Returns the fraction won.
pub fn simulate_race(q: f64, seconds: f64, mean_interval: f64, trials: u64, seed: u64) -> f64 {
    // A zero-length attempt would loop forever; zero trials has no fraction.
    check_race(q, seconds, mean_interval);
    assert!(trials > 0, "simulate_race: at least one trial");
    if q == 0.0 {
        return 0.0; // no attempt ever succeeds
    }
    let mut state = seed;
    // splitmix64: small, and good enough to check a probability.
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    };
    let mut wins = 0u64;
    for _ in 0..trials {
        // An exponential arrival: −mean · ln(U), U in (0, 1].
        let arrival = -mean_interval * (1.0 - next()).ln();
        // The first successful attempt: P(k) = (1 − q)^(k−1)·q, drawn as
        // 1 + ⌊ln U / ln(1 − q)⌋ (k = 1 when q = 1).
        let u = 1.0 - next();
        let k = if q == 1.0 {
            1.0
        } else {
            1.0 + (u.ln() / (-q).ln_1p()).floor()
        };
        if k * seconds <= arrival {
            wins += 1;
        }
    }
    wins as f64 / trials as f64
}

#[cfg(test)]
mod tests {
    /// The race model against the independent Python reference
    /// (`bqpcoin_race_reference.py`, main a7f8ece): the same per-iteration
    /// times, shares and optimal stopping points.
    #[test]
    fn the_block_race_matches_the_python_reference() {
        let p = 1.0 / 4096.0;
        let pow = |k: u32| PowParams {
            memory_blocks: 1 << k,
            rounds: 1 << k,
        };
        let step = |k, a: &QuantumAssumptions| estimate(&pow(k), a, 600.0).iteration_seconds;
        let opt = QuantumAssumptions::OPTIMISTIC;
        let proj = QuantumAssumptions::PROJECTED;
        let close = |a: f64, b: f64| (a - b).abs() <= 1e-9 * b.abs().max(1e-300);
        assert!(close(step(17, &opt), 46.190032));
        assert!(close(step(17, &proj), 4708.13216));
        assert_eq!(race_share(0.0, 1.0, 600.0), 0.0);
        assert!(close(race_share(1.0, 600.0, 600.0), (-1.0f64).exp()));
        assert!(close(
            classical_race_share(0.176, p, 600.0, 1),
            0.45420076373564483
        ));
        let b = best_race(step(17, &opt), 0.0, p, 600.0, 1);
        assert_eq!(b.iterations, 16);
        assert!(close(b.share, 0.09105473932727833));
        assert_eq!(best_race(step(17, &proj), 0.0, p, 600.0, 1).iterations, 1);
        assert!(best_race(step(17, &opt), 1.0, p, 600.0, 1).share < b.share);
        // The reviewer's table: k = 16 and 18.
        let b16 = best_race(step(16, &opt), 0.0, p, 600.0, 1);
        assert_eq!(b16.iterations, 25);
        assert!((b16.share - 0.2406).abs() < 5e-5 && (b16.attempt_seconds - 577.0).abs() < 1.0);
        let b18 = best_race(step(18, &opt), 0.0, p, 600.0, 1);
        assert_eq!(b18.iterations, 9);
        assert!((b18.share - 0.0277).abs() < 5e-5 && (b18.attempt_seconds - 832.0).abs() < 1.0);
        assert!((classical_race_share(0.088, p, 600.0, 1) - 0.6247).abs() < 5e-5);
        assert!((classical_race_share(0.352, p, 600.0, 1) - 0.2938).abs() < 5e-5);
    }

    /// The early stop never misses a better stopping point: every count up
    /// to 1,000 checked directly, for several sizes, fleets and overheads.
    #[test]
    fn the_best_race_is_the_best_of_all_iteration_counts() {
        for k in [15u32, 16, 17, 18] {
            let pp = PowParams {
                memory_blocks: 1 << k,
                rounds: 1 << k,
            };
            let t = estimate(&pp, &QuantumAssumptions::OPTIMISTIC, 600.0).iteration_seconds;
            for (p, machines, overhead) in [
                (1.0 / 4096.0, 1, 0.0),
                (1.0 / 4096.0, 4, 30.0),
                (1.0 / 16384.0, 1, 0.0),
                (1.0 / 256.0, 2, 5.0),
            ] {
                let b = best_race(t, overhead, p, 600.0, machines);
                let brute = (1..=1000u64)
                    .map(|i| {
                        let q = fleet_success(grover_success(i as f64, p), machines);
                        race_share(q, i as f64 * t + overhead, 600.0)
                    })
                    .fold(0.0, f64::max);
                assert!(
                    (b.share - brute).abs() <= 1e-12 * brute,
                    "k {k}, p {p}, {machines}"
                );
            }
        }
    }

    /// The closed form against simulated races: within four standard errors
    /// at the mainnet size and its neighbours, and for a classical core.
    #[test]
    fn simulated_races_agree_with_the_closed_form() {
        let p = 1.0 / 4096.0;
        let trials = 200_000;
        let mut cases = vec![];
        for k in [16u32, 17, 18] {
            let pp = PowParams {
                memory_blocks: 1 << k,
                rounds: 1 << k,
            };
            let t = estimate(&pp, &QuantumAssumptions::OPTIMISTIC, 600.0).iteration_seconds;
            let b = best_race(t, 0.0, p, 600.0, 1);
            cases.push((b.success, b.attempt_seconds));
        }
        cases.push((fleet_success(p, 1), 0.176));
        for (n, (q, seconds)) in cases.into_iter().enumerate() {
            let want = race_share(q, seconds, 600.0);
            let got = simulate_race(q, seconds, 600.0, trials, 30 + n as u64);
            let se = (want * (1.0 - want) / trials as f64).sqrt();
            assert!((got - want).abs() < 4.0 * se, "case {n}: {got} vs {want}");
        }
    }

    /// Where every share underflows to 0 (`pow-quantum --mean 60 --overhead
    /// 45000`), the optimum is still found, from the logarithms: 5
    /// iterations at k = 16 and 2 at k = 17 (the reviewer's 60-digit
    /// figures), not the first count tried.
    #[test]
    fn the_best_race_survives_underflow() {
        let p = 1.0 / 4096.0;
        let t = |k: u32| {
            let pp = PowParams {
                memory_blocks: 1 << k,
                rounds: 1 << k,
            };
            estimate(&pp, &QuantumAssumptions::OPTIMISTIC, 600.0).iteration_seconds
        };
        let b16 = best_race(t(16), 45_000.0, p, 60.0, 1);
        let b17 = best_race(t(17), 45_000.0, p, 60.0, 1);
        assert_eq!(b16.share, 0.0, "it does underflow");
        assert_eq!((b16.iterations, b17.iterations), (5, 2));
        // ln(8.1363e-329) and ln(2.4843e-329), below the smallest f64, so
        // written as ln(m) − 329·ln(10).
        let ln = |m: f64| m.ln() - 329.0 * 10f64.ln();
        assert!(
            (b16.log_share - ln(8.1363)).abs() < 1e-4,
            "{}",
            b16.log_share
        );
        assert!(
            (b17.log_share - ln(2.4843)).abs() < 1e-4,
            "{}",
            b17.log_share
        );
        // Where it doesn't underflow, the log is the share's.
        let b = best_race(t(17), 0.0, p, 600.0, 1);
        assert!((b.log_share - b.share.ln()).abs() < 1e-12);
        assert_eq!(log_race_share(0.0, 1.0, 600.0), f64::NEG_INFINITY);
    }

    /// The simulator refuses inputs that would loop forever or divide by
    /// zero; zero success with a positive duration stays valid.
    #[test]
    fn the_simulator_refuses_bad_inputs() {
        let refused = |q: f64, seconds: f64, mean: f64, trials: u64| {
            std::panic::catch_unwind(|| simulate_race(q, seconds, mean, trials, 42)).is_err()
        };
        assert!(refused(0.0, 0.0, 600.0, 1), "a zero-length attempt");
        assert!(refused(0.5, 1.0, 600.0, 0), "no trials");
        assert!(refused(1.5, 1.0, 600.0, 1));
        assert!(refused(f64::NAN, 1.0, 600.0, 1));
        assert!(refused(0.5, f64::INFINITY, 600.0, 1));
        assert!(refused(0.5, 1.0, 0.0, 1));
        assert!(refused(0.5, 1.0, f64::NAN, 1));
        assert_eq!(simulate_race(0.0, 1.0, 600.0, 1_000, 42), 0.0);
        assert!(std::panic::catch_unwind(|| race_share(0.5, 0.0, 600.0)).is_err());
    }

    /// With no chance of success (`p = 0`) every iteration count ties at
    /// zero: one iteration, at once, rather than a search that never ends.
    #[test]
    fn a_zero_marked_fraction_ends_the_search_at_once() {
        let b = best_race(1.0, 0.0, 0.0, 600.0, 1);
        assert_eq!(b.iterations, 1);
        assert_eq!((b.success, b.share), (0.0, 0.0));
        assert_eq!(b.log_share, f64::NEG_INFINITY);
        assert_eq!(b.attempt_seconds, 1.0);
        assert!(std::panic::catch_unwind(|| best_race(1.0, 0.0, 1.5, 600.0, 1)).is_err());
        assert!(std::panic::catch_unwind(|| best_race(f64::NAN, 0.0, 0.5, 600.0, 1)).is_err());
    }

    /// Attempts too short to move a floating-point deadline (1e-15 s against
    /// an arrival near 800 s) still end every race: at zero success it is
    /// exactly zero, and with a tiny chance the simulation matches the
    /// closed form.
    #[test]
    fn very_short_attempts_still_end_every_race() {
        assert_eq!(simulate_race(0.0, 1e-15, 600.0, 1, 42), 0.0);
        assert_eq!(simulate_race(0.0, 1.0, 600.0, 1_000, 42), 0.0);
        let (q, t) = (1e-9, 1e-6);
        let want = race_share(q, t, 600.0);
        let got = simulate_race(q, t, 600.0, 200_000, 7);
        let se = (want * (1.0 - want) / 200_000.0).sqrt();
        assert!((got - want).abs() < 4.0 * se, "{got} vs {want}");
        // q = 1: won exactly when the arrival comes after one attempt.
        let got = simulate_race(1.0, 600.0, 600.0, 200_000, 3);
        let want = (-1.0f64).exp();
        let se = (want * (1.0 - want) / 200_000.0).sqrt();
        assert!((got - want).abs() < 4.0 * se, "{got} vs {want}");
    }

    /// More machines, or a slower rival network, help; overhead hurts.
    #[test]
    fn the_race_moves_the_right_way() {
        let t = estimate(&MAINNET, &QuantumAssumptions::OPTIMISTIC, 600.0).iteration_seconds;
        let p = 1.0 / 4096.0;
        let one = best_race(t, 0.0, p, 600.0, 1).share;
        assert!(best_race(t, 0.0, p, 600.0, 10).share > one);
        assert!(best_race(t, 0.0, p, 1200.0, 1).share > one);
        assert!(best_race(t, 60.0, p, 600.0, 1).share < one);
        assert!(fleet_success(0.5, 2) == 0.75);
    }

    use super::*;

    const MAINNET: PowParams = PowParams {
        memory_blocks: 1 << 17,
        rounds: 1 << 17,
    };

    #[test]
    fn a_fill_or_mix_call_is_two_permutations() {
        assert_eq!(permutations_per_call("BQPCOIN/pow/fill/v1", 128), 2);
        assert_eq!(permutations_per_call("BQPCOIN/pow/mix/v1", 128), 2);
        // The boundary: 1 + tag + input + 1 bytes against the rate.
        assert_eq!(permutations_per_call("", 134), 1);
        assert_eq!(permutations_per_call("", 135), 2);
        // Mainnet: 2 · (M + R), plus the seed, mem[0] and the final hash,
        // less the fill mem[0] replaces.
        let k = keccak_calls_per_evaluation(&MAINNET);
        assert_eq!(k, 2 * (2 << 17) + 3);
    }

    #[test]
    fn the_keccak_costs_match_the_published_sha3_totals() {
        // Amy et al.: SHA3-256 Grover, T-depth 2.31e41 and T-count 2.71e44
        // over ⌊π/4 · 2^128⌋ iterations of one permutation and its inverse.
        let iterations = (std::f64::consts::FRAC_PI_4 * 2f64.powi(128)).floor();
        let a = QuantumAssumptions::PROJECTED;
        let depth = 2.0 * a.keccak_t_depth * iterations;
        let count = 2.0 * a.keccak_t_count * iterations;
        assert!((depth / 2.31e41 - 1.0).abs() < 0.01, "{depth:e}");
        assert!((count / 2.71e44 - 1.0).abs() < 0.01, "{count:e}");
    }

    #[test]
    fn mainnet_leaves_a_quantum_miner_behind_one_core_in_a_fixed_window() {
        // One 600 s window at launch difficulty: a core's chance of a block
        // against one quantum machine's, measuring once.
        let p = 1.0 / 4096.0;
        let classical = classical_success(classical_evaluations_per_core(0.176, 600.0), p);
        for a in [
            QuantumAssumptions::PROJECTED,
            QuantumAssumptions::OPTIMISTIC,
        ] {
            let e = estimate(&MAINNET, &a, 600.0);
            let q = grover_best_success(e.iterations_in_window, p);
            assert!(q < classical, "{}: {q} ≥ {classical}", a.name);
        }
        let e = estimate(&MAINNET, &QuantumAssumptions::PROJECTED, 600.0);
        // Projected hardware completes no iteration in 600 s: one
        // measurement is then no better than one guess.
        assert_eq!(e.iterations_in_window, 0.0);
        assert!((grover_success(0.0, p) - p).abs() < 1e-12);
        assert!(e.logical_qubits > 1e8);
    }

    /// Launch difficulty: 1 in 4,096 nonces.
    const P: f64 = 1.0 / 4096.0;

    #[test]
    fn the_launch_target_marks_one_nonce_in_4096() {
        let p = marked_fraction(crate::params::Params::mainnet().genesis_target);
        assert!((p * 4096.0 - 1.0).abs() < 1e-9, "{p}");
    }

    /// Probabilities for one fixed 600 s window and one measurement, at the
    /// review's reference points: at k = 17 the quantum machine is well
    /// behind a core; at k = 15 it is ahead, where the (2I + 1)² ratio
    /// (0.81) would suggest the opposite.
    #[test]
    fn success_probabilities_in_a_fixed_window() {
        let rows = sweep(
            &MAINNET,
            0.176,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [15, 17],
        );
        let close = |a: f64, b: f64| (a - b).abs() < 5e-4;
        let (r15, r17) = (rows[0], rows[1]);
        assert_eq!((r15.iterations, r17.iterations), (52.0, 12.0));
        assert!(
            close(r15.quantum_success, 0.9951),
            "{}",
            r15.quantum_success
        );
        assert!(
            close(r15.classical_success, 0.9642),
            "{}",
            r15.classical_success
        );
        assert!(
            close(r17.quantum_success, 0.1450),
            "{}",
            r17.quantum_success
        );
        assert!(
            close(r17.classical_success, 0.5650),
            "{}",
            r17.classical_success
        );
        // Stopping at the best iteration only helps, and undoes overshoot.
        assert!(r15.quantum_best_success >= r15.quantum_success);
        assert!(r15.quantum_best_success > 0.9999);
        assert_eq!(r17.quantum_best_success, r17.quantum_success);
    }

    /// Exhaustive reference: the best over every integer count.
    fn exhaustive_best(max: u32, p: f64) -> f64 {
        (0..=max)
            .map(|i| grover_success(i as f64, p))
            .fold(0.0, f64::max)
    }

    /// A later peak can beat the first: at the testnet's PoW floor
    /// (p = 1/16) with 12 iterations, I = 9 (0.99218) beats I = 3 (0.96132);
    /// at launch difficulty with 416, I = 251 beats I = 50.
    #[test]
    fn the_best_stop_considers_every_reachable_peak() {
        let b = grover_best_success(12.0, 1.0 / 16.0);
        assert!((b - 0.99218186).abs() < 1e-7, "{b}");
        assert_eq!(b, exhaustive_best(12, 1.0 / 16.0));
        assert!(grover_success(251.0, P) > grover_success(50.0, P));
        for (max, p) in [
            (416, P),
            (12, 1.0 / 16.0),
            (3, 1.0 / 16.0),
            (0, P),
            (1000, 1.0 / 64.0),
        ] {
            assert_eq!(
                grover_best_success(max as f64, p),
                exhaustive_best(max, p),
                "{max} {p}"
            );
        }
    }

    /// Only completed evaluations count: at M = R = 2^18, 600 / 0.352 =
    /// 1,704.5, so 1,704 (0.340364); a window shorter than one evaluation
    /// gives nothing.
    #[test]
    fn classical_trials_are_whole_evaluations() {
        let n = classical_evaluations_per_core(0.352, 600.0);
        assert_eq!(n, 1704.0);
        assert!((classical_success(n, P) - 0.340364).abs() < 1e-6);
        assert_eq!(classical_evaluations_per_core(0.176, 0.1), 0.0);
        assert_eq!(
            classical_success(classical_evaluations_per_core(0.176, 0.1), P),
            0.0
        );
        assert_eq!(classical_success(0.9, P), 0.0);
    }

    #[test]
    fn grover_overshoots_rather_than_saturating() {
        // Past the optimum the probability falls: a clamp at 1 would hide it.
        let opt = (std::f64::consts::FRAC_PI_4 / P.sqrt().asin() - 0.5).round();
        assert!(grover_success(opt, P) > 0.999);
        assert!(grover_success(2.0 * opt, P) < 0.01);
        assert!(grover_best_success(2.0 * opt, P) > 0.999);
    }

    /// The baseline row reproduces the measured evaluation time, from the
    /// base parameters (not a hard-coded size).
    #[test]
    fn the_sweep_baseline_is_the_measured_evaluation() {
        let rows = sweep(
            &MAINNET,
            0.176,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [17],
        );
        assert!((rows[0].verify_seconds - 0.176).abs() < 1e-12);
        let half = PowParams {
            memory_blocks: 1 << 16,
            rounds: 1 << 16,
        };
        let rows = sweep(
            &half,
            0.088,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [16, 17],
        );
        assert!((rows[0].verify_seconds - 0.088).abs() < 1e-12);
        assert!((rows[1].verify_seconds - 0.176).abs() < 1e-12);
    }

    /// Timing comes from the Keccak-f depth: without any access depth the
    /// iteration shortens by under 2% (46.19 s to 45.30 s at k = 17), which
    /// happens to fit one more iteration in 600 s (13 rather than 12). The
    /// access network costs gates and qubits instead: the T-count is
    /// unchanged.
    #[test]
    fn timing_is_driven_by_keccak_depth_not_memory_access() {
        let with = estimate(&MAINNET, &QuantumAssumptions::OPTIMISTIC, 600.0);
        let without = estimate(
            &MAINNET,
            &QuantumAssumptions {
                access_depth_per_level: 0.0,
                ..QuantumAssumptions::OPTIMISTIC
            },
            600.0,
        );
        assert!(
            (with.iteration_seconds - 46.19).abs() < 0.01,
            "{}",
            with.iteration_seconds
        );
        assert!(
            (without.iteration_seconds - 45.30).abs() < 0.01,
            "{}",
            without.iteration_seconds
        );
        assert!(1.0 - without.oracle_t_depth / with.oracle_t_depth < 0.02);
        assert_eq!(
            (with.iterations_in_window, without.iterations_in_window),
            (12.0, 13.0)
        );
        assert_eq!(with.oracle_t_count, without.oracle_t_count);
    }

    /// Projected hardware: one iteration takes 4,708 s, and with competing
    /// blocks arriving exponentially every 600 s on average, an
    /// uninterrupted run that long happens about 0.039% of the time.
    #[test]
    fn a_block_race_rarely_leaves_time_for_one_projected_iteration() {
        let e = estimate(&MAINNET, &QuantumAssumptions::PROJECTED, 600.0);
        let q = uninterrupted(e.iteration_seconds, 600.0);
        assert!((q - 3.9e-4).abs() < 0.2e-4, "{q}");
    }
}
