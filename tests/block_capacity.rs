//! A **signature-cost projection** of full mainnet blocks (docs/MAINNET.md,
//! "Block capacity"): for each way to spend, and for the worst mix of two,
//! how many inputs a 16 MiB block holds, how long their signatures take to
//! verify, what relaying and storing full blocks costs. It times one
//! signature repeatedly and adds a PoW estimate; transaction hashing, UTXO
//! work and a cold cache aren't in it. The launch gate is the end-to-end
//! run of real blocks, `bqpcoin qualify-block` (`bqpcoin::qualify`), on the
//! reference hardware. Ignored by default (it signs with every scheme and
//! times verification): run it on the hardware being qualified, in release
//! mode.
//!
//! ```bash
//! cargo test --release --test block_capacity -- --ignored --nocapture --test-threads=1
//! ```
//!
//! A block's signatures are verified on all cores (`chain::verify_signatures`
//! splits them into one chunk per core), so the projection divides by the
//! core count; the single-core figure is the bound for a one-core node.
//! Inputs per block are the fewer of what fits the bytes and the signature
//! budget (`Params::max_block_signatures`, consensus rules v10); the
//! "without the budget" column shows what the budget prevents.

use bqpcoin::Address;
use bqpcoin::crypto::{KeyPair, SigScheme};
use bqpcoin::hash::Hash512;
use bqpcoin::miner::{TEMPLATE_RESERVE, template_budget};
use bqpcoin::params::{MAINNET_POW_EVAL_MS, Params};
use bqpcoin::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};

/// One spend path: its public key, a real signature, and how it verifies.
struct Path {
    name: &'static str,
    key: KeyPair,
    sig: Vec<u8>,
}

fn tx_with(path: &Path, inputs: u32) -> Transaction {
    Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: (0..inputs)
            .map(|index| TxIn {
                prev: OutPoint {
                    txid: Hash512::ZERO,
                    index,
                },
                witness: Witness::Key {
                    public_key: path.key.public_key().clone(),
                    signature: path.sig.clone(),
                },
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: 1,
                address: Address(Hash512::ZERO),
            };
            2
        ],
    }
}

/// The most inputs one two-output transaction can spend within the block
/// template budget, and the exact bytes each input adds.
fn capacity(path: &Path, budget: usize) -> (u32, usize) {
    let per_input = tx_with(path, 2).serialized_size() - tx_with(path, 1).serialized_size();
    let mut n = ((budget - tx_with(path, 0).serialized_size()) / per_input) as u32;
    while tx_with(path, n + 1).serialized_size() <= budget {
        n += 1;
    }
    while tx_with(path, n).serialized_size() > budget {
        n -= 1;
    }
    (n, per_input)
}

/// Median time of one verification, in microseconds.
fn verify_us(path: &Path, msg: &[u8]) -> f64 {
    let pk = path.key.public_key();
    assert!(
        pk.verify(msg, &path.sig),
        "{}: the signature must verify",
        path.name
    );
    let mut t: Vec<f64> = (0..41)
        .map(|_| {
            let start = std::time::Instant::now();
            assert!(std::hint::black_box(pk.verify(msg, &path.sig)));
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap());
    t[t.len() / 2]
}

#[test]
#[ignore = "benchmark: run on the hardware being qualified, --release --ignored --nocapture"]
fn full_mainnet_blocks_by_spend_path() {
    let params = Params::mainnet();
    let budget = template_budget(&params);
    assert_eq!(budget, params.max_block_bytes - TEMPLATE_RESERVE);
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let msg = [7u8; 64];
    let hybrid = KeyPair::from_seed(SigScheme::LmsShake192Hybrid, b"capacity hybrid");
    let paths = [
        Path {
            name: "SLH-DSA-SHAKE-256s",
            key: KeyPair::from_seed(SigScheme::SlhDsaShake256s, b"capacity 256s"),
            sig: vec![],
        },
        Path {
            name: "SLH-DSA-SHAKE-192s",
            key: KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"capacity 192s"),
            sig: vec![],
        },
        Path {
            name: "hybrid, fallback (192s)",
            key: KeyPair::from_seed(SigScheme::LmsShake192Hybrid, b"capacity hybrid"),
            sig: vec![],
        },
        Path {
            name: "hybrid, one-time (LMS)",
            sig: hybrid.sign_one_time(0, &msg).unwrap(),
            key: hybrid,
        },
    ]
    .map(|mut p| {
        if p.sig.is_empty() {
            p.sig = p.key.sign(&msg);
        }
        p
    });
    println!(
        "mainnet, {budget} B template budget, {cores} core(s); PoW check {MAINNET_POW_EVAL_MS} ms a block"
    );
    println!(
        "| Spend path | Bytes per input | Inputs per block (without the budget) | Verify, one | Block, 1 core (without) | Block, {cores} cores |"
    );
    println!("|---|---|---|---|---|---|");
    let mut worst_1 = 0.0f64;
    // Per path: (bytes per input, seconds per signature), for the mixes.
    let mut costs = vec![];
    let base = tx_with(&paths[0], 0).serialized_size();
    for p in &paths {
        let (by_size, per_input) = capacity(p, budget);
        let inputs = by_size.min(params.max_block_signatures as u32);
        let us = verify_us(p, &msg);
        costs.push((per_input, us / 1e6));
        let pow = MAINNET_POW_EVAL_MS as f64 / 1e3;
        let one_core = inputs as f64 * us / 1e6 + pow;
        let unbounded = by_size as f64 * us / 1e6 + pow;
        let all_cores = inputs as f64 * us / 1e6 / cores as f64 + pow;
        worst_1 = worst_1.max(one_core);
        let without = |a: String, b: String| {
            if inputs < by_size {
                format!("{a} ({b})")
            } else {
                a
            }
        };
        println!(
            "| {} | {per_input} | {} | {:.0} µs | {} | {all_cores:.1} s |",
            p.name,
            without(inputs.to_string(), by_size.to_string()),
            us,
            without(format!("{one_core:.1} s"), format!("{unbounded:.1} s")),
        );
    }
    // Mixed blocks: the two limits (bytes, signatures) allow combinations a
    // single path doesn't, and on hardware where a large signature verifies
    // more slowly than a small one, a mix can be worse than either alone.
    // The worst linear combination uses at most two paths, so every pair is
    // searched, input count by input count.
    let limit = params.max_block_signatures;
    let mut worst_mix = (0.0f64, String::new());
    for (i, &(bi, ti)) in costs.iter().enumerate() {
        for (j, &(bj, tj)) in costs.iter().enumerate().skip(i) {
            for ni in 0..=limit {
                let used = base + ni * bi;
                if used > budget {
                    break;
                }
                let nj = if j == i {
                    0
                } else {
                    ((budget - used) / bj).min(limit - ni)
                };
                let secs = ni as f64 * ti + nj as f64 * tj;
                if secs > worst_mix.0 {
                    worst_mix = (
                        secs,
                        if nj == 0 {
                            format!("{ni} × {}", paths[i].name)
                        } else {
                            format!("{ni} × {} + {nj} × {}", paths[i].name, paths[j].name)
                        },
                    );
                }
            }
        }
    }
    let pow = MAINNET_POW_EVAL_MS as f64 / 1e3;
    let mix_1 = worst_mix.0 + pow;
    println!(
        "worst pairwise mix (integer input counts): {} — {mix_1:.1} s on one core, {:.1} s on {cores}",
        worst_mix.1,
        worst_mix.0 / cores as f64 + pow
    );
    // An upper bound over any mix of any number of paths: the linear
    // relaxation (fractional input counts) is maximised at a vertex where
    // at most two paths are used, so checking each single path and each
    // pair with both limits binding bounds every integer mix too.
    let room = (budget - base) as f64;
    let cap = limit as f64;
    let mut bound = 0.0f64;
    for (i, &(bi, ti)) in costs.iter().enumerate() {
        bound = bound.max(ti * cap.min(room / bi as f64));
        for &(bj, tj) in costs.iter().skip(i + 1) {
            if bi != bj {
                let ni = (room - bj as f64 * cap) / (bi as f64 - bj as f64);
                let nj = cap - ni;
                if (0.0..=cap).contains(&ni) && nj >= 0.0 {
                    bound = bound.max(ni * ti + nj * tj);
                }
            }
        }
    }
    let bound_1 = bound + pow;
    println!(
        "upper bound, any mix (fractional input counts): {bound_1:.1} s on one core, {:.1} s on {cores}",
        bound / cores as f64 + pow
    );
    worst_1 = worst_1.max(mix_1).max(bound_1);
    // Relay and storage of full blocks, whatever fills them.
    let mib = params.max_block_bytes as f64 / (1024.0 * 1024.0);
    let per_day = 86_400 / params.target_spacing_secs;
    println!(
        "full blocks: {mib:.0} MiB each, {per_day} a day: {:.2} GiB a day, {:.0} GiB a year",
        mib * per_day as f64 / 1024.0,
        mib * per_day as f64 * 365.0 / 1024.0
    );
    for mbit in [10.0, 100.0, 1000.0] {
        println!(
            "  one hop at {mbit:.0} Mbit/s: {:.2} s",
            params.max_block_bytes as f64 * 8.0 / (mbit * 1e6)
        );
    }
    println!(
        "projected bound on one core: {worst_1:.1} s a block (signature budget {})",
        params.max_block_signatures
    );
    // A projection, not the launch gate itself: signature checks (one
    // signature repeated, timed alone) and the PoW estimate, without
    // transaction hashing, UTXO work or a cold signature cache. The gate
    // (docs/MAINNET.md, "Launch gates") is an end-to-end run of real
    // blocks; this only says the signatures alone fit well inside it.
    assert!(
        worst_1 <= params.target_spacing_secs as f64 / 10.0,
        "{worst_1:.1} s on one core: over a tenth of the block interval"
    );
}
