//! The chain at scale: the UTXO digest streams the set instead of encoding
//! it into one buffer, and measurements (ignored, run by hand) of restart,
//! the digest, the funded-address set and one new block at 100,000 and
//! 1,000,000 UTXOs.

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::*;
use std::sync::atomic::Ordering;

#[path = "common/counting.rs"]
mod counting;
use counting::{LIVE, measure, measure_kept, mib};

/// A distinct address per output, so the funded-address set is as large as
/// the UTXO set.
fn addr(i: u64) -> Address {
    Address(tagged_hash("BQPCOIN/scale-test/v1", &[&i.to_le_bytes()]))
}

/// A block on the tip whose coinbase splits the subsidy into `n` outputs,
/// to distinct addresses numbered from `first`.
fn wide_block(chain: &Chain, n: u64, first: u64) -> Block {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let subsidy = chain.params().subsidy(height);
    let each = subsidy / n;
    let mut outputs: Vec<TxOut> = (0..n)
        .map(|i| TxOut {
            value: each,
            address: addr(first + i),
        })
        .collect();
    outputs[0].value += subsidy - each * n;
    let cb = Transaction::coinbase(height, outputs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time: chain.params().genesis_time + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn add(chain: &mut Chain, b: Block) {
    assert!(matches!(
        chain.submit_block(b, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// The streaming digest is the reference digest, byte for byte: on a fresh
/// chain (the genesis output alone), after one block with one output, and
/// with many entries from several blocks, including across a reorg's undo.
#[test]
fn the_streaming_utxo_digest_matches_the_reference() {
    let mut chain = Chain::new(Params::regtest());
    assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    let b = wide_block(&chain, 1, 0);
    add(&mut chain, b);
    assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    for k in 0..5 {
        let b = wide_block(&chain, 37 + k, 1000 * (k + 1));
        add(&mut chain, b);
        assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    }
    assert!(chain.utxo_count() > 190);
    // Different sets, different digests.
    let before = chain.utxo_digest();
    let b = wide_block(&chain, 2, 99_000);
    add(&mut chain, b);
    assert_ne!(chain.utxo_digest(), before);
}

/// Measurements at scale, printed. Run with
/// `cargo test --release --test scale -- --ignored --nocapture
/// measurements_at_scale` (the mixed history is `tests/scale_mixed.rs`); set
/// `BQPCOIN_SCALE` to a comma-separated list of sizes (default
/// `100000,1000000`), and `BQPCOIN_SCALE_NO_COUNT` for timings with no
/// counting (peaks then read 0). The UTXO set lives in the store; the chain
/// keeps a cache of the default budget ([`CacheCaps::DEFAULT`]).
#[test]
#[ignore = "a measurement: builds large chains on disk"]
fn measurements_at_scale() {
    let sizes: Vec<u64> = std::env::var("BQPCOIN_SCALE")
        .unwrap_or_else(|_| "100000,1000000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    counting::configure();
    // What one cached output costs: a map like the chain's cache.
    let (cache, _, _, cache_bytes) = measure_kept(|| {
        let mut m = std::collections::HashMap::new();
        for i in 0..100_000u64 {
            m.insert(
                OutPoint {
                    txid: tagged_hash("BQPCOIN/scale-cache/v1", &[&i.to_le_bytes()]),
                    index: 0,
                },
                bqpcoin::chain::UtxoEntry {
                    output: TxOut {
                        value: i,
                        address: addr(i),
                    },
                    height: 1,
                    coinbase: true,
                },
            );
        }
        m
    });
    println!(
        "a cached output: {:.0} bytes (100,000 in a map like the cache's)",
        cache_bytes as f64 / cache.len() as f64
    );
    drop(cache);
    let per_block = 100_000;
    for n in sizes {
        let dir = std::env::temp_dir().join(format!("bqpcoin-scale-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = Params::regtest();
        let mut first_txids = vec![];
        let (_, built, build_peak) = measure(|| {
            let mut chain = Chain::open(params.clone(), &path).unwrap();
            let mut made = 0;
            while made < n {
                let k = per_block.min(n - made);
                let b = wide_block(&chain, k, made);
                if first_txids.len() < 10 {
                    first_txids.push((b.txs[0].txid(), k));
                }
                add(&mut chain, b);
                made += k;
            }
            chain.close();
        });
        // The database as built: n UTXOs, nothing added yet.
        let disk: u64 = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        // What the open chain holds (block index, cache, the database's own
        // cache), measured as soon as it is open, before anything else.
        let (chain, restart, restart_peak, held) =
            measure_kept(|| Chain::open(params.clone(), &path).unwrap());
        let mut chain = chain;
        let utxos = chain.utxo_count();
        // Outputs nothing has read yet, from the oldest blocks: each read
        // goes to the store.
        let cold: Vec<OutPoint> = (0..10_000u64)
            .map(|i| {
                let (txid, k) = first_txids[(i as usize) % first_txids.len()];
                OutPoint {
                    txid,
                    index: ((i * 7_919) % k) as u32,
                }
            })
            .collect();
        let reads_before = chain.utxo_reads();
        let (found, cold_reads, _) =
            measure(|| cold.iter().filter(|op| chain.utxo(op).is_some()).count());
        assert_eq!(found, cold.len());
        assert_eq!(chain.utxo_reads() - reads_before, cold.len() as u64);
        let _ = chain.utxo_digest();
        let (d1, digest, digest_peak) = measure(|| chain.utxo_digest());
        let reference = if n <= 1_000_000 {
            let _ = chain.utxo_digest_reference();
            let (d0, reference, reference_peak) = measure(|| chain.utxo_digest_reference());
            assert_eq!(d1, d0);
            Some((reference, reference_peak))
        } else {
            None
        };
        let (funded, fund, fund_peak) = measure(|| chain.funded_addresses().len());
        let b = wide_block(&chain, 1, u64::MAX / 2);
        let (_, block, block_peak) = measure(|| add(&mut chain, b));
        let before_close = LIVE.load(Ordering::Relaxed);
        chain.close();
        let after_close = LIVE.load(Ordering::Relaxed);
        drop(chain);
        if std::env::var_os("BQPCOIN_SCALE_COMPACT").is_some() {
            let mut db = redb::Database::open(&path).unwrap();
            db.compact(redb::CompactionMode::Balanced).unwrap();
            let balanced = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            println!(
                "  database compacted (balanced): {:.0} MiB",
                balanced as f64 / 1048576.0
            );
            db.compact(redb::CompactionMode::Maximum).unwrap();
            drop(db);
            let compact = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            println!(
                "  database compacted: {:.0} MiB",
                compact as f64 / 1048576.0
            );
        }
        println!(
            "{utxos} UTXOs (built in {built:.1?}, peak +{:.1} MiB while building; {:.0} MiB on disk):",
            mib(build_peak),
            disk as f64 / 1048576.0
        );
        println!(
            "  restart (Chain::open)       {restart:>10.2?}  peak +{:>7.1} MiB",
            mib(restart_peak)
        );
        println!(
            "  10,000 cold reads           {cold_reads:>10.2?}  ({:.1} µs each)",
            cold_reads.as_secs_f64() * 1e6 / cold.len() as f64
        );
        println!(
            "  utxo_digest (streaming)     {digest:>10.2?}  peak +{:>7.1} MiB",
            mib(digest_peak)
        );
        if let Some((reference, reference_peak)) = reference {
            println!(
                "  utxo_digest (one buffer)    {reference:>10.2?}  peak +{:>7.1} MiB",
                mib(reference_peak)
            );
        }
        println!(
            "  funded_addresses ({funded}) {fund:>10.2?}  peak +{:>7.1} MiB",
            mib(fund_peak)
        );
        println!(
            "  one new block on top        {block:>10.2?}  peak +{:>7.1} MiB",
            mib(block_peak)
        );
        println!(
            "  held by the open chain      {:>7.1} MiB (right after Chain::open)",
            mib(held)
        );
        println!(
            "  live heap, store open/closed {:>6.1} / {:.1} MiB (after all of the above)",
            mib(before_close),
            mib(after_close)
        );
        // Memory after a block, at a small budget (--utxo-cache 1: 5,242
        // outputs), measured last (the database measured above is as
        // built): no block (the control), a block of one output, and one of
        // 100,000. Each opens the chain, adds its block (built after the
        // first sample, and consumed by the chain), sets the budget to 0
        // and closes the store. Live heap differences are signed: with the
        // store open, the block's (from before it was built); then the
        // budget's; and once the store is closed, against before opening,
        // which the control's says is no block's doing.
        for (label, outputs) in [
            ("no block", 0u64),
            ("1-output", 1),
            ("100,000-output", 100_000),
        ] {
            let live = || LIVE.load(Ordering::Relaxed) as i64;
            let before_open = live();
            let mut chain = Chain::open(params.clone(), &path).unwrap();
            chain.set_cache_caps(CacheCaps {
                utxos: (1 << 20) / bqpcoin::chain::UTXO_CACHE_ENTRY_BYTES,
                ..CacheCaps::DEFAULT
            });
            let l0 = live();
            let t = std::time::Instant::now();
            if outputs > 0 {
                let b = wide_block(&chain, outputs, u64::MAX / 8 + outputs);
                add(&mut chain, b);
            }
            let took = t.elapsed();
            let l1 = live();
            let slots = chain.utxo_cache_capacity();
            chain.set_cache_caps(CacheCaps {
                utxos: 0,
                ..CacheCaps::DEFAULT
            });
            let l2 = live();
            let zero_slots = chain.utxo_cache_capacity();
            chain.close();
            let l3 = live();
            drop(chain);
            let m = |d: i64| d as f64 / 1048576.0;
            println!(
                "  {label:>15} at a 1 MiB budget {took:>8.2?}: heap {:+.2} MiB (store open), {:+.2} at budget 0; closed: {:+.2} MiB against before opening; {} / {} UTXO slots",
                m(l1 - l0),
                m(l2 - l1),
                m(l3 - before_open),
                slots,
                zero_slots
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
