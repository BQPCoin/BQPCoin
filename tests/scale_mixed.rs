//! A mixed history at scale: signed payments, spent outputs, policy outputs,
//! wallet queries, restarts and a reorg, at increasing sizes. Its own test
//! binary, so its allocation counts never mix with `tests/scale.rs`'s.
//!
//! The coin plan for each block (which coins each transaction spends, and
//! what it pays) is value-level ([`plan_block`]), shared by the signed
//! benchmark and a fast check that runs it for 100,000 blocks.

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::*;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[path = "common/counting.rs"]
mod counting;
use counting::{LIVE, measure, measure_kept, mib};

/// Outputs of one fan-out, to the workload's keys; each fan-out also pays 1
/// base unit to a wallet address and 1 to its policy address.
const FAN_OUT: u64 = 40;
/// A fan-out spends one coin of at least this value, so each of its outputs
/// is well above zero; smaller coins wait to be consolidated.
const MIN_FAN_OUT: u64 = 1_000_000;
/// Inputs of the block's consolidation.
const CONSOLIDATE: usize = 3;
/// Per steady block: a coinbase, two fan-outs (one in, 42 out) and a
/// consolidation (three in, one out): 86 outputs created, 5 spent.
const UTXO_GROWTH: u64 = 81;

/// The benchmark's network: regtest, but with the subsidy halving as rarely
/// as mainnet's, so every block's coinbase is a full 50 BQP and fan-outs
/// always find a coin large enough.
fn params() -> Params {
    Params {
        halving_interval: 210_000,
        ..Params::regtest()
    }
}

/// Anything with a value: the benchmark's coins, or bare values.
trait Valued {
    fn value(&self) -> u64;
}

impl Valued for u64 {
    fn value(&self) -> u64 {
        *self
    }
}

/// Where a planned output goes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Dest {
    Key(usize),
    Wallet,
    Policy,
}

/// One block's transactions: (inputs, outputs as value and destination).
type Plan<C> = Vec<(Vec<C>, Vec<(u64, Dest)>)>;

/// Plan a block at `height`: two fan-outs, each spending the oldest coin of
/// at least [`MIN_FAN_OUT`] (smaller ones it passes over go to `small`), and
/// a consolidation of three coins, `small` ones first. Every output value is
/// computed with checked arithmetic and is positive.
fn plan_block<C: Valued>(
    pool: &mut VecDeque<C>,
    small: &mut VecDeque<C>,
    height: u32,
    keys: usize,
) -> Plan<C> {
    let mut plan = vec![];
    for f in 0..2u64 {
        let coin = loop {
            match pool.pop_front() {
                Some(c) if c.value() >= MIN_FAN_OUT => break Some(c),
                Some(c) => small.push_back(c),
                None => break None,
            }
        };
        let Some(coin) = coin else { continue };
        let spend = coin
            .value()
            .checked_sub(2)
            .expect("a fan-out coin covers its 2 extra units");
        let each = spend / FAN_OUT;
        assert!(each > 0);
        let mut outs: Vec<(u64, Dest)> = (0..FAN_OUT)
            .map(|i| {
                (
                    each,
                    Dest::Key(((height as u64 * 7 + i + f) % keys as u64) as usize),
                )
            })
            .collect();
        outs[0].0 += spend - each * FAN_OUT;
        outs.push((1, Dest::Wallet));
        outs.push((1, Dest::Policy));
        plan.push((vec![coin], outs));
    }
    let mut ins = vec![];
    while ins.len() < CONSOLIDATE {
        match small.pop_front().or_else(|| pool.pop_front()) {
            Some(c) => ins.push(c),
            None => break,
        }
    }
    if ins.len() == CONSOLIDATE {
        let total = ins
            .iter()
            .try_fold(0u64, |t, c| t.checked_add(c.value()))
            .expect("no overflow");
        plan.push((ins, vec![(total, Dest::Key(height as usize % keys))]));
    } else {
        // Too few coins yet (the first blocks): put them back.
        for c in ins.into_iter().rev() {
            pool.push_front(c);
        }
    }
    plan
}

/// The coin plan alone, for 100,000 blocks (no signing, no chain): fan-outs
/// always find a coin once the first coinbases mature, no value ever
/// underflows or exceeds the money supply, value is conserved (no fees),
/// and the set grows by exactly [`UTXO_GROWTH`] a steady block. The
/// reviewer's replay of the previous plan failed at block 78,699.
#[test]
fn the_coin_plan_holds_for_100000_blocks() {
    let p = params();
    let (mut pool, mut small) = (VecDeque::<u64>::new(), VecDeque::<u64>::new());
    let mut maturing: VecDeque<(u32, u64)> = VecDeque::new();
    let (mut minted, mut wallet_and_policy) = (0u64, 0u64);
    let mut utxos = 0u64;
    for h in 1..=100_000u32 {
        while maturing
            .front()
            .is_some_and(|(at, _)| h >= at + p.coinbase_maturity)
        {
            pool.push_back(maturing.pop_front().unwrap().1);
        }
        let before = utxos;
        let plan = plan_block(&mut pool, &mut small, h, 8);
        if h > 10 {
            assert_eq!(plan.len(), 3, "block {h}: two fan-outs and a consolidation");
        }
        for (ins, outs) in plan {
            let spent: u64 = ins.iter().sum();
            let paid: u64 = outs.iter().map(|(v, _)| v).sum();
            assert_eq!(spent, paid, "block {h}: value conserved");
            utxos = utxos - ins.len() as u64 + outs.len() as u64;
            for (v, d) in outs {
                assert!(v > 0 && v <= bqpcoin::tx::MAX_MONEY);
                match d {
                    Dest::Key(_) => pool.push_back(v),
                    _ => wallet_and_policy += v,
                }
            }
        }
        let subsidy = p.subsidy(h);
        minted += subsidy;
        maturing.push_back((h, subsidy));
        utxos += 1;
        if h > 10 {
            assert_eq!(utxos - before, UTXO_GROWTH, "block {h}");
        }
    }
    let held: u64 = pool.iter().chain(&small).sum::<u64>()
        + maturing.iter().map(|(_, v)| v).sum::<u64>()
        + wallet_and_policy;
    assert_eq!(held, minted, "every minted unit accounted for");
}

/// The same plan on plain regtest, whose subsidy halves every 150 blocks
/// and is gone by block 9,600, so coins keep getting smaller: fan-outs
/// pass small coins to consolidation, and no fan-out ever splits a coin too
/// small to give every output a positive value. Without that guard the plan
/// splits ever-smaller coins until one can't cover its outputs (the
/// reviewer's replay of the earlier plan failed at block 78,699, a 1-unit
/// coinbase).
#[test]
fn fan_outs_never_split_a_coin_too_small() {
    let p = Params::regtest();
    let (mut pool, mut small) = (VecDeque::<u64>::new(), VecDeque::<u64>::new());
    let mut maturing: VecDeque<(u32, u64)> = VecDeque::new();
    let mut fan_outs = 0u64;
    for h in 1..=100_000u32 {
        while maturing
            .front()
            .is_some_and(|(at, _)| h >= at + p.coinbase_maturity)
        {
            pool.push_back(maturing.pop_front().unwrap().1);
        }
        for (ins, outs) in plan_block(&mut pool, &mut small, h, 8) {
            if ins.len() == 1 {
                fan_outs += 1;
                assert!(
                    ins[0] >= MIN_FAN_OUT,
                    "block {h}: a fan-out of a small coin"
                );
                assert!(outs.iter().all(|(v, _)| *v > 0), "block {h}: a zero output");
            }
            for (v, d) in outs {
                if let Dest::Key(_) = d {
                    pool.push_back(v);
                }
            }
        }
        maturing.push_back((h, p.subsidy(h)));
    }
    assert!(fan_outs > 100_000, "fan-outs kept going: {fan_outs}");
}

/// A spendable output the workload owns, with the key that signs for it.
#[derive(Clone)]
struct Coin {
    outpoint: OutPoint,
    output: TxOut,
    key: usize,
}

impl Valued for Coin {
    fn value(&self) -> u64 {
        self.output.value
    }
}

/// The workload's next block after `chain`'s tip, from [`plan_block`]:
/// signed on parallel threads (five signatures a steady block). New coins
/// to the workload's keys join `pool`; the coinbase is returned, to join
/// once mature.
fn mixed_block(
    chain: &Chain,
    keys: &[KeyPair],
    pool: &mut VecDeque<Coin>,
    small: &mut VecDeque<Coin>,
    wallet: Address,
    policy: Address,
) -> (Block, Coin) {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let plan = plan_block(pool, small, height, keys.len());
    let address = |d: Dest| match d {
        Dest::Key(k) => keys[k].address(),
        Dest::Wallet => wallet,
        Dest::Policy => policy,
    };
    let chain_id = *chain.chain_id();
    let txs: Vec<Transaction> = std::thread::scope(|s| {
        let handles: Vec<_> = plan
            .iter()
            .map(|(ins, outs)| {
                s.spawn(move || {
                    let mut tx = Transaction {
                        version: 1,
                        claim: None,
                        inputs: ins
                            .iter()
                            .map(|c| TxIn {
                                prev: c.outpoint,
                                witness: Witness::Key {
                                    public_key: keys[c.key].public_key().clone(),
                                    signature: vec![],
                                },
                            })
                            .collect(),
                        outputs: outs
                            .iter()
                            .map(|(v, d)| TxOut {
                                value: *v,
                                address: address(*d),
                            })
                            .collect(),
                        lock_time: 0,
                    };
                    for (i, c) in ins.iter().enumerate() {
                        let msg = tx.sighash(&chain_id, i, &c.output);
                        *tx.inputs[i].witness.signature_mut().unwrap() =
                            keys[c.key].sign(msg.as_bytes());
                    }
                    tx
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (tx, (_, outs)) in txs.iter().zip(&plan) {
        let txid = tx.txid();
        for (i, (_, d)) in outs.iter().enumerate() {
            if let Dest::Key(k) = *d {
                pool.push_back(Coin {
                    outpoint: OutPoint {
                        txid,
                        index: i as u32,
                    },
                    output: tx.outputs[i].clone(),
                    key: k,
                });
            }
        }
    }
    let key = height as usize % keys.len();
    let cb = Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height),
            address: keys[key].address(),
        }],
    );
    let coinbase = Coin {
        outpoint: OutPoint {
            txid: cb.txid(),
            index: 0,
        },
        output: cb.outputs[0].clone(),
        key,
    };
    let mut all = vec![cb];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: chain.params().genesis_time + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    (b, coinbase)
}

fn add(chain: &mut Chain, b: Block) {
    assert!(matches!(
        chain.submit_block(b, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// Measurements over a growing mixed history, printed at each checkpoint:
/// disk (the database file) beside the blocks' own encoded bytes, what the
/// open chain holds and what is left once the store closes, restart, the
/// UTXO digest, the wallet's one-pass balances and its policy coins, the
/// funded-address set, and per block the node's own work (`submit_block`)
/// apart from the benchmark's building and signing. At the end, a three-
/// block reorg disconnecting blocks of payments, checked against the
/// workload: their outputs gone, their inputs back, the rival coinbases
/// in. Run with
/// `cargo test --release --test scale_mixed -- --ignored --nocapture`;
/// `BQPCOIN_MIXED_BLOCKS` sets the checkpoints (default `500,1000,2000`,
/// each at least 10, so the reorg disconnects steady blocks), and
/// `BQPCOIN_SCALE_NO_COUNT` turns allocation counting off for timings.
#[test]
#[ignore = "a measurement: builds a long mixed history on disk"]
fn mixed_history_at_scale() {
    counting::configure();
    let checkpoints: Vec<u32> = std::env::var("BQPCOIN_MIXED_BLOCKS")
        .unwrap_or_else(|_| "500,1000,2000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    assert!(
        checkpoints.iter().all(|&c| c >= 10) && checkpoints.windows(2).all(|w| w[0] < w[1]),
        "checkpoints: increasing, each at least 10"
    );
    let last = *checkpoints.last().unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-mixed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("chain.redb");
    let params = params();
    let keys: Vec<KeyPair> = (0..8u8)
        .map(|i| KeyPair::from_seed(SigScheme::SlhDsaShake128f, &[b'k', i]))
        .collect();
    let mut wallet = Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f);
    let (pk, origin) = wallet.new_policy_key().unwrap();
    let policy = bqpcoin::policy::Policy::new(vec![bqpcoin::policy::Clause(vec![
        bqpcoin::policy::Condition::Keys {
            k: 1,
            keys: vec![pk.clone()],
        },
    ])])
    .unwrap();
    let mut d = bqpcoin::descriptor::Descriptor::new(policy);
    d.origins.insert(pk, origin);
    let policy_addr = wallet.import_descriptor(&d).unwrap();
    let wallet_addr = wallet.primary_address();
    let (mut pool, mut small) = (VecDeque::new(), VecDeque::new());
    let mut maturing: VecDeque<(u32, Coin)> = VecDeque::new();
    let mut chain = Chain::open(params.clone(), &path).unwrap();
    let (mut block_bytes, mut txs) = (0usize, 0usize);
    let (mut submit, mut build) = (Duration::ZERO, Duration::ZERO);
    let mut since_height = 0u32;
    // The last three blocks before the end, kept for the reorg's checks,
    // and the UTXO count three blocks below the end.
    let mut tail: VecDeque<Block> = VecDeque::new();
    let mut count_at_fork = None;
    println!(
        "{:>6} {:>8} {:>8} {:>9} {:>9} {:>9} {:>9} {:>8} {:>9} {:>8} {:>8} {:>9} {:>9}",
        "blocks",
        "UTXOs",
        "disk MiB",
        "blocks MiB",
        "held MiB",
        "left MiB",
        "restart",
        "digest",
        "balances",
        "policy",
        "funded",
        "submit ms",
        "build ms"
    );
    for &target in &checkpoints {
        while chain.height() < target {
            let h = chain.height() + 1;
            while maturing
                .front()
                .is_some_and(|(at, _)| h >= at + params.coinbase_maturity)
            {
                pool.push_back(maturing.pop_front().unwrap().1);
            }
            let t = Instant::now();
            let (b, coinbase) = mixed_block(
                &chain,
                &keys,
                &mut pool,
                &mut small,
                wallet_addr,
                policy_addr,
            );
            build += t.elapsed();
            block_bytes += b.to_bytes().len();
            txs += b.txs.len() - 1;
            if h + 3 > last {
                tail.push_back(b.clone());
            }
            let t = Instant::now();
            add(&mut chain, b);
            submit += t.elapsed();
            maturing.push_back((h, coinbase));
            if h + 3 == last {
                count_at_fork = Some(chain.utxo_count());
            }
        }
        let n = (target - since_height) as f64;
        let (submit_ms, build_ms) = (
            submit.as_secs_f64() * 1e3 / n,
            build.as_secs_f64() * 1e3 / n,
        );
        (submit, build, since_height) = (Duration::ZERO, Duration::ZERO, target);
        chain.close();
        drop(chain);
        let base = LIVE.load(Ordering::Relaxed);
        let (c, restart, _, held) = measure_kept(|| Chain::open(params.clone(), &path).unwrap());
        chain = c;
        let utxos = chain.utxo_count();
        let (_, digest, _) = measure(|| chain.utxo_digest());
        let ((b, pb), balances, _) =
            measure(|| wallet.wallet_balances(&chain, &|_| false).unwrap());
        let (pc, policy_t, _) = measure(|| wallet.policy_coins(&chain).unwrap().len());
        let (_, funded, _) = measure(|| chain.funded_addresses().len());
        assert_eq!(pc as u64, pb.spendable, "each policy output is 1 base unit");
        assert!(b.confirmed > 0);
        let disk = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) as usize;
        // What stays once the store (and its cache) is closed: the UTXO set
        // and the block index. Then open it again to carry on.
        chain.close();
        let left = LIVE.load(Ordering::Relaxed).saturating_sub(base);
        drop(chain);
        chain = Chain::open(params.clone(), &path).unwrap();
        println!(
            "{:>6} {:>8} {:>8.0} {:>9.0} {:>9.1} {:>9.1} {:>9.2?} {:>8.2?} {:>9.2?} {:>8.2?} {:>8.2?} {:>9.2} {:>9.1}",
            target,
            utxos,
            mib(disk),
            mib(block_bytes),
            mib(held),
            mib(left),
            restart,
            digest,
            balances,
            policy_t,
            funded,
            submit_ms,
            build_ms
        );
    }
    println!("{txs} payments in all");
    // A three-block reorg: a rival branch from three blocks below the tip,
    // one block longer, each rival block one coinbase.
    let fork = chain.height() - 3;
    let count_at_fork = count_at_fork.expect("recorded three blocks below the end");
    let mut prev = chain.hash_at(fork).unwrap();
    let rival = Address(tagged_hash("BQPCOIN/scale-rival/v1", &[]));
    let mut rivals = vec![];
    let mut last_rival = None;
    for i in 0..4u32 {
        let height = fork + 1 + i;
        let cb = Transaction::coinbase(
            height,
            vec![TxOut {
                value: params.subsidy(height),
                address: rival,
            }],
        );
        rivals.push(OutPoint {
            txid: cb.txid(),
            index: 0,
        });
        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: merkle_root(&[cb.wtxid()]),
                time: params.genesis_time + 600 * height as u64 + 1,
                target: chain.expected_target(&prev),
                nonce: 0,
            },
            txs: vec![cb],
        };
        miner::mine(&mut b, &params.pow, 1 << 20).unwrap();
        prev = b.hash();
        if i < 3 {
            // Each on the side branch before the next is built on it.
            assert!(matches!(
                chain.submit_block(b, None),
                Ok(Accepted::SideBranch)
            ));
        } else {
            last_rival = Some(b);
        }
    }
    let before = chain.utxo_count();
    let (r, reorg, reorg_peak) = measure(|| chain.submit_block(last_rival.unwrap(), None));
    assert!(
        matches!(r, Ok(Accepted::NewTip { reorg_depth: 3, .. })),
        "{r:?}"
    );
    let returned = chain.take_reorged_out().len();
    // Checked against the workload: the disconnected blocks' outputs gone
    // and their inputs back, the rival coinbases in, and the count the set
    // had three blocks below the end, plus the four rival coinbases.
    assert_eq!(tail.len(), 3);
    for b in &tail {
        for tx in &b.txs {
            for i in 0..tx.outputs.len() as u32 {
                let op = OutPoint {
                    txid: tx.txid(),
                    index: i,
                };
                assert!(chain.utxo(&op).is_none(), "a disconnected output survived");
            }
        }
    }
    let restored = tail
        .iter()
        .flat_map(|b| b.txs.iter().skip(1))
        .flat_map(|tx| tx.inputs.iter().map(|i| i.prev))
        .filter(|op| {
            // Inputs created within the disconnected blocks don't come back.
            !tail
                .iter()
                .flat_map(|b| &b.txs)
                .any(|t| t.txid() == op.txid)
        })
        .collect::<Vec<_>>();
    for op in &restored {
        assert!(
            chain.utxo(op).is_some(),
            "a disconnected block's input wasn't restored"
        );
    }
    for op in &rivals {
        assert!(chain.utxo(op).is_some(), "a rival coinbase is missing");
    }
    assert_eq!(chain.utxo_count(), count_at_fork + 4);
    let disconnected: usize = tail.iter().map(|b| b.txs.len() - 1).sum();
    assert_eq!(
        returned, disconnected,
        "every disconnected payment returned for the pool"
    );
    println!(
        "reorg of 3 blocks ({returned} payments disconnected, {} inputs restored, UTXOs {before} -> {}): \
         {reorg:.2?}, peak +{:.1} MiB",
        restored.len(),
        chain.utxo_count(),
        mib(reorg_peak)
    );
    chain.close();
    let _ = std::fs::remove_dir_all(&dir);
}
