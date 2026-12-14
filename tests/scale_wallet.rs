//! The wallet index at scale: a wallet's queries by a pass over the whole
//! UTXO set against the chain's wallet index (`Chain::watch`), what the
//! index holds, what watching costs, the discovery snapshot, restart and a
//! reorg, at 100,000, 1,000,000 and 10,000,000 UTXOs. Its own test binary,
//! so its allocation counts never mix with the other benchmarks'.

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::*;
use std::collections::{BTreeSet, HashSet};
use std::time::Instant;

#[path = "common/counting.rs"]
mod counting;
use counting::{measure, measure_kept, mib};

/// One output in this many pays one of the wallet's receiving addresses,
/// and one in twice as many its policy; the rest pay distinct addresses.
const WALLET_EVERY: u64 = 1_000;
/// The wallet's receiving addresses, used in turn.
const WALLET_KEYS: u32 = 20;

struct Payees {
    keys: Vec<Address>,
    policy: Address,
}

impl Payees {
    fn of(&self, i: u64) -> Address {
        if i % WALLET_EVERY == WALLET_EVERY / 2 {
            self.keys[((i / WALLET_EVERY) % self.keys.len() as u64) as usize]
        } else if i % (2 * WALLET_EVERY) == 2 * WALLET_EVERY - 1 {
            self.policy
        } else {
            Address(tagged_hash("BQPCOIN/scale-wallet/v1", &[&i.to_le_bytes()]))
        }
    }

    /// Every output to the wallet: its receiving keys in turn, every tenth
    /// to its policy.
    fn dense(&self, i: u64) -> Address {
        if i % 10 == 9 {
            self.policy
        } else {
            self.keys[(i % self.keys.len() as u64) as usize]
        }
    }
}

/// A block on `prev` whose coinbase splits the subsidy into `n` outputs, to
/// the payees numbered from `first`.
fn wide_block(
    chain: &Chain,
    prev: Hash512,
    n: u64,
    first: u64,
    payee: &dyn Fn(u64) -> Address,
    tag: u64,
) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let subsidy = chain.params().subsidy(height);
    let each = subsidy / n;
    let mut outputs: Vec<TxOut> = (0..n)
        .map(|i| TxOut {
            value: each,
            address: payee(first + i),
        })
        .collect();
    outputs[0].value += subsidy - each * n;
    let cb = Transaction::coinbase(height, outputs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time: chain.params().genesis_time + 600 * height as u64 + tag,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

type Coins = BTreeSet<(OutPoint, u64)>;

/// The wallet's coins by the index and by a pass, which must agree.
fn agree(chain: &Chain, set: &HashSet<Address>, what: &str) -> usize {
    let by = |v: Vec<(OutPoint, bqpcoin::chain::UtxoEntry)>| -> Coins {
        v.into_iter().map(|(op, u)| (op, u.output.value)).collect()
    };
    let index = by(chain.utxos_for(set).unwrap());
    let scan = by(chain.utxos_for_by_scan(set));
    assert_eq!(index, scan, "{what}: the index and a pass disagree");
    index.len()
}

/// Run with
/// `cargo test --release --test scale_wallet -- --ignored --nocapture`;
/// `BQPCOIN_SCALE` sets the sizes (default `100000,1000000`), and
/// `BQPCOIN_SCALE_NO_COUNT` turns allocation counting off for timings.
#[test]
#[ignore = "a measurement: builds large chains on disk"]
fn the_wallet_index_at_scale() {
    let sizes: Vec<u64> = std::env::var("BQPCOIN_SCALE")
        .unwrap_or_else(|_| "100000,1000000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    counting::configure();
    let mut wallet = Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f);
    wallet.discover(&|_| true, 0, WALLET_KEYS).unwrap();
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
    let mut keys: Vec<Address> = wallet.addresses().into_iter().collect();
    keys.sort_by_key(|a| *a.0.as_bytes());
    let payees = Payees {
        keys,
        policy: policy_addr,
    };
    let set = wallet.watch_set();
    let per_block = 100_000;
    for n in sizes {
        let dir =
            std::env::temp_dir().join(format!("bqpcoin-scale-wallet-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = Params::regtest();
        let t = Instant::now();
        {
            let mut chain = Chain::open(params.clone(), &path).unwrap();
            let mut made = 0;
            while made < n {
                let k = per_block.min(n - made);
                let b = wide_block(&chain, chain.tip(), k, made, &|i| payees.of(i), 0);
                chain.submit_block(b, None).unwrap();
                made += k;
            }
            chain.close();
        }
        let built = t.elapsed();
        let (chain, restart, _, _) = measure_kept(|| Chain::open(params.clone(), &path).unwrap());
        let mut chain = chain;
        let utxos = chain.utxo_count();
        // Before watching: every query reads the store's address index. Each
        // is run once untimed first.
        let pending = |_: &OutPoint| false;
        let _ = wallet.wallet_balances(&chain, &pending).unwrap();
        let ((b0, pb0), bal_scan, bal_scan_peak) =
            measure(|| wallet.wallet_balances(&chain, &pending).unwrap());
        let (sp0, sp_scan, _) = measure(|| wallet.spendable(&chain).unwrap().len());
        let (pc0, pc_scan, _) = measure(|| wallet.policy_coins(&chain).unwrap().len());
        assert!(chain.unwatched_queries() >= 4);
        // Watching: one read of the store's address index per address.
        let (new, watch, watch_peak, index) =
            measure_kept(|| chain.watch(set.iter().copied()).unwrap());
        assert_eq!(new, set.len());
        let scans = chain.unwatched_queries();
        let _ = wallet.wallet_balances(&chain, &pending).unwrap();
        let ((b1, pb1), bal_idx, bal_idx_peak) =
            measure(|| wallet.wallet_balances(&chain, &pending).unwrap());
        let (sp1, sp_idx, _) = measure(|| wallet.spendable(&chain).unwrap().len());
        let (pc1, pc_idx, _) = measure(|| wallet.policy_coins(&chain).unwrap().len());
        assert_eq!(
            chain.unwatched_queries(),
            scans,
            "watched queries read the index"
        );
        assert_eq!((b0, sp0, pc0), (b1, sp1, pc1));
        assert_eq!(pb0, pb1);
        let coins = agree(&chain, &set, "after watching");
        // Discovery: a snapshot of every funded address (before #39); now an
        // exact lookup of the store's address index per derived address.
        let (_, fund, fund_peak) = measure(|| chain.funded_addresses().len());
        let probes: Vec<Address> = (0..1_000u64)
            .map(|i| Address(tagged_hash("BQPCOIN/scale-probe/v1", &[&i.to_le_bytes()])))
            .collect();
        let (hits, lookups, _) = measure(|| {
            probes
                .iter()
                .filter(|a| chain.is_funded(a).unwrap())
                .count()
        });
        assert_eq!(hits, 0);
        assert!(set.iter().all(|a| chain.is_funded(a).unwrap()));
        // Watching addresses no one has paid (a wallet's new keys).
        let (_, fresh, _) = measure(|| chain.watch(probes[..20].iter().copied()).unwrap());
        // A block whose 2,000 outputs all pay the wallet, then a two-block
        // rival that takes it off: the index follows both ways.
        let fork = chain.tip();
        let blk = wide_block(&chain, fork, 2_000, 0, &|i| payees.dense(i), 0);
        let (_, connect, _) = measure(|| chain.submit_block(blk, None).unwrap());
        let more = agree(&chain, &set, "after a block paying the wallet");
        assert_eq!(
            more - coins,
            2_000,
            "every output of the block is the wallet's"
        );
        let r1 = wide_block(&chain, fork, 1, u64::MAX / 2, &|i| payees.of(i), 1);
        chain.submit_block(r1.clone(), None).unwrap();
        let r2 = wide_block(&chain, r1.hash(), 1, u64::MAX / 2 + 1, &|i| payees.of(i), 1);
        let (r, reorg, _) = measure(|| chain.submit_block(r2, None));
        assert!(
            matches!(r, Ok(Accepted::NewTip { reorg_depth: 1, .. })),
            "{r:?}"
        );
        assert_eq!(agree(&chain, &set, "after the reorg"), coins);
        chain.close();
        drop(chain);
        // Restart: open, then watch (what a node serving a wallet does).
        let ((chain, _), reopen, _) = measure(|| {
            let mut c = Chain::open(params.clone(), &path).unwrap();
            let k = c.watch(set.iter().copied()).unwrap();
            (c, k)
        });
        assert_eq!(agree(&chain, &set, "after a restart"), coins);
        let disk = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!(
            "{utxos} UTXOs, {coins} the wallet's (built in {built:.1?}, {:.0} MiB on disk):",
            disk as f64 / 1048576.0
        );
        println!("  restart (Chain::open)              {restart:>10.2?}");
        println!(
            "  wallet balances, store / wallet index {bal_scan:>10.2?} / {bal_idx:>8.2?}  peak +{:.2} / +{:.2} MiB",
            mib(bal_scan_peak),
            mib(bal_idx_peak)
        );
        println!("  spendable coins, store / wallet index {sp_scan:>10.2?} / {sp_idx:>8.2?}");
        println!("  policy coins, store / wallet index {pc_scan:>10.2?} / {pc_idx:>8.2?}");
        println!(
            "  watch {} addresses (index reads)   {watch:>10.2?}  peak +{:.2} MiB, index holds {:.2} MiB",
            set.len(),
            mib(watch_peak),
            mib(index)
        );
        println!(
            "  discovery: snapshot of funded addresses {fund:>8.2?} (peak +{:.1} MiB); 1,000 lookups {lookups:>8.2?}",
            mib(fund_peak)
        );
        println!("  watch 20 addresses no one paid      {fresh:>10.2?}");
        println!(
            "  a block of 2,000 outputs, all the wallet's {connect:>8.2?}; reorg taking it off {reorg:>8.2?}"
        );
        println!("  restart and watch                  {reopen:>10.2?}");
        drop(chain);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
