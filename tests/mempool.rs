//! The mempool's byte budget, and its file: saving, loading with every
//! transaction checked again, and refusing a bad file whole.

use bqpcoin::block::merkle_root;
use bqpcoin::mempool::{DEFERRED_BLOCKS, Deferred, LoadError, Mempool, MempoolError};
use bqpcoin::*;
use std::path::PathBuf;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-mp-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn payee() -> Address {
    KeyPair::from_seed(FAST, b"payee").address()
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, pay: Address) {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum::<u64>()
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
            address: pay,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// A chain with `n` mature coinbases for `w`, and `n` payments from them
/// (one coin each, fee `fee(i)`), not yet in a pool.
fn setup(n: usize, fee: impl Fn(usize) -> u64) -> (Chain, Vec<Transaction>) {
    let w = Wallet::from_seed([1; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..n {
        extend(&mut chain, vec![], w.primary_address());
    }
    for _ in 0..2 {
        extend(&mut chain, vec![], payee());
    }
    let mut coins = w.spendable(&chain).unwrap();
    coins.sort_by_key(|(op, _)| *op);
    let txs = (0..n)
        .map(|i| {
            // One coin per payment: exclude every coin but the i-th.
            let mine = coins[i].0;
            w.pay_excluding(&chain, &|op| *op != mine, payee(), COIN, fee(i))
                .unwrap()
        })
        .collect();
    (chain, txs)
}

#[test]
fn a_saved_pool_loads_back_in_order() {
    let d = dir("roundtrip");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(4, |i| 1_000 + i as u64);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    assert_eq!(pool.save(&path, chain.chain_id()).unwrap(), 4);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600);
    }
    assert!(!d.join("mempool.dat.tmp").exists());
    let mut back = Mempool::new();
    let report = back.load(&path, &mut chain).unwrap();
    assert_eq!((report.accepted, report.rejected), (4, 0));
    let order = |p: &Mempool| {
        p.in_arrival_order()
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>()
    };
    assert_eq!(order(&back), order(&pool));
    assert_eq!(back.bytes(), pool.bytes());
    let _ = std::fs::remove_dir_all(&d);
}

/// Loading checks each transaction as new: one confirmed and one
/// double-spent while the node was down are skipped and counted, the rest
/// come back.
#[test]
fn loading_skips_what_became_invalid_while_down() {
    let d = dir("stale");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(4, |_| 1_000);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    pool.save(&path, chain.chain_id()).unwrap();
    // While "down": txs[0] confirms, and txs[1]'s coin is spent by another
    // payment (a higher fee, the same input).
    let w = Wallet::from_seed([1; 64], FAST);
    let coin = txs[1].inputs[0].prev;
    let rival = w
        .pay_excluding(&chain, &|op| *op != coin, payee(), 2 * COIN, 5_000)
        .unwrap();
    extend(&mut chain, vec![txs[0].clone(), rival], payee());
    let mut back = Mempool::new();
    let report = back.load(&path, &mut chain).unwrap();
    assert_eq!((report.accepted, report.rejected), (2, 2));
    assert!(back.contains(&txs[2].txid()) && back.contains(&txs[3].txid()));
    let _ = std::fs::remove_dir_all(&d);
}

/// A file that isn't this pool's to load is refused whole: nothing added.
#[test]
fn a_bad_file_is_refused_whole() {
    let d = dir("bad");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(2, |_| 1_000);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    pool.save(&path, chain.chain_id()).unwrap();
    let good = std::fs::read(&path).unwrap();
    let check = |bytes: &[u8], chain: &mut Chain| {
        std::fs::write(&path, bytes).unwrap();
        let mut p = Mempool::new();
        let r = p.load(&path, chain);
        assert!(p.is_empty());
        r
    };
    // Another chain's file.
    let mut other = Chain::new(Params::mainnet());
    assert_ne!(other.chain_id(), chain.chain_id());
    assert!(matches!(
        check(&good, &mut other),
        Err(LoadError::WrongChain)
    ));
    // Damaged anywhere: the checksum.
    let mut flipped = good.clone();
    flipped[100] ^= 1;
    assert!(matches!(
        check(&flipped, &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    // Truncated, or not a mempool file, or another version.
    assert!(matches!(
        check(&good[..good.len() - 10], &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    assert!(matches!(
        check(&good[..20], &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    let mut magic = good.clone();
    magic[0] = b'X';
    assert!(matches!(
        check(&magic, &mut chain),
        Err(LoadError::Corrupt("not a mempool file"))
    ));
    let mut version = good.clone();
    version[7] = 2;
    assert!(matches!(
        check(&version, &mut chain),
        Err(LoadError::Corrupt("unknown version"))
    ));
    // Larger than the pool's budget allows: not even read.
    std::fs::write(&path, &good).unwrap();
    let mut small = Mempool::with_max_bytes(1_000);
    assert!(matches!(
        small.load(&path, &mut chain),
        Err(LoadError::TooLarge(_))
    ));
    // A missing file is an I/O error, not a panic.
    let mut p = Mempool::new();
    assert!(matches!(
        p.load(&d.join("none"), &mut chain),
        Err(LoadError::Io(_))
    ));
    let _ = std::fs::remove_dir_all(&d);
}

/// At its byte budget the pool takes a transaction only by evicting
/// lower-rate ones; a lower or equal rate, or a transaction larger than the
/// whole budget, is refused.
#[test]
fn the_budget_evicts_the_lowest_fee_rates() {
    let (mut chain, txs) = setup(4, |i| [2_000, 1_000, 3_000, 2_000][i]);
    let size = txs[0].serialized_size();
    assert!(txs.iter().all(|t| t.serialized_size() == size));
    // Room for two.
    let mut pool = Mempool::with_max_bytes(2 * size + size / 2);
    pool.add(txs[0].clone(), &mut chain).unwrap(); // 2,000
    pool.add(txs[1].clone(), &mut chain).unwrap(); // 1,000
    assert_eq!(pool.bytes(), 2 * size);
    // 3,000 evicts the 1,000.
    pool.add(txs[2].clone(), &mut chain).unwrap();
    assert!(!pool.contains(&txs[1].txid()));
    assert!(pool.contains(&txs[0].txid()) && pool.contains(&txs[2].txid()));
    assert_eq!(pool.bytes(), 2 * size);
    // Another 2,000 beats nothing in the pool.
    assert_eq!(
        pool.add(txs[3].clone(), &mut chain),
        Err(MempoolError::Full)
    );
    assert_eq!(pool.len(), 2);
    // The evicted one's input is free again (no stale spent entry).
    assert!(!pool.spends(&txs[1].inputs[0].prev));
    // Larger than the whole budget.
    let mut tiny = Mempool::with_max_bytes(size - 1);
    assert_eq!(
        tiny.add(txs[0].clone(), &mut chain),
        Err(MempoolError::Full)
    );
    // A block confirming a pooled transaction frees its bytes.
    extend(&mut chain, vec![txs[0].clone()], payee());
    pool.sync_with_chain(&chain).unwrap();
    assert_eq!(pool.bytes(), size);
}

/// Eviction is all or nothing: a transaction that would have to evict a
/// higher-rate entry (here, to clear room for its two inputs) is refused
/// before anything is evicted, even the lower-rate entry it could beat.
#[test]
fn eviction_is_all_or_nothing() {
    let (mut chain, txs) = setup(4, |i| [1_000, 50_000, 0, 0][i]);
    let size = txs[0].serialized_size();
    let mut pool = Mempool::with_max_bytes(2 * size + size / 2);
    pool.add(txs[0].clone(), &mut chain).unwrap(); // low rate
    pool.add(txs[1].clone(), &mut chain).unwrap(); // high rate
    // Two inputs (coins 2 and 3), at a rate between the two.
    let w = Wallet::from_seed([1; 64], FAST);
    let (c0, c1) = (txs[0].inputs[0].prev, txs[1].inputs[0].prev);
    let big = w
        .pay_excluding(
            &chain,
            &|op| *op == c0 || *op == c1,
            payee(),
            60 * COIN,
            30_000,
        )
        .unwrap();
    assert_eq!(big.inputs.len(), 2);
    let rate = |fee: u64, tx: &Transaction| fee as f64 / tx.serialized_size() as f64;
    assert!(
        rate(1_000, &txs[0]) < rate(30_000, &big) && rate(30_000, &big) < rate(50_000, &txs[1])
    );
    assert_eq!(pool.add(big, &mut chain), Err(MempoolError::Full));
    assert!(pool.contains(&txs[0].txid()) && pool.contains(&txs[1].txid()));
    assert_eq!(pool.bytes(), 2 * size);
}

/// An evicted transaction's one-time leaf (an LMS hybrid signature) is
/// freed with it: the same transaction is taken again once there is room,
/// not refused as a conflict with a phantom entry.
#[test]
fn an_evicted_transactions_leaf_is_freed() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = dir("leaf");
    let w =
        Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &d.join("signing-state"))
            .unwrap();
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..2 {
        extend(&mut chain, vec![], w.primary_address());
    }
    for _ in 0..2 {
        extend(&mut chain, vec![], payee());
    }
    let coins = w.spendable(&chain).unwrap();
    let pay = |i: usize, fee| {
        w.pay_excluding(&chain, &|op| *op != coins[i].0, payee(), COIN, fee)
            .unwrap()
    };
    let (low, high) = (pay(0, 1_000), pay(1, 9_000));
    let leaf = low.one_time_nullifiers();
    assert_eq!(leaf.len(), 1, "a one-time signature");
    let size = low.serialized_size();
    let mut pool = Mempool::with_max_bytes(size + size / 2);
    pool.add(low.clone(), &mut chain).unwrap();
    assert!(pool.holds_nullifier(&leaf[0]));
    pool.add(high.clone(), &mut chain).unwrap();
    assert!(!pool.contains(&low.txid()));
    assert!(!pool.holds_nullifier(&leaf[0]), "the evicted leaf is freed");
    // Once the other confirms, the evicted one is taken again.
    extend(&mut chain, vec![high], payee());
    pool.sync_with_chain(&chain).unwrap();
    assert!(pool.is_empty());
    pool.add(low, &mut chain).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// Deferred transactions: refused only for the chain's height, kept and
/// tried at each new tip until they enter, fail otherwise, or expire;
/// bounded in bytes (the oldest go).
#[test]
fn deferred_transactions_enter_when_due_or_expire() {
    let w = Wallet::from_seed([1; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    extend(&mut chain, vec![], w.primary_address()); // height 1
    // Spends the height-1 coinbase: mature only for block 3.
    let tx = w
        .pay_excluding(
            &{
                let mut c = Chain::new(Params::regtest());
                // A view where it is spendable, to build it.
                let b = chain.block(&chain.tip()).unwrap().clone();
                c.submit_block(b, None).unwrap();
                extend(&mut c, vec![], payee());
                c
            },
            &|_| false,
            payee(),
            COIN,
            1_000,
        )
        .unwrap();
    let mut pool = Mempool::new();
    let mut deferred = Deferred::default();
    let e = pool.add(tx.clone(), &mut chain).unwrap_err();
    assert!(
        matches!(
            e,
            MempoolError::Invalid(ChainError::ImmatureCoinbaseSpend(_))
        ),
        "{e:?}"
    );
    assert!(Deferred::is_height_dependent(&e));
    assert!(!Deferred::is_height_dependent(&MempoolError::Full));
    deferred.defer(tx.clone(), chain.height());
    deferred.defer(tx.clone(), chain.height());
    assert_eq!(deferred.len(), 1, "once");
    // Not yet due: kept.
    assert!(deferred.retry(&mut chain, &mut pool).is_empty());
    assert_eq!(deferred.len(), 1);
    // Due at the next tip: it enters.
    extend(&mut chain, vec![], payee());
    assert_eq!(deferred.retry(&mut chain, &mut pool), vec![tx.txid()]);
    assert!(pool.contains(&tx.txid()) && deferred.is_empty());
    // One that never becomes valid (its input never appears) expires.
    let mut ghost = tx.clone();
    ghost.inputs[0].prev.index = 99;
    deferred.defer(ghost, chain.height());
    for _ in 0..DEFERRED_BLOCKS {
        extend(&mut chain, vec![], payee());
        deferred.retry(&mut chain, &mut pool);
    }
    assert!(deferred.is_empty(), "expired");
    // The byte budget: the oldest go first.
    let size = tx.serialized_size();
    let mut small = Deferred::with_max_bytes(2 * size);
    let mut variants = vec![];
    for i in 0..3u32 {
        let mut t = tx.clone();
        t.inputs[0].prev.index = 100 + i;
        variants.push(t.txid());
        small.defer(t, chain.height());
    }
    assert_eq!(small.len(), 2);
    assert!(!small.contains(&variants[0]) && small.contains(&variants[2]));
}

#[test]
fn relay_prices_the_whole_transaction_and_rounds_up() {
    use bqpcoin::mempool::{TRIAL_RELAY_RATE, minimum_fee, virtual_bytes};

    let mut p = Params::mainnet();
    for (bytes, sigs, expected, fee) in [
        (1_224, 1, 8_190, 2_048),
        (2_294, 2, 16_380, 4_095),
        (17_618, 2, 17_618, 4_405),
        (32_942, 2, 32_942, 8_236),
        // No signatures: a claim. (Every policy clause needs one.)
        (101, 0, 101, 26),
    ] {
        assert_eq!(virtual_bytes(bytes, sigs, &p), Some(expected));
        assert_eq!(minimum_fee(TRIAL_RELAY_RATE, expected), fee);
    }
    p.max_block_bytes = miner::TEMPLATE_RESERVE + 10;
    p.max_block_signatures = 3;
    assert_eq!(virtual_bytes(1, 2, &p), Some(7));
    assert_eq!(virtual_bytes(1, 4, &p), None);
    p.max_block_signatures = 0;
    assert_eq!(virtual_bytes(1, 0, &p), Some(1));
    assert_eq!(virtual_bytes(1, 1, &p), None);
    assert_eq!(minimum_fee(0, usize::MAX), 0);
    assert!(minimum_fee(u64::MAX, 1_001) > u64::MAX as u128);
}

#[test]
fn a_relay_floor_saves_verification_and_never_rejects_a_block() {
    use bqpcoin::mempool::{TRIAL_RELAY_RATE, minimum_fee, virtual_bytes};

    let (mut chain, free) = setup(1, |_| 0);
    let tx = &free[0];
    let vbytes = virtual_bytes(tx.serialized_size(), 1, chain.params()).unwrap();
    let required = minimum_fee(TRIAL_RELAY_RATE, vbytes);
    let mut pool = Mempool::with_limits(1 << 20, TRIAL_RELAY_RATE);
    let before = chain.signatures_verified();
    assert_eq!(
        pool.add(tx.clone(), &mut chain),
        Err(MempoolError::BelowRelayFee { paid: 0, required })
    );
    assert_eq!(chain.signatures_verified(), before);
    assert!(pool.is_empty());
    assert!(!pool.spends(&tx.inputs[0].prev));
    let mut permissive = Mempool::with_limits(1 << 20, 0);
    permissive.add(tx.clone(), &mut chain).unwrap();
    let d = dir("floor");
    let path = d.join("mempool.dat");
    permissive.save(&path, chain.chain_id()).unwrap();
    let report = pool.load(&path, &mut chain).unwrap();
    assert_eq!((report.accepted, report.rejected), (0, 1));
    std::fs::remove_dir_all(d).unwrap();
    extend(&mut chain, free, payee());

    let (mut chain, txs) = setup(2, |i| required as u64 - i as u64);
    let before = chain.signatures_verified();
    assert_eq!(
        pool.add(txs[1].clone(), &mut chain),
        Err(MempoolError::BelowRelayFee {
            paid: required as u64 - 1,
            required,
        })
    );
    assert_eq!(chain.signatures_verified(), before);
    pool.add(txs[0].clone(), &mut chain).unwrap();
    assert_eq!(chain.signatures_verified(), before + 1);
    assert_eq!(pool.bytes(), txs[0].serialized_size());
}

#[test]
fn pooled_outputs_do_not_fund_other_candidates() {
    let (mut chain, mut txs) = setup(2, |_| 1_000);
    let mut pool = Mempool::new();
    let txid = pool.add(txs.remove(0), &mut chain).unwrap();
    let mut child = txs.remove(0);
    let prev = OutPoint { txid, index: 0 };
    child.inputs[0].prev = prev;
    assert_eq!(
        pool.add(child, &mut chain),
        Err(MempoolError::Invalid(ChainError::MissingInput(prev)))
    );
    assert_eq!(pool.len(), 1);
}

/// The small payment wins on fee per physical byte. The larger payment
/// wins on fee per virtual byte. Only one can stay in either arrival order.
#[test]
fn eviction_prices_the_signature_slot_but_frees_physical_bytes() {
    use bqpcoin::mempool::{TRIAL_RELAY_RATE, virtual_bytes};

    let d = dir("rates");
    let small =
        Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &d.join("signing-state"))
            .unwrap();
    let large = Wallet::from_seed([2; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    for address in [small.primary_address(), large.primary_address(), payee()] {
        extend(&mut chain, vec![], address);
    }
    let a = small.pay(&chain, payee(), COIN, 3_000).unwrap();
    let b = large.pay(&chain, payee(), COIN, 10_000).unwrap();
    assert_eq!(a.one_time_nullifiers().len(), 1);
    let (x, y) = (a.serialized_size(), b.serialized_size());
    let price = |n| virtual_bytes(n, 1, chain.params()).unwrap();
    assert!(3 * y > 10 * x);
    assert!(3 * price(y) < 10 * price(x));
    for reverse in [false, true] {
        let mut pool = Mempool::with_limits(y, TRIAL_RELAY_RATE);
        if !reverse {
            pool.add(a.clone(), &mut chain).unwrap();
            assert_eq!(pool.bytes(), x);
        }
        pool.add(b.clone(), &mut chain).unwrap();
        assert_eq!(pool.add(a.clone(), &mut chain), Err(MempoolError::Full));
        assert_eq!(pool.bytes(), y);
        assert!(pool.contains(&b.txid()));
        assert!(!pool.holds_nullifier(&a.one_time_nullifiers()[0]));
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// With two payments in a full pool, the one that pays less for each virtual
/// byte goes, though it pays more for each physical one.
#[test]
fn a_full_pool_evicts_the_lowest_virtual_rate_first() {
    let d = dir("order");
    let small = |n: &str| {
        Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &d.join(n)).unwrap()
    };
    let (low, new) = (small("low"), small("new"));
    let large = Wallet::from_seed([2; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    for w in [&low, &new, &large] {
        extend(&mut chain, vec![], w.primary_address());
    }
    extend(&mut chain, vec![], payee());
    let [low, new] =
        [(low, 3_000), (new, 4_000)].map(|(w, fee)| w.pay(&chain, payee(), COIN, fee).unwrap());
    let large = large.pay(&chain, payee(), COIN, 10_000).unwrap();
    let mut pool = Mempool::with_max_bytes(low.serialized_size() + large.serialized_size());
    pool.add(low.clone(), &mut chain).unwrap();
    pool.add(large.clone(), &mut chain).unwrap();
    pool.add(new.clone(), &mut chain).unwrap();
    assert!(!pool.contains(&low.txid()));
    assert!(pool.contains(&large.txid()) && pool.contains(&new.txid()));
    std::fs::remove_dir_all(d).unwrap();
}

/// Of two payments that pay the same rate, the one with the lower ID goes,
/// whichever came first.
#[test]
fn equal_rates_are_evicted_in_a_fixed_order() {
    let (mut chain, txs) = setup(3, |i| [1_000, 1_000, 2_000][i]);
    let first = txs[0].txid().min(txs[1].txid());
    for [a, b] in [[0, 1], [1, 0]] {
        let mut pool = Mempool::with_max_bytes(2 * txs[0].serialized_size());
        for i in [a, b, 2] {
            pool.add(txs[i].clone(), &mut chain).unwrap();
        }
        assert_eq!(pool.len(), 2);
        assert!(!pool.contains(&first) && pool.contains(&txs[2].txid()));
    }
}

/// A payment that had to wait for the chain is held to the fee when it is
/// due, like any other, and isn't kept once refused.
#[test]
fn a_deferred_payment_meets_the_relay_fee_when_it_is_due() {
    use bqpcoin::mempool::TRIAL_RELAY_RATE;

    let (ready, txs) = setup(2, |i| [0, 10_000][i]);
    // The same chain, before the coins the two spend have matured.
    let mut chain = Chain::new(Params::regtest());
    let mut pool = Mempool::with_limits(1 << 20, TRIAL_RELAY_RATE);
    let mut deferred = Deferred::default();
    for tx in &txs {
        let e = pool.add(tx.clone(), &mut chain).unwrap_err();
        assert!(Deferred::is_height_dependent(&e), "{e:?}");
        deferred.defer(tx.clone(), 0);
    }
    for height in 1..=ready.height() {
        let block = ready.block_at(height).unwrap().clone();
        chain.submit_block(block, None).unwrap();
    }
    assert_eq!(deferred.retry(&mut chain, &mut pool), vec![txs[1].txid()]);
    assert_eq!((pool.len(), deferred.len()), (1, 0));
}
