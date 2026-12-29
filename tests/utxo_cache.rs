//! The UTXO set lives in the store, read through a bounded cache: whatever
//! the cache's budget, the chain ends in the same state through payments, a
//! reorg and a restart; a restart loads no outputs; a store that fails to
//! read during a block makes a storage error, never an invalid block; and
//! the cache stays within budget as transactions are checked.

use bqpcoin::block::merkle_root;
use bqpcoin::mempool::Mempool;
use bqpcoin::store::{Batch, DiskStore, Snapshot, Store, StoreError, Undo};
use bqpcoin::wallet::WalletError;
use bqpcoin::*;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const T0: u64 = 1_764_892_800;

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "bqpcoin-{name}-{}-{}",
            std::process::id(),
            u64::from_le_bytes(rnd)
        ));
        TempDb(dir.join("chain.redb"))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn caps(utxos: usize) -> CacheCaps {
    CacheCaps {
        utxos,
        ..CacheCaps::DEFAULT
    }
}

fn open(db: &TempDb, cap: usize) -> Chain {
    let mut c = Chain::open(Params::regtest(), &db.0).unwrap();
    c.set_cache_caps(caps(cap));
    c
}

fn block_on(
    chain: &Chain,
    prev: Hash512,
    txs: Vec<Transaction>,
    reward: Address,
    tag: u64,
) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height),
            address: reward,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64 + tag,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

/// Submit a block on the tip; the cache is within budget afterwards.
fn extend(chain: &mut Chain, txs: Vec<Transaction>, reward: Address, cap: usize) -> Block {
    let b = block_on(chain, chain.tip(), txs, reward, 0);
    assert!(matches!(
        chain.submit_block(b.clone(), None),
        Ok(Accepted::NewTip { .. })
    ));
    assert!(chain.utxo_cache_len() <= cap, "the cache is over budget");
    b
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

/// What must not depend on the cache.
type State = (u32, Hash512, Hash512, usize, u64, u64);

fn state(c: &Chain, alice: &Wallet, bob: &Wallet) -> State {
    (
        c.height(),
        c.tip(),
        c.utxo_digest(),
        c.utxo_count(),
        alice.balance(c).unwrap(),
        bob.balance(c).unwrap(),
    )
}

/// Payments, a reorg that undoes them, a restart and a payment after it,
/// with the cache's budget at `cap`: the states at each step.
fn run(cap: usize) -> (Vec<State>, u64) {
    let db = TempDb::new("utxo-cache");
    let (alice, bob) = (wallet(1), wallet(2));
    let (a, b) = (alice.primary_address(), bob.primary_address());
    let mut states = vec![];
    let mut reads = 0;
    let fork = {
        let mut c = open(&db, cap);
        for _ in 0..4 {
            extend(&mut c, vec![], a, cap);
        }
        let fork = c.tip();
        let pay = alice.pay(&c, b, 20 * COIN, 1_000).unwrap();
        // Read once (and cached, where the budget allows) before it's spent.
        assert!(c.utxo(&pay.inputs[0].prev).is_some());
        extend(&mut c, vec![pay.clone()], a, cap);
        assert!(
            c.utxo(&pay.inputs[0].prev).is_none(),
            "a spent output is gone, cached or not"
        );
        let back = bob.pay(&c, a, 5 * COIN, 1_000).unwrap();
        let more = alice.pay(&c, b, 3 * COIN, 1_000).unwrap();
        extend(&mut c, vec![back, more], a, cap);
        states.push(state(&c, &alice, &bob));
        reads += c.utxo_reads();
        fork
    };
    let mut c = open(&db, cap);
    assert_eq!(c.utxo_cache_len(), 0, "a restart loads no outputs");
    states.push(state(&c, &alice, &bob));
    // A rival branch from the fork, one longer, takes both payments off.
    let mut prev = fork;
    for tag in 0..3 {
        let blk = block_on(&c, prev, vec![], b, 9 + tag);
        prev = blk.hash();
        let _ = c.submit_block(blk, None).unwrap();
        assert!(c.utxo_cache_len() <= cap);
    }
    assert_eq!(c.tip(), prev, "the rival overtook");
    states.push(state(&c, &alice, &bob));
    let pay = alice.pay(&c, b, 7 * COIN, 1_000).unwrap();
    extend(&mut c, vec![pay], a, cap);
    states.push(state(&c, &alice, &bob));
    reads += c.utxo_reads();
    (states, reads)
}

#[test]
fn the_chain_is_the_same_whatever_the_cache() {
    let (reference, _) = run(CacheCaps::DEFAULT.utxos);
    for cap in [0, 3] {
        let (states, reads) = run(cap);
        assert_eq!(states, reference, "cache budget {cap}");
        assert!(reads > 0, "budget {cap}: outputs were read from the store");
    }
}

/// Point reads of unspent outputs fail while `fail` is set, and reads of
/// the address index while `fail_index` is.
struct FailingReads {
    inner: DiskStore,
    fail: Arc<AtomicBool>,
    fail_index: Arc<AtomicBool>,
}

impl Store for FailingReads {
    fn load(&mut self, id: &Hash512) -> Result<Option<Snapshot>, StoreError> {
        self.inner.load(id)
    }
    fn block(&self, h: &Hash512) -> Result<Option<Block>, StoreError> {
        self.inner.block(h)
    }
    fn undo(&self, h: &Hash512) -> Result<Option<Undo>, StoreError> {
        self.inner.undo(h)
    }
    fn utxo(&self, op: &OutPoint) -> Result<Option<bqpcoin::chain::UtxoEntry>, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError("injected read failure".into()));
        }
        self.inner.utxo(op)
    }
    fn for_each_utxo(
        &self,
        f: &mut dyn FnMut(&OutPoint, &bqpcoin::chain::UtxoEntry),
    ) -> Result<(), StoreError> {
        self.inner.for_each_utxo(f)
    }
    fn utxos_by_fingerprint(
        &self,
        fp: u64,
    ) -> Result<Vec<(OutPoint, bqpcoin::chain::UtxoEntry)>, StoreError> {
        if self.fail_index.load(Ordering::SeqCst) {
            return Err(StoreError("injected index read failure".into()));
        }
        self.inner.utxos_by_fingerprint(fp)
    }
    fn commit(&mut self, b: Batch) -> Result<(), StoreError> {
        self.inner.commit(b)
    }
}

/// A block spending outputs the store fails to read is a storage error:
/// the chain stops, and the block isn't marked invalid (taking the failed
/// read for a missing input would, for good). After a restart on a working
/// store, the same block is accepted.
#[test]
fn a_failed_read_is_a_storage_error_not_an_invalid_block() {
    let db = TempDb::new("failing-reads");
    let (alice, bob) = (wallet(1), wallet(2));
    let a = alice.primary_address();
    let fail = Arc::new(AtomicBool::new(false));
    let blk = {
        let store: Box<dyn Store> = Box::new(FailingReads {
            inner: DiskStore::open(&db.0).unwrap(),
            fail: fail.clone(),
            fail_index: Arc::new(AtomicBool::new(false)),
        });
        let mut c = Chain::with_store(Params::regtest(), store).unwrap();
        // Nothing cached: every input is read from the store.
        c.set_cache_caps(caps(0));
        for _ in 0..4 {
            extend(&mut c, vec![], a, 0);
        }
        let pay = alice
            .pay(&c, bob.primary_address(), 20 * COIN, 1_000)
            .unwrap();
        let blk = block_on(&c, c.tip(), vec![pay], a, 0);
        fail.store(true, Ordering::SeqCst);
        let r = c.submit_block(blk.clone(), None);
        assert!(matches!(r, Err(ChainError::Storage(_))), "{r:?}");
        blk
    };
    let mut c = open(&db, 0);
    assert_eq!(c.height(), 4);
    assert!(
        matches!(c.submit_block(blk, None), Ok(Accepted::NewTip { .. })),
        "the block was taken for invalid"
    );
    assert_eq!(bob.balance(&c).unwrap(), 20 * COIN);
}

/// Checking transactions reads their inputs into the cache, and the cache
/// stays within its budget, refused transactions included: each of these
/// spends an output of Alice's but pays out more than it holds.
#[test]
fn checking_transactions_keeps_the_cache_within_budget() {
    let db = TempDb::new("cache-budget");
    let alice = wallet(1);
    let a = alice.primary_address();
    let mut c = open(&db, 2);
    for _ in 0..8 {
        extend(&mut c, vec![], a, 2);
    }
    let coins = alice.spendable(&c).unwrap();
    assert!(coins.len() >= 5);
    let pk = alice.public_key(&a).unwrap().clone();
    let mut refused = 0;
    for (op, out) in coins {
        let tx = Transaction {
            version: 1,
            claim: None,
            inputs: vec![TxIn {
                prev: op,
                witness: Witness::Key {
                    public_key: pk.clone(),
                    signature: vec![],
                },
            }],
            outputs: vec![TxOut {
                value: out.value + 1,
                address: a,
            }],
            lock_time: 0,
        };
        if c.check_transaction(&tx).is_err() {
            refused += 1;
        }
        assert!(c.utxo_cache_len() <= 2, "the cache is over budget");
    }
    assert!(refused >= 5);
    // The set itself is untouched.
    let watched: HashSet<Address> = [a].into_iter().collect();
    assert_eq!(c.utxos_for(&watched).unwrap().len(), 8);
}

/// A chain on a store whose reads fail on demand, with no UTXO cache.
fn failing_chain(db: &TempDb) -> (Chain, Arc<AtomicBool>, Arc<AtomicBool>) {
    let (fail, fail_index) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let store: Box<dyn Store> = Box::new(FailingReads {
        inner: DiskStore::open(&db.0).unwrap(),
        fail: fail.clone(),
        fail_index: fail_index.clone(),
    });
    let mut c = Chain::with_store(Params::regtest(), store).unwrap();
    c.set_cache_caps(caps(0));
    (c, fail, fail_index)
}

/// Key `i` of `seed`'s address, as the wallet derives it.
fn key_address(seed: [u8; 64], i: u64) -> Address {
    let mut s = seed.to_vec();
    s.extend_from_slice(&i.to_le_bytes());
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, &s).address()
}

/// Keys 19 and 25 are funded. If the address index can't be read,
/// discovery fails rather than take the failure for "unfunded" (which
/// would stop at 20 keys and never reach 25), and so does an unwatched
/// balance; once reads work, the same restore finds both.
#[test]
fn a_failed_index_read_fails_discovery_rather_than_shorten_it() {
    let db = TempDb::new("failing-index");
    let (mut c, _, fail_index) = failing_chain(&db);
    let seed = [11u8; 64];
    extend(&mut c, vec![], key_address(seed, 19), 0);
    extend(&mut c, vec![], key_address(seed, 25), 0);
    fail_index.store(true, Ordering::SeqCst);
    let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
    let r = w.discover_coherent(&mut |t, a| c.discovery_view(t, a), 20, 0);
    assert!(matches!(r, Err(WalletError::ChainRead(_))), "{r:?}");
    assert!(w.balance(&c).is_err(), "a partial balance");
    fail_index.store(false, Ordering::SeqCst);
    let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
    let n = w
        .discover_coherent(&mut |t, a| c.discovery_view(t, a), 20, 0)
        .unwrap();
    assert_eq!(n, 46);
    assert_eq!(w.public().next_index, 26);
    assert_eq!(w.balance(&c).unwrap(), 2 * Params::regtest().subsidy(1));
}

/// A pooled payment whose input fails to read while the pool is reconciled
/// with a new tip stays in the pool (the failure is reported, nothing is
/// removed), and confirms once reads work.
#[test]
fn a_failed_read_while_reconciling_keeps_pooled_payments() {
    let db = TempDb::new("failing-sync");
    let (mut c, fail, _) = failing_chain(&db);
    let (alice, bob) = (wallet(1), wallet(2));
    let a = alice.primary_address();
    for _ in 0..4 {
        extend(&mut c, vec![], a, 0);
    }
    let pay = alice
        .pay(&c, bob.primary_address(), 20 * COIN, 1_000)
        .unwrap();
    let mut pool = Mempool::new();
    let id = pool.add(pay, &mut c).unwrap();
    extend(&mut c, vec![], a, 0);
    fail.store(true, Ordering::SeqCst);
    assert!(pool.sync_with_chain(&c).is_err());
    assert!(
        pool.contains(&id),
        "a valid payment removed on a failed read"
    );
    fail.store(false, Ordering::SeqCst);
    assert!(pool.sync_with_chain(&c).unwrap().is_empty());
    assert!(pool.contains(&id));
    let txs = pool.in_arrival_order().into_iter().cloned().collect();
    extend(&mut c, txs, a, 0);
    assert_eq!(bob.balance(&c).unwrap(), 20 * COIN);
}

/// A coinbase paying `n` outputs to `to`.
fn wide(chain: &Chain, n: u64, to: Address) -> Block {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let each = chain.params().subsidy(height) / n;
    let cb = Transaction::coinbase(
        height,
        (0..n)
            .map(|_| TxOut {
                value: each,
                address: to,
            })
            .collect(),
    );
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time: T0 + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

/// The cache's memory, not just its entries, stays near its budget: after
/// a lower budget is set over a full cache, and after checking a
/// transaction with 300 inputs (read for the check, then dropped).
#[test]
fn the_caches_memory_follows_its_budget() {
    let db = TempDb::new("cache-memory");
    let alice = wallet(1);
    let a = alice.primary_address();
    let mut c = open(&db, CacheCaps::DEFAULT.utxos);
    let blk = wide(&c, 2_000, a);
    let coins: Vec<OutPoint> = (0..300)
        .map(|i| OutPoint {
            txid: blk.txs[0].txid(),
            index: i,
        })
        .collect();
    assert!(matches!(
        c.submit_block(blk, None),
        Ok(Accepted::NewTip { .. })
    ));
    assert!(
        c.utxo_cache_capacity() >= 2_000,
        "the block's outputs are cached"
    );
    c.set_cache_caps(caps(5));
    assert!(
        c.utxo_cache_capacity() <= 128,
        "{} slots kept for a budget of 5",
        c.utxo_cache_capacity()
    );
    for _ in 0..3 {
        extend(&mut c, vec![], a, 5);
    }
    let pk = alice.public_key(&a).unwrap().clone();
    let tx = Transaction {
        version: 1,
        claim: None,
        inputs: coins
            .iter()
            .map(|op| TxIn {
                prev: *op,
                witness: Witness::Key {
                    public_key: pk.clone(),
                    signature: vec![],
                },
            })
            .collect(),
        outputs: vec![TxOut {
            value: 1,
            address: a,
        }],
        lock_time: 0,
    };
    assert!(c.check_transaction(&tx).is_err(), "unsigned");
    assert!(
        c.utxo_cache_capacity() <= 128,
        "{} slots kept after checking 300 inputs",
        c.utxo_cache_capacity()
    );
    c.set_cache_caps(caps(0));
    assert!(c.utxo_cache_capacity() <= 64);
}

/// Mine a template.
fn mined(chain: &Chain, mut b: Block) -> Block {
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn next_time(chain: &Chain) -> u64 {
    T0 + 600 * (chain.height() as u64 + 1)
}

/// Payments A and B are pooled; a block confirms A, and reads fail while
/// the pool is reconciled with it. The pool keeps both (a failed read
/// removes nothing) and stays unreconciled, so the miner's template holds
/// the coinbase alone, never A again. Once reads work, the next template
/// reconciles first: A is gone, B is in, and the block is valid.
#[test]
fn no_template_from_an_unreconciled_pool() {
    use bqpcoin::net::node::{State, block_template};
    let db = TempDb::new("unreconciled");
    let (mut c, fail, _) = failing_chain(&db);
    let (alice, carol) = (wallet(1), wallet(3));
    let (a, cl) = (alice.primary_address(), carol.primary_address());
    let to = wallet(2).primary_address();
    for r in [a, cl, a, cl, a] {
        extend(&mut c, vec![], r, 0);
    }
    let pay_a = alice.pay(&c, to, 20 * COIN, 1_000).unwrap();
    let pay_b = carol.pay(&c, to, 10 * COIN, 1_000).unwrap();
    let mut st = State::new(c, Mempool::new());
    let id_a = st.mempool.add(pay_a.clone(), &mut st.chain).unwrap();
    let id_b = st.mempool.add(pay_b, &mut st.chain).unwrap();
    let choice = st.template_snapshot().0.unwrap().choose();
    assert_eq!(choice.picked.len(), 2);
    let blk = block_on(&st.chain, st.chain.tip(), vec![pay_a], a, 0);
    assert!(matches!(
        st.chain.submit_block(blk, None),
        Ok(Accepted::NewTip { .. })
    ));
    fail.store(true, Ordering::SeqCst);
    st.on_new_tip();
    assert!(st.unreconciled);
    assert!(st.mempool.contains(&id_a) && st.mempool.contains(&id_b));
    let time = next_time(&st.chain);
    let (tpl, _) = block_template(&mut st, a, time);
    assert_eq!(tpl.txs.len(), 1, "a template from an unreconciled pool");
    let left = st.take_remaining(&choice).0.into_block(a, time);
    assert_eq!(left.txs.len(), 1, "what is left of a choice from before");
    fail.store(false, Ordering::SeqCst);
    let (tpl, _) = block_template(&mut st, a, time);
    assert!(!st.unreconciled);
    assert!(!st.mempool.contains(&id_a) && st.mempool.contains(&id_b));
    let ids: Vec<Hash512> = tpl.txs.iter().map(|t| t.txid()).collect();
    assert_eq!(ids[1..], [id_b], "B in, A out");
    let blk = mined(&st.chain, tpl);
    assert!(matches!(
        st.chain.submit_block(blk, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// A reorg takes payment P off the chain, and reads fail while the pool is
/// reconciled: P is kept, not lost, and goes back in the pool once the
/// pool reconciles (here, on the next template).
#[test]
fn a_reorgs_transactions_wait_for_reconciliation() {
    use bqpcoin::net::node::{State, block_template};
    let db = TempDb::new("reorg-unreconciled");
    let (mut c, fail, _) = failing_chain(&db);
    let alice = wallet(1);
    let a = alice.primary_address();
    let b = wallet(2).primary_address();
    for _ in 0..4 {
        extend(&mut c, vec![], a, 0);
    }
    let fork = c.tip();
    let pay = alice.pay(&c, b, 20 * COIN, 1_000).unwrap();
    let id = pay.txid();
    extend(&mut c, vec![pay], a, 0);
    let mut st = State::new(c, Mempool::new());
    // A rival branch from the fork, one longer, without the payment.
    let mut prev = fork;
    for tag in 0..2 {
        let blk = block_on(&st.chain, prev, vec![], b, 5 + tag);
        prev = blk.hash();
        let _ = st.chain.submit_block(blk, None).unwrap();
    }
    assert_eq!(st.chain.tip(), prev, "the rival overtook");
    fail.store(true, Ordering::SeqCst);
    st.on_new_tip();
    assert!(st.unreconciled && !st.mempool.contains(&id));
    fail.store(false, Ordering::SeqCst);
    let time = next_time(&st.chain);
    let (tpl, _) = block_template(&mut st, a, time);
    assert!(st.mempool.contains(&id), "the reorg's payment was lost");
    assert!(tpl.txs.iter().any(|t| t.txid() == id));
}

/// A read that fails while a loose transaction is checked is reported as a
/// storage error, and the chain goes on: only a failure while connecting a
/// block (or committing) stops it.
#[test]
fn a_failed_read_checking_a_transaction_doesnt_stop_the_chain() {
    let db = TempDb::new("failing-check");
    let (mut c, fail, _) = failing_chain(&db);
    let alice = wallet(1);
    let a = alice.primary_address();
    for _ in 0..4 {
        extend(&mut c, vec![], a, 0);
    }
    let pay = alice
        .pay(&c, wallet(2).primary_address(), COIN, 1_000)
        .unwrap();
    fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        c.check_transaction(&pay),
        Err(ChainError::Storage(_))
    ));
    fail.store(false, Ordering::SeqCst);
    assert!(c.check_transaction(&pay).is_ok(), "the chain stopped");
    extend(&mut c, vec![pay], a, 0);
}

/// The template's fees are the ones the pool validated at admission: with
/// the pool reconciled, a read that fails while the template is built can't
/// leave a payment's fee out of the coinbase.
#[test]
fn template_fees_need_no_reads() {
    use bqpcoin::net::node::{State, block_template};
    let db = TempDb::new("template-fees");
    let (mut c, fail, _) = failing_chain(&db);
    let alice = wallet(1);
    let a = alice.primary_address();
    for _ in 0..4 {
        extend(&mut c, vec![], a, 0);
    }
    let pay = alice
        .pay(&c, wallet(2).primary_address(), COIN, 1_000)
        .unwrap();
    let mut st = State::new(c, Mempool::new());
    let id = st.mempool.add(pay, &mut st.chain).unwrap();
    assert!(!st.unreconciled);
    fail.store(true, Ordering::SeqCst);
    let time = next_time(&st.chain);
    let (tpl, _) = block_template(&mut st, a, time);
    assert_eq!(tpl.txs[1].txid(), id);
    let height = st.chain.height() + 1;
    assert_eq!(
        tpl.txs[0].outputs[0].value,
        st.chain.params().subsidy(height) + 1_000,
        "the payment's fee left out of the reward"
    );
}

/// While an unrelated pooled payment's input can't be read, the pool can't
/// reconcile, and two reorganisations take payments P1 then P2 off the
/// chain. What the node holds for the pool stays within the chain's reorg
/// recovery budget (here one payment's size: P1 is kept, P2 dropped), and
/// P1 goes back in the pool once reads work.
#[test]
fn reorged_payments_held_stay_within_budget() {
    use bqpcoin::net::node::{State, block_template};
    let db = TempDb::new("reorg-budget");
    let (mut c, fail, _) = failing_chain(&db);
    let (alice, carol, dave) = (wallet(1), wallet(3), wallet(4));
    let (a, cl, d) = (
        alice.primary_address(),
        carol.primary_address(),
        dave.primary_address(),
    );
    let to = wallet(2).primary_address();
    for r in [a, cl, d, a, a] {
        extend(&mut c, vec![], r, 0);
    }
    let unrelated = carol.pay(&c, to, COIN, 1_000).unwrap();
    let p1 = alice.pay(&c, to, 2 * COIN, 1_000).unwrap();
    let p2 = dave.pay(&c, to, 3 * COIN, 1_000).unwrap();
    let budget = p1.to_bytes().len().max(p2.to_bytes().len());
    c.set_reorg_recovery_bytes(budget);
    let fork = c.tip();
    extend(&mut c, vec![p1.clone()], a, 0);
    let mut st = State::new(c, Mempool::new());
    st.mempool.add(unrelated, &mut st.chain).unwrap();
    let mut tag = 20;
    let mut rival = |st: &mut State, from: Hash512, n: usize| {
        let mut prev = from;
        for _ in 0..n {
            let blk = block_on(&st.chain, prev, vec![], to, tag);
            tag += 1;
            prev = blk.hash();
            let _ = st.chain.submit_block(blk, None).unwrap();
        }
        assert_eq!(st.chain.tip(), prev, "the rival overtook");
    };
    let new_tip_failing = |st: &mut State| {
        fail.store(true, Ordering::SeqCst);
        st.on_new_tip();
        fail.store(false, Ordering::SeqCst);
        assert!(st.unreconciled);
    };
    // Reorg 1 takes P1 off; the pool can't reconcile.
    rival(&mut st, fork, 2);
    new_tip_failing(&mut st);
    assert_eq!(st.reorged_back_bytes(), p1.to_bytes().len());
    // P2 confirms on the new branch, then reorg 2 takes it off too.
    let fork2 = st.chain.tip();
    let blk = block_on(&st.chain, fork2, vec![p2.clone()], to, 40);
    assert!(matches!(
        st.chain.submit_block(blk, None),
        Ok(Accepted::NewTip { .. })
    ));
    new_tip_failing(&mut st);
    rival(&mut st, fork2, 2);
    new_tip_failing(&mut st);
    assert!(
        st.reorged_back_bytes() <= budget,
        "{} bytes held for a budget of {budget}",
        st.reorged_back_bytes()
    );
    // Reads work again: the next template reconciles, and P1 is back.
    let time = next_time(&st.chain);
    let (tpl, _) = block_template(&mut st, a, time);
    assert!(!st.unreconciled);
    assert!(st.mempool.contains(&p1.txid()));
    assert!(tpl.txs.iter().any(|t| t.txid() == p1.txid()));
}
