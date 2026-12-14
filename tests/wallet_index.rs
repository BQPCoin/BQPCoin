//! The chain's wallet index (`Chain::watch`, `Chain::utxos_for`): after
//! every change to the UTXO set (blocks, payments, a spend inside its own
//! block, a reorg's undo, a restart) it gives exactly what a pass over the
//! whole set gives, and watched queries never make that pass.

use bqpcoin::block::merkle_root;
use bqpcoin::*;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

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

fn open(db: &TempDb) -> Chain {
    Chain::open(Params::regtest(), &db.0).unwrap()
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

fn extend(chain: &mut Chain, txs: Vec<Transaction>, reward: Address) -> Block {
    let b = block_on(chain, chain.tip(), txs, reward, 0);
    assert!(matches!(
        chain.submit_block(b.clone(), None),
        Ok(Accepted::NewTip { .. })
    ));
    b
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

type Coins = BTreeSet<(OutPoint, u64, u32, bool)>;

fn coins<'a>(it: impl Iterator<Item = (&'a OutPoint, &'a bqpcoin::chain::UtxoEntry)>) -> Coins {
    it.map(|(op, u)| (*op, u.output.value, u.height, u.coinbase))
        .collect()
}

/// The index and a full pass agree for every watched address, one by one
/// and together, and reading the index made no full pass.
fn agree(c: &Chain, watched: &[Address], what: &str) {
    let before = c.full_scans();
    let all: HashSet<Address> = watched.iter().copied().collect();
    for a in watched.iter().map(|a| HashSet::from([*a])).chain([all]) {
        assert_eq!(
            coins(c.utxos_for(&a)),
            coins(c.utxos_for_by_scan(&a)),
            "{what}"
        );
    }
    assert_eq!(c.full_scans(), before, "{what}: the index made a full pass");
}

#[test]
fn the_index_follows_payments_reorgs_and_restarts() {
    let db = TempDb::new("wallet-index");
    let (alice, bob, carol) = (wallet(1), wallet(2), wallet(3));
    let (a, b, cl) = (
        alice.primary_address(),
        bob.primary_address(),
        carol.primary_address(),
    );
    let (fork, after) = {
        let mut c = open(&db);
        // Alice is watched before she has anything, Bob only once he has.
        assert_eq!(c.watch([a]), 1);
        assert_eq!(c.watch([a]), 0, "already watched");
        for _ in 0..3 {
            extend(&mut c, vec![], a);
        }
        let fork = c.tip();
        let pay = alice.pay(&c, b, 20 * COIN, 0).unwrap();
        extend(&mut c, vec![pay.clone()], cl);
        assert_eq!(c.watch([b]), 1);
        agree(&c, &[a, b], "after a payment");
        assert_eq!(bob.balance(&c), 20 * COIN);
        // Alice pays Bob, and Bob spends that output in the same block: an
        // output added and removed inside one block.
        let mut seed = [2u8; 64].to_vec();
        seed.extend_from_slice(&0u64.to_le_bytes());
        let bob_key = KeyPair::from_seed(SigScheme::SlhDsaShake128f, &seed);
        assert_eq!(bob_key.address(), b);
        let tx1 = alice.pay(&c, b, 10 * COIN, 0).unwrap();
        let change = OutPoint {
            txid: tx1.txid(),
            index: 0,
        };
        let mut tx2 = Transaction {
            version: 1,
            claim: None,
            inputs: vec![TxIn {
                prev: change,
                witness: Witness::Key {
                    public_key: bob_key.public_key().clone(),
                    signature: vec![],
                },
            }],
            outputs: vec![TxOut {
                value: 10 * COIN,
                address: b,
            }],
            lock_time: 0,
        };
        *tx2.inputs[0].witness.signature_mut().unwrap() =
            bob_key.sign(tx2.sighash(c.chain_id(), 0, &tx1.outputs[0]).as_bytes());
        extend(&mut c, vec![tx1, tx2], a);
        assert!(c.utxo(&change).is_none(), "spent in its own block");
        agree(&c, &[a, b], "after a spend inside its block");
        assert_eq!(bob.balance(&c), 30 * COIN);
        (fork, (c.height(), c.tip()))
    };

    // A restart: the index starts empty and is rebuilt by watching.
    let mut c = open(&db);
    assert_eq!((c.height(), c.tip()), after);
    assert_eq!(c.watched_count(), 0);
    let scans = c.full_scans();
    assert_eq!(bob.balance(&c), 30 * COIN, "right before watching");
    assert_eq!(
        c.full_scans(),
        scans + 1,
        "an unwatched query passes over the set"
    );
    assert_eq!(c.watch([a, b]), 2);
    agree(&c, &[a, b], "after a restart");

    // A reorg from the fork undoes both payments' blocks.
    let mut prev = fork;
    for tag in 0..3 {
        let blk = block_on(&c, prev, vec![], cl, 7 + tag);
        prev = blk.hash();
        let _ = c.submit_block(blk, None).unwrap();
    }
    assert_eq!(c.tip(), prev, "the fork overtook");
    agree(&c, &[a, b], "after a reorg");
    assert_eq!(bob.balance(&c), 0);
    assert_eq!(alice.balance(&c), 3 * Params::regtest().subsidy(1));

    // Watching Carol after all this finds what a pass finds.
    assert_eq!(c.watch([cl]), 1);
    agree(&c, &[a, b, cl], "watched after the reorg");
}

#[test]
fn a_query_with_any_unwatched_address_passes_over_the_set() {
    let mut c = Chain::new(Params::regtest());
    let (a, b) = (wallet(1).primary_address(), wallet(2).primary_address());
    for _ in 0..2 {
        extend(&mut c, vec![], a);
    }
    extend(&mut c, vec![], b);
    c.watch([a]);
    let both = HashSet::from([a, b]);
    assert_eq!(coins(c.utxos_for(&both)).len(), 3);
    assert_eq!(c.full_scans(), 1, "b isn't watched");
    assert_eq!(coins(c.utxos_for(&HashSet::from([a]))).len(), 2);
    assert_eq!(c.full_scans(), 1, "a is");
}

/// `may_be_funded` follows the set: true for every address holding an
/// output, false once its last output is spent (no address here shares
/// another's first 8 bytes).
fn funded_agrees(c: &Chain, addrs: &[Address], what: &str) {
    for a in addrs {
        let held = c.utxos_for_by_scan(&HashSet::from([*a])).next().is_some();
        assert_eq!(c.may_be_funded(a), held, "{what}");
    }
}

#[test]
fn may_be_funded_follows_payments_reorgs_and_restarts() {
    let db = TempDb::new("may-be-funded");
    let (alice, bob) = (wallet(1), wallet(2));
    let (a, b) = (alice.primary_address(), bob.primary_address());
    let never = wallet(9).primary_address();
    let fork = {
        let mut c = open(&db);
        funded_agrees(&c, &[a, b, never], "fresh");
        for _ in 0..3 {
            extend(&mut c, vec![], a);
        }
        let fork = c.tip();
        funded_agrees(&c, &[a, b, never], "after coinbases");
        // Bob is paid, then pays everything back: funded, then not.
        let pay = alice.pay(&c, b, 20 * COIN, 0).unwrap();
        extend(&mut c, vec![pay], a);
        funded_agrees(&c, &[a, b, never], "after a payment");
        let back = bob.pay(&c, a, 20 * COIN, 0).unwrap();
        extend(&mut c, vec![back], a);
        assert!(!c.may_be_funded(&b), "Bob spent his only output");
        funded_agrees(&c, &[a, b, never], "after paying back");
        fork
    };
    let mut c = open(&db);
    funded_agrees(&c, &[a, b, never], "after a restart");
    // A rival branch with Bob's coinbases takes over.
    let mut prev = fork;
    for tag in 0..3 {
        let blk = block_on(&c, prev, vec![], b, 7 + tag);
        prev = blk.hash();
        let _ = c.submit_block(blk, None).unwrap();
    }
    assert_eq!(c.tip(), prev);
    funded_agrees(&c, &[a, b, never], "after a reorg");
    assert!(c.may_be_funded(&b));
}

#[test]
fn watching_addresses_no_one_paid_needs_no_pass() {
    let mut c = Chain::new(Params::regtest());
    let (a, b, cl) = (
        wallet(1).primary_address(),
        wallet(2).primary_address(),
        wallet(3).primary_address(),
    );
    extend(&mut c, vec![], a);
    assert_eq!(c.watch([b, cl]), 2);
    assert_eq!(c.watch_passes(), 0, "neither was paid");
    // Paid after watching: the index follows without a pass.
    extend(&mut c, vec![], b);
    agree(&c, &[b, cl], "paid after watching");
    assert_eq!(c.watch([a]), 1);
    assert_eq!(c.watch_passes(), 1, "a was paid: one pass");
    agree(&c, &[a, b, cl], "all watched");
}

/// Key `i` of `seed`'s address, as the wallet derives it.
fn key_address(seed: [u8; 64], i: u64) -> Address {
    let mut s = seed.to_vec();
    s.extend_from_slice(&i.to_le_bytes());
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, &s).address()
}

/// Discovery decides its gap against one view of the chain at a time. Keys
/// 19 and 25 are funded; then a block moves key 19's funds to key 10, key
/// 25 untouched. Whenever that block arrives (before the first view, after
/// it, after the second, or never), a restore finds key 25: 46 keys, as
/// from either chain held still. (Deciding key by key against a changing
/// chain could see 10 empty before the block and 19 empty after it, and
/// stop at 20 keys.)
#[test]
fn discovery_decides_each_gap_against_one_view() {
    let seed = [5u8; 64];
    let addr: Vec<Address> = (0..60).map(|i| key_address(seed, i)).collect();
    let old: HashSet<Address> = HashSet::from([addr[19], addr[25]]);
    let new: HashSet<Address> = HashSet::from([addr[10], addr[25]]);
    for switch_after in [0, 1, 2, 3, usize::MAX] {
        let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
        let mut views = 0;
        let n = w
            .discover_coherent(
                &mut |addrs: &[Address]| {
                    views += 1;
                    let funded = if views <= switch_after { &old } else { &new };
                    addrs
                        .iter()
                        .filter(|a| funded.contains(a))
                        .copied()
                        .collect()
                },
                20,
                0,
            )
            .unwrap();
        assert!(
            w.addresses().contains(&addr[25]),
            "missed key 25 (block after view {switch_after})"
        );
        assert_eq!(n, 46, "block after view {switch_after}");
    }
}

/// The chain changes just as discovery would stop: under the old view only
/// key 19 is funded, so keys 0..39 are derived and a round derives nothing
/// new; the next view shows keys 39 and 55 funded too. Discovery must go on
/// against that view (to key 75) rather than stop on the old one.
#[test]
fn discovery_goes_on_when_the_last_view_differs() {
    let seed = [6u8; 64];
    let addr: Vec<Address> = (0..80).map(|i| key_address(seed, i)).collect();
    let old: HashSet<Address> = HashSet::from([addr[19]]);
    let new: HashSet<Address> = HashSet::from([addr[19], addr[39], addr[55]]);
    for switch_after in [0, 1, 2] {
        let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
        let mut views = 0;
        let n = w
            .discover_coherent(
                &mut |addrs: &[Address]| {
                    views += 1;
                    let funded = if views <= switch_after { &old } else { &new };
                    addrs
                        .iter()
                        .filter(|a| funded.contains(a))
                        .copied()
                        .collect()
                },
                20,
                0,
            )
            .unwrap();
        assert!(
            w.addresses().contains(&addr[55]),
            "missed key 55 (funds seen from view {})",
            switch_after + 1
        );
        assert_eq!(n, 76, "funds seen from view {}", switch_after + 1);
    }
}
