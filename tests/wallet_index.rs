//! The chain's wallet index (`Chain::watch`, `Chain::utxos_for`) and the
//! store's address index: after every change to the UTXO set (blocks,
//! payments, a spend inside its own block, a reorg's undo, a restart) both
//! give exactly what a pass over the whole set gives, and watched queries
//! read neither the set nor the store.

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::wallet::ChainView;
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

fn coins(v: Vec<(OutPoint, bqpcoin::chain::UtxoEntry)>) -> Coins {
    v.into_iter()
        .map(|(op, u)| (op, u.output.value, u.height, u.coinbase))
        .collect()
}

/// The wallet index and a full pass agree for every watched address, one by
/// one and together, and so does the store's address index (a fresh chain
/// view of an unwatched address); reading the wallet index made no
/// unwatched query.
fn agree(c: &Chain, watched: &[Address], what: &str) {
    let before = c.unwatched_queries();
    let all: HashSet<Address> = watched.iter().copied().collect();
    for a in watched.iter().map(|a| HashSet::from([*a])).chain([all]) {
        assert_eq!(
            coins(c.utxos_for(&a).unwrap()),
            coins(c.utxos_for_by_scan(&a)),
            "{what}"
        );
    }
    assert_eq!(
        c.unwatched_queries(),
        before,
        "{what}: a watched query missed the wallet index"
    );
    for a in watched {
        assert_eq!(
            c.is_funded(a).unwrap(),
            !c.utxos_for_by_scan(&HashSet::from([*a])).is_empty(),
            "{what}: the store's address index"
        );
    }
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
        assert_eq!(c.watch([a]).unwrap(), 1);
        assert_eq!(c.watch([a]).unwrap(), 0, "already watched");
        for _ in 0..3 {
            extend(&mut c, vec![], a);
        }
        let fork = c.tip();
        let pay = alice.pay(&c, b, 20 * COIN, 0).unwrap();
        extend(&mut c, vec![pay.clone()], cl);
        assert_eq!(c.watch([b]).unwrap(), 1);
        agree(&c, &[a, b], "after a payment");
        assert_eq!(bob.balance(&c).unwrap(), 20 * COIN);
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
        assert_eq!(bob.balance(&c).unwrap(), 30 * COIN);
        (fork, (c.height(), c.tip()))
    };

    // A restart: the index starts empty and is rebuilt by watching.
    let mut c = open(&db);
    assert_eq!((c.height(), c.tip()), after);
    assert_eq!(c.watched_count(), 0);
    let unwatched = c.unwatched_queries();
    assert_eq!(bob.balance(&c).unwrap(), 30 * COIN, "right before watching");
    assert_eq!(
        c.unwatched_queries(),
        unwatched + 1,
        "an unwatched query reads the store's address index"
    );
    assert_eq!(c.watch([a, b]).unwrap(), 2);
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
    assert_eq!(bob.balance(&c).unwrap(), 0);
    assert_eq!(alice.balance(&c).unwrap(), 3 * Params::regtest().subsidy(1));

    // Watching Carol after all this finds what a pass finds.
    assert_eq!(c.watch([cl]).unwrap(), 1);
    agree(&c, &[a, b, cl], "watched after the reorg");
}

#[test]
fn an_unwatched_address_is_answered_from_the_store() {
    let mut c = Chain::new(Params::regtest());
    let (a, b) = (wallet(1).primary_address(), wallet(2).primary_address());
    for _ in 0..2 {
        extend(&mut c, vec![], a);
    }
    extend(&mut c, vec![], b);
    c.watch([a]).unwrap();
    let both = HashSet::from([a, b]);
    assert_eq!(coins(c.utxos_for(&both).unwrap()).len(), 3);
    assert_eq!(c.unwatched_queries(), 1, "b isn't watched");
    assert_eq!(coins(c.utxos_for(&HashSet::from([a])).unwrap()).len(), 2);
    assert_eq!(c.unwatched_queries(), 1, "a is");
}

/// `is_funded` follows the set: true for every address holding an output,
/// false once its last output is spent.
fn funded_agrees(c: &Chain, addrs: &[Address], what: &str) {
    for a in addrs {
        let held = !c.utxos_for_by_scan(&HashSet::from([*a])).is_empty();
        assert_eq!(c.is_funded(a).unwrap(), held, "{what}");
    }
}

#[test]
fn is_funded_follows_payments_reorgs_and_restarts() {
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
        assert!(!c.is_funded(&b).unwrap(), "Bob spent his only output");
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
    assert!(c.is_funded(&b).unwrap());
}

/// Anyone can pay any address, so an attacker can make one that shares a
/// wallet address's fingerprint (its first 8 bytes) and pay it. The store's
/// address index finds both under that fingerprint; the chain tells them
/// apart. Alice's address is then unfunded, and watching it finds nothing
/// of the attacker's.
#[test]
fn an_address_sharing_a_fingerprint_is_told_apart() {
    let db = TempDb::new("fingerprint");
    let mut c = open(&db);
    let alice = wallet(1).primary_address();
    let mut twin = *alice.0.as_bytes();
    twin[63] ^= 1;
    let twin = Address(Hash512(twin));
    assert_eq!(
        bqpcoin::chain::address_fingerprint(&twin),
        bqpcoin::chain::address_fingerprint(&alice)
    );
    extend(&mut c, vec![], twin);
    assert!(c.is_funded(&twin).unwrap());
    assert!(
        !c.is_funded(&alice).unwrap(),
        "the twin's output isn't Alice's"
    );
    assert_eq!(c.watch([alice, twin]).unwrap(), 2);
    agree(&c, &[alice, twin], "a shared fingerprint");
    assert!(c.utxos_for(&HashSet::from([alice])).unwrap().is_empty());
    // Then Alice is paid too: each sees only its own.
    extend(&mut c, vec![], alice);
    agree(&c, &[alice, twin], "both paid");
    assert_eq!(c.utxos_for(&HashSet::from([alice])).unwrap().len(), 1);
}

/// Key `i` of `seed`'s address, as the wallet derives it.
fn key_address(seed: [u8; 64], i: u64) -> Address {
    let mut s = seed.to_vec();
    s.extend_from_slice(&i.to_le_bytes());
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, &s).address()
}

/// A chain for discovery to ask: funded at `old` (tip A) for its first
/// `switch_after` lock acquisitions, then at `new` (tip B). Like a node, it
/// answers for the addresses given if the tip it is told is still the tip,
/// and `None` if not. Counts the addresses it checks.
struct Scripted {
    old: HashSet<Address>,
    new: HashSet<Address>,
    switch_after: usize,
    locks: usize,
    checked: usize,
}

impl Scripted {
    fn new(old: &[Address], new: &[Address], switch_after: usize) -> Self {
        Scripted {
            old: old.iter().copied().collect(),
            new: new.iter().copied().collect(),
            switch_after,
            locks: 0,
            checked: 0,
        }
    }

    fn view(&mut self, since: Option<&Hash512>, addrs: &[Address]) -> Option<ChainView> {
        self.locks += 1;
        let (tip, funded) = if self.locks <= self.switch_after {
            (tagged_hash("test/tip", &[b"A"]), &self.old)
        } else {
            (tagged_hash("test/tip", &[b"B"]), &self.new)
        };
        if since.is_some_and(|t| *t != tip) {
            return None;
        }
        self.checked += addrs.len();
        Some(ChainView {
            tip,
            funded: addrs
                .iter()
                .filter(|a| funded.contains(a))
                .copied()
                .collect(),
        })
    }

    fn discover(&mut self, w: &mut Wallet) -> u32 {
        w.discover_coherent(&mut |t, a| Ok(self.view(t, a)), 20, 0)
            .unwrap()
    }
}

/// Discovery decides its gap against one view of the chain. Keys 19 and 25
/// are funded; then a block moves key 19's funds to key 10, key 25
/// untouched. Whenever that block arrives (before the first answer, after
/// any of them, or never), a restore finds key 25: 46 keys, as from either
/// chain held still. (Deciding key by key against a changing chain could
/// see 10 empty before the block and 19 empty after it, and stop at 20
/// keys.)
#[test]
fn discovery_decides_each_gap_against_one_view() {
    let seed = [5u8; 64];
    let addr: Vec<Address> = (0..60).map(|i| key_address(seed, i)).collect();
    for switch_after in [0, 1, 2, 3, 4, usize::MAX] {
        let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
        let n = Scripted::new(&[addr[19], addr[25]], &[addr[10], addr[25]], switch_after)
            .discover(&mut w);
        assert!(
            w.addresses().contains(&addr[25]),
            "missed key 25 (block after answer {switch_after})"
        );
        assert_eq!(n, 46, "block after answer {switch_after}");
    }
}

/// The chain changes just as discovery would stop: at first only key 19 is
/// funded, so keys 0..39 are derived; then, before its answer for keys
/// 20..39, keys 39 and 55 are funded too. That answer comes from a new tip,
/// so every key is asked about again, and discovery goes on (to key 75)
/// rather than stop on the old tip's answers. (Once discovery has finished
/// against one tip, funds that arrive later are for a rescan.)
#[test]
fn discovery_goes_on_when_the_last_view_differs() {
    let seed = [6u8; 64];
    let addr: Vec<Address> = (0..80).map(|i| key_address(seed, i)).collect();
    for switch_after in [0, 1] {
        let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
        let n = Scripted::new(&[addr[19]], &[addr[19], addr[39], addr[55]], switch_after)
            .discover(&mut w);
        assert!(
            w.addresses().contains(&addr[55]),
            "missed key 55 (funds from answer {})",
            switch_after + 1
        );
        assert_eq!(n, 76, "funds from answer {}", switch_after + 1);
    }
}

/// A key funded throughout, which the wallet has already derived past the
/// gap an older answer left: keys 19 and 20 funded, then only 20. Discovery
/// derives to 39 on the first answer, and the next shows only 20 funded,
/// beyond the empty first 20 keys. It must still take 20 as used: the
/// issuance cursor ends at 21, and the next address is key 21's, never key
/// 20's (funded). (Had the chain shown only 20 from the start, 20 empty
/// keys would end discovery before key 20, as on any still chain.)
#[test]
fn a_funded_key_already_derived_moves_the_cursor() {
    let seed = [8u8; 64];
    let addr: Vec<Address> = (0..60).map(|i| key_address(seed, i)).collect();
    for switch_after in [1, 2, usize::MAX] {
        let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
        Scripted::new(&[addr[19], addr[20]], &[addr[20]], switch_after).discover(&mut w);
        assert_eq!(w.public().next_index, 21, "switch after {switch_after}");
        assert_eq!(
            w.new_address().unwrap(),
            addr[21],
            "switch after {switch_after}"
        );
    }
}

/// On a still chain each derived key is asked about once: keys 19, 39, ...,
/// 1,999 funded makes 100 rounds of 20 new keys, and 2,020 addresses checked
/// in all (asking about every key each round would be about 102,000).
#[test]
fn discovery_asks_about_each_key_once_on_a_still_chain() {
    let seed = [9u8; 64];
    let funded: Vec<Address> = (0..100).map(|k| key_address(seed, 20 * k + 19)).collect();
    let mut w = Wallet::from_seed(seed, SigScheme::SlhDsaShake128f);
    let mut chain = Scripted::new(&funded, &funded, usize::MAX);
    let n = chain.discover(&mut w);
    assert_eq!(n, 2_020);
    assert_eq!(chain.checked, 2_020, "each key asked about once");
    assert_eq!(w.public().next_index, 2_000);
}
