//! What the relay fee's checks and a template's choice cost, by the size of
//! the payment and of the pool: refusing a large payment stays cheap, and
//! measurements, ignored in ordinary runs:
//!
//! `cargo test --release --test scale_relay -- --ignored --nocapture
//! --test-threads=1`
//!
//! (How long a template holds the node's lock is measured beside the pool,
//! in `src/mempool.rs`.)

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::mempool::{
    DEFAULT_MAX_BYTES, MempoolError, TRIAL_RELAY_RATE, minimum_fee, virtual_bytes,
};
use bqpcoin::selection::{Room, SelectionEntry, choose};
use bqpcoin::*;

#[path = "common/counting.rs"]
mod counting;
use counting::{allocated, measure, mib};

const HYBRID: SigScheme = SigScheme::LmsShake192Hybrid;

/// A block of `txs` on the tip.
fn extend(chain: &mut Chain, txs: Vec<Transaction>, pay: Address) {
    let height = chain.height() + 1;
    let subsidy = chain.params().subsidy(height);
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: subsidy,
            address: pay,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev: chain.tip(),
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: chain.params().genesis_time + 600 * height as u64,
            target: chain.next_target(),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// An unsigned input spending `prev`, an output of `key`'s.
fn spend(prev: OutPoint, key: &KeyPair) -> TxIn {
    TxIn {
        prev,
        witness: Witness::Key {
            public_key: key.public_key().clone(),
            signature: vec![],
        },
    }
}

/// A chain with one transaction confirmed that has `outputs`, and its id.
fn chain_with(outputs: Vec<TxOut>) -> (Chain, Hash512) {
    let bank = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"bank");
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..3 {
        extend(&mut chain, vec![], bank.address());
    }
    let coinbase = chain.block_at(1).unwrap().txs[0].clone();
    let prev = OutPoint {
        txid: coinbase.txid(),
        index: 0,
    };
    let fan = Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: vec![spend(prev, &bank)],
        outputs,
    };
    let fan = signed(fan, chain.chain_id(), &coinbase.outputs, |_, m| {
        bank.sign(m)
    });
    let txid = fan.txid();
    extend(&mut chain, vec![fan], bank.address());
    (chain, txid)
}

/// A payment is refused for its fee, or for an input that doesn't exist, at
/// a cost that grows with its size and no faster. (Hashed whole again for
/// each of its 2,048 inputs, one took over a second to refuse, and refusing
/// it doesn't ban whoever sent it.) Counted in bytes allocated: hashing a
/// transaction copies it first.
#[test]
fn refusing_a_payment_costs_no_more_than_its_size() {
    const N: u32 = 2_048;
    let key = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"owner");
    let out = TxOut {
        value: 1_000,
        address: key.address(),
    };
    let (mut chain, txid) = chain_with(vec![out; N as usize]);
    for (last, missing) in [(N - 1, false), (N, true)] {
        let tx = Transaction {
            version: 1,
            claim: None,
            lock_time: 0,
            inputs: (0..N - 1)
                .chain([last])
                .map(|index| spend(OutPoint { txid, index }, &key))
                .collect(),
            outputs: vec![TxOut {
                value: 1_000 * N as Amount,
                address: key.address(),
            }],
        };
        let size = tx.serialized_size();
        let mut pool = Mempool::with_limits(DEFAULT_MAX_BYTES, TRIAL_RELAY_RATE);
        let (r, bytes) = allocated(|| pool.add(tx, &mut chain));
        let e = r.unwrap_err();
        match e {
            MempoolError::BelowRelayFee { paid: 0, .. } => assert!(!missing),
            MempoolError::Invalid(ChainError::MissingInput(_)) => assert!(missing),
            _ => panic!("{e:?}"),
        }
        assert!(bytes < 20 * size, "{bytes} bytes to refuse {size}");
    }
}

/// `tx` with every input signed by `sign(input, message)`.
fn signed(
    mut tx: Transaction,
    chain_id: &Hash512,
    spent: &[TxOut],
    sign: impl Fn(usize, &[u8]) -> Vec<u8> + Sync,
) -> Transaction {
    let id = tx.txid();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::Mutex::new(vec![vec![]; spent.len()]);
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(1, |n| n.get()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(out) = spent.get(i) else { break };
                    let msg = Transaction::sighash_of(&id, chain_id, i, out);
                    let sig = sign(i, msg.as_bytes());
                    done.lock().unwrap()[i] = sig;
                }
            });
        }
    });
    for (i, sig) in tx.inputs.iter_mut().zip(done.into_inner().unwrap()) {
        *i.witness.signature_mut().unwrap() = sig;
    }
    tx
}

/// Payments of up to 2,048 inputs: refused for their fee, refused for an
/// input that doesn't exist, and admitted, every signature verified.
#[test]
#[ignore = "a measurement"]
fn admission_by_inputs() {
    let s192 = KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"192s");
    let keys: Vec<KeyPair> = std::thread::scope(|s| {
        [b"one", b"two"]
            .map(|seed| s.spawn(|| KeyPair::from_seed(HYBRID, seed)))
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });
    let leaves = keys[0].one_time_keys() as usize;
    // One output for each input to come.
    const EACH: Amount = COIN / 1_000;
    let owner = |i: usize| match i {
        0..2_048 => &keys[i / leaves],
        _ => &s192,
    };
    let outputs: Vec<TxOut> = (0..2_048 + 16)
        .map(|i| TxOut {
            value: EACH,
            address: owner(i).address(),
        })
        .collect();
    let (mut chain, txid) = chain_with(outputs.clone());

    println!("inputs     bytes  refused: fee, input   admitted");
    for (first, n) in [
        (0, 1),
        (0, 16),
        (0, 128),
        (0, 512),
        (0, 1_024),
        (0, 2_048),
        (2_048, 1),
        (2_048, 16),
    ] {
        let of = |last: u32, fee: Amount| Transaction {
            version: 1,
            claim: None,
            lock_time: 0,
            inputs: (first..first + n)
                .map(|i| {
                    let index = if i + 1 == first + n { last } else { i as u32 };
                    spend(OutPoint { txid, index }, owner(i))
                })
                .collect(),
            outputs: vec![TxOut {
                value: EACH * n as Amount - fee,
                address: s192.address(),
            }],
        };
        let last = (first + n - 1) as u32;
        let ms = |tx: &Transaction, chain: &mut Chain| {
            let mut pool = Mempool::with_limits(DEFAULT_MAX_BYTES, TRIAL_RELAY_RATE);
            let tx = tx.clone();
            let (r, took, _) = measure(|| pool.add(tx, chain));
            (r, took.as_secs_f64() * 1e3)
        };
        let paid = signed(
            of(last, 10_000 * n as Amount),
            chain.chain_id(),
            &outputs[first..first + n],
            |i, m| match owner(first + i).sign_one_time((i % leaves) as u32, m) {
                Some(one_time) => one_time,
                None => s192.sign(m),
            },
        );
        let mut free = of(last, 0);
        let mut missing = of(u32::MAX, 10_000 * n as Amount);
        for t in [&mut free, &mut missing] {
            for (a, b) in t.inputs.iter_mut().zip(&paid.inputs) {
                a.witness = b.witness.clone();
            }
        }
        let (r, fee) = ms(&free, &mut chain);
        assert!(matches!(r, Err(MempoolError::BelowRelayFee { .. })));
        let (r, input) = ms(&missing, &mut chain);
        assert!(matches!(r, Err(MempoolError::Invalid(_))));
        let (r, admitted) = ms(&paid, &mut chain);
        r.unwrap();
        let kind = if first == 0 { "one-time" } else { "192s" };
        println!(
            "{n:>6} {:>9}  {fee:>8.3} ms {input:>8.3} ms {admitted:>9.3} ms  {kind}",
            paid.serialized_size()
        );
    }
}

/// The choice alone, as entries: a full pool of short payments, of long
/// ones, and of as many bytes of each.
#[test]
#[ignore = "a measurement"]
fn choosing_from_a_full_pool() {
    counting::configure();
    let params = Params::mainnet();
    for (name, kinds) in [
        ("short", vec![1_224]),
        ("long", vec![16_500]),
        ("both", [vec![1_224; 13], vec![16_500]].concat()),
    ] {
        let (mut entries, mut bytes) = (vec![], 0);
        for n in 0u64.. {
            let size = kinds[n as usize % kinds.len()];
            bytes += size;
            if bytes > DEFAULT_MAX_BYTES {
                break;
            }
            let floor = minimum_fee(TRIAL_RELAY_RATE, virtual_bytes(size, 1, &params).unwrap());
            entries.push(SelectionEntry {
                txid: tagged_hash("BQPCOIN/scale-relay/v1", &[&n.to_le_bytes()]),
                seq: n,
                fee: floor as Amount * (1_000 + n * 7_919 % 4_001) / 1_000,
                bytes: size,
                signatures: 1,
            });
        }
        let copied = std::mem::size_of_val(entries.as_slice());
        let (s, took, peak) = measure(|| choose(&entries, Room::of(&params)));
        println!(
            "{name:>5}: {:>6} entries, {:.1} MiB copied; {:.1} ms and {:.1} MiB to choose {} ({:?})",
            entries.len(),
            mib(copied),
            took.as_secs_f64() * 1e3,
            mib(peak),
            s.picked.len(),
            s.strategy,
        );
    }
}
