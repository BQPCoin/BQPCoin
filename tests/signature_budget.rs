//! The block signature budget (consensus rules v10,
//! `Params::max_block_signatures`): counted from the witnesses, enforced on
//! blocks before any input is read, on loose transactions, in template
//! selection, and by the wallet before it signs. Regtest with a budget of 3,
//! so the cases are small.

use bqpcoin::block::merkle_root;
use bqpcoin::descriptor::Descriptor;
use bqpcoin::policy::{Clause, Condition, Policy};
use bqpcoin::wallet::{Fee, WalletError};
use bqpcoin::*;
use std::collections::HashMap;

const T0: u64 = 1_764_892_800;
const BUDGET: usize = 3;

fn params() -> Params {
    Params {
        max_block_signatures: BUDGET,
        ..Params::regtest()
    }
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

fn block_on(chain: &Chain, txs: Vec<Transaction>, reward: Address) -> Block {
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
            address: reward,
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
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, reward: Address) {
    let b = block_on(chain, txs, reward);
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// A chain where Alice has `n` mature coinbase outputs of 50.
fn funded(n: usize) -> (Chain, Wallet) {
    let alice = wallet(1);
    let mut c = Chain::new(params());
    for _ in 0..n {
        extend(&mut c, vec![], alice.primary_address());
    }
    // Mature them (regtest maturity: 2 blocks).
    for _ in 0..2 {
        extend(&mut c, vec![], wallet(9).primary_address());
    }
    (c, alice)
}

#[test]
fn the_budget_counts_key_and_policy_signatures() {
    let (c, alice) = funded(2);
    let tx = alice
        .pay(&c, wallet(2).primary_address(), 80 * COIN, 1000)
        .unwrap();
    assert_eq!(tx.inputs.len(), 2);
    assert_eq!(tx.signature_count(), 2, "one per key spend");
    assert_eq!(Transaction::coinbase(1, vec![]).signature_count(), 0);
}

/// A block with signatures over the budget is refused as such, before any
/// input is looked at: here its transactions spend nothing that exists.
#[test]
fn a_block_over_the_budget_is_refused_before_its_inputs_are_read() {
    let mut c = Chain::new(params());
    extend(&mut c, vec![], wallet(1).primary_address());
    let key = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"budget");
    let spend = |index: u32| TxIn {
        prev: OutPoint {
            txid: Hash512::ZERO,
            index,
        },
        witness: Witness::Key {
            public_key: key.public_key().clone(),
            signature: vec![0; 16],
        },
    };
    let tx = |inputs: std::ops::Range<u32>| Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: inputs.map(spend).collect(),
        outputs: vec![TxOut {
            value: 1,
            address: wallet(2).primary_address(),
        }],
    };
    // Four signatures over two transactions: over a budget of three.
    let over = block_on(&c, vec![tx(0..2), tx(2..4)], wallet(1).primary_address());
    assert_eq!(
        c.submit_block(over, None),
        Err(ChainError::TooManySignatures)
    );
    // Exactly three passes the budget, and fails later, on the missing
    // inputs.
    let at = block_on(&c, vec![tx(0..2), tx(2..3)], wallet(1).primary_address());
    let e = c.submit_block(at, None).unwrap_err();
    assert_ne!(e, ChainError::TooManySignatures);
    // A loose transaction over the budget could never be mined: refused.
    assert_eq!(
        c.check_transaction(&tx(0..4)),
        Err(ChainError::TooManySignatures)
    );
}

/// The template takes transactions while both the bytes and the
/// signatures fit, and the block it builds is valid.
#[test]
fn the_template_stays_within_the_budget() {
    let (mut c, alice) = funded(4);
    let mut pool = Mempool::new();
    // Two payments of two inputs each: four signatures, one too many.
    let a = alice
        .pay(&c, wallet(2).primary_address(), 80 * COIN, 5000)
        .unwrap();
    pool.add(a.clone(), &mut c).unwrap();
    let b = {
        let spent: std::collections::HashSet<_> = a.inputs.iter().map(|i| i.prev).collect();
        alice
            .pay_excluding(
                &c,
                &|o| spent.contains(o),
                wallet(3).primary_address(),
                80 * COIN,
                1000,
            )
            .unwrap()
    };
    assert_eq!((a.signature_count(), b.signature_count()), (2, 2));
    pool.add(b, &mut c).unwrap();
    let picked = pool.select(usize::MAX, BUDGET);
    assert_eq!(picked.len(), 1, "both together are four signatures");
    assert_eq!(picked[0].txid(), a.txid(), "the higher fee rate first");
    let block =
        bqpcoin::miner::build_template(&c, &pool, wallet(4).primary_address(), T0 + 600 * 100);
    assert!(block.txs.iter().map(|t| t.signature_count()).sum::<usize>() <= BUDGET);
}

const FOUR: WalletError = WalletError::TooManySignatures {
    signatures: 4,
    limit: BUDGET,
};

/// The wallet refuses a payment needing more inputs than the budget before
/// it signs anything, also when its fee follows what the node asks.
#[test]
fn the_wallet_refuses_a_payment_over_the_budget() {
    let (c, mut alice) = funded(4);
    let to = wallet(2).primary_address();
    let e = alice.pay(&c, to, 190 * COIN, 1000).unwrap_err();
    assert_eq!(e, FOUR);
    assert!(e.to_string().contains("more than a block's 3"), "{e}");
    alice.set_relay_rate(bqpcoin::mempool::TRIAL_RELAY_RATE);
    let fee = Fee::AtLeast(0);
    let r = alice.pay_with_fee(&c, &|_| false, to, 190 * COIN, fee);
    assert_eq!(r, Err(FOUR));
    alice.set_relay_rate(0);
    // Within it, the same wallet pays.
    alice
        .pay(&c, wallet(2).primary_address(), 140 * COIN, 1000)
        .unwrap();
}

/// So does whoever starts a policy spend: two outputs that each need two
/// signatures.
#[test]
fn a_policy_spend_over_the_budget_is_refused_at_its_start() {
    let mut alice = wallet(1);
    let origins: HashMap<_, _> = (0..2).map(|_| alice.new_policy_key().unwrap()).collect();
    let keys = origins.keys().cloned().collect();
    let policy = Policy::new(vec![Clause(vec![Condition::Keys { k: 2, keys }])]).unwrap();
    let shared = alice
        .import_descriptor(&Descriptor { policy, origins })
        .unwrap();
    let mut c = Chain::new(params());
    for to in [[shared; 2], [wallet(9).primary_address(); 2]].concat() {
        extend(&mut c, vec![], to);
    }
    let coins = alice.policy_coins(&c).unwrap();
    let coins: Vec<_> = coins.iter().map(|coin| (coin.outpoint, 0)).collect();
    let start = |coins| {
        let address = wallet(2).primary_address();
        let value = COIN;
        alice.start_policy_spend(&c, coins, vec![TxOut { value, address }])
    };
    assert_eq!(start(&coins).unwrap_err(), FOUR);
    assert_eq!(start(&coins[..1]).unwrap().signatures_missing(0), 2);
}

/// The production budget (2,048 on every network), at its boundary: a
/// block whose witnesses carry 2,049 signatures is refused as over it,
/// 2,048 passes it (and fails later, on inputs that don't exist). The
/// signatures are never verified, so they can be dummies.
#[test]
fn the_production_budget_holds_at_2048() {
    let p = Params::regtest();
    assert_eq!(p.max_block_signatures, 2048);
    assert_eq!(Params::mainnet().max_block_signatures, 2048);
    let mut c = Chain::new(p);
    extend(&mut c, vec![], wallet(1).primary_address());
    let key = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"boundary");
    let tx = |inputs: std::ops::Range<u32>| Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: inputs
            .map(|index| TxIn {
                prev: OutPoint {
                    txid: Hash512::ZERO,
                    index,
                },
                witness: Witness::Key {
                    public_key: key.public_key().clone(),
                    signature: vec![0; 8],
                },
            })
            .collect(),
        outputs: vec![TxOut {
            value: 1,
            address: wallet(2).primary_address(),
        }],
    };
    // Split over two transactions, so the count is the block's, not one
    // transaction's.
    let over = block_on(
        &c,
        vec![tx(0..1024), tx(1024..2049)],
        wallet(1).primary_address(),
    );
    assert_eq!(
        over.txs.iter().map(|t| t.signature_count()).sum::<usize>(),
        2049
    );
    assert_eq!(
        c.submit_block(over, None),
        Err(ChainError::TooManySignatures)
    );
    let at = block_on(
        &c,
        vec![tx(0..1024), tx(1024..2048)],
        wallet(1).primary_address(),
    );
    assert_eq!(
        at.txs.iter().map(|t| t.signature_count()).sum::<usize>(),
        2048
    );
    let e = c.submit_block(at, None).unwrap_err();
    assert_ne!(
        e,
        ChainError::TooManySignatures,
        "2,048 is within the budget"
    );
}
