//! Mainnet's consensus parameters, frozen (docs/MAINNET.md, PR #43).
//!
//! Every value is written out here as a literal, so changing one is a
//! deliberate edit to this file and the decision record, not a side effect
//! of changing a constant somewhere else. Only the genesis time and message
//! are launch-day values: they are pinned to their placeholders until
//! `MAINNET_GENESIS_FINAL` is set, and must be in the future once it is.
//! The consensus digests and network IDs these values produce are pinned
//! separately (`tests/vectors.rs`, computed independently by
//! `scripts/reference_vectors.py`).

use bqpcoin::crypto::SigScheme;
use bqpcoin::params::{
    CONSENSUS_RULES_VERSION, MAINNET_GENESIS_FINAL, MAINNET_GENESIS_MESSAGE, MAINNET_GENESIS_TIME,
    ORIGINAL_GENESIS_MESSAGE, Params, Retarget,
};
use bqpcoin::pow::PowParams;
use bqpcoin::stark::config::{DEFAULT_PROFILE, PROVEN_128};
use bqpcoin::tx::COIN;

#[test]
fn every_mainnet_consensus_parameter_is_frozen() {
    let p = Params::mainnet();
    assert_eq!(p.network, "bqpcoin-main");
    assert_eq!(
        p.allowed_schemes,
        [
            SigScheme::SlhDsaShake192s,
            SigScheme::LmsShake192Hybrid,
            SigScheme::SlhDsaShake256s
        ],
        "spendable schemes: 192s, the LMS hybrid and 256s; 128s and 128f off"
    );
    assert_eq!(p.initial_subsidy, 50 * COIN);
    assert_eq!(p.initial_subsidy, 5_000_000_000);
    assert_eq!(p.halving_interval, 210_000);
    assert_eq!(p.coinbase_maturity, 100);
    assert_eq!(p.target_spacing_secs, 600);
    assert_eq!(
        p.retarget,
        Retarget::Asert {
            half_life_secs: 43_200
        }
    );
    assert_eq!(p.retarget_interval, 2016);
    // The floor: 16 evaluations a block (2^12 at launch, 2^8 of headroom).
    assert_eq!(p.pow_limit, u128::MAX >> 4);
    // Launch difficulty: 4,096 evaluations a block.
    assert_eq!(p.genesis_target, u128::MAX >> 12);
    assert_eq!(p.max_block_bytes, 16 * 1024 * 1024);
    assert_eq!(p.median_time_span, 11);
    assert_eq!(
        p.pow,
        PowParams {
            memory_blocks: 1 << 17,
            rounds: 1 << 17
        }
    );
    assert_eq!(p.p2p_identity_scheme, SigScheme::SlhDsaShake192s);
    assert_eq!(p.default_port, 9333);
    assert_eq!(p.p2p_puzzle_bits, 18);
    assert_eq!(p.snapshot_root, None, "BTC claims are disabled at launch");
    assert_eq!(p.max_claim_proof_bytes, 1_572_864);
    assert_eq!(p.max_block_signatures, 2048);
    assert_eq!(DEFAULT_PROFILE, PROVEN_128);
    assert_eq!(CONSENSUS_RULES_VERSION, 10);
    // Wallet policy, not consensus: new wallets use 256s.
    assert_eq!(
        bqpcoin::rpc::default_wallet_scheme(&p),
        SigScheme::SlhDsaShake256s
    );
    p.validate().unwrap();
    // The budget is committed in the consensus digest (so in the network
    // ID peers check), like every other consensus parameter.
    let other = Params {
        max_block_signatures: 2047,
        ..Params::mainnet()
    };
    assert_ne!(other.consensus_digest(), p.consensus_digest());
}

/// Mainnet's genesis as launched: `None` until launch, when the launch
/// commit writes the final time and message here, beside the constants
/// (docs/MAINNET.md, "Genesis"). Pinned, not compared with a clock, so the
/// same frozen values pass every test run after launch too. Whether the
/// time was in the future when the release was cut is release
/// qualification's check, against the release commit's own time.
const LAUNCHED_GENESIS: Option<(u64, &[u8])> = None;

/// The launch-day values: placeholders until `MAINNET_GENESIS_FINAL`, then
/// exactly the launched ones.
#[test]
fn mainnet_genesis_is_the_only_launch_day_value() {
    let p = Params::mainnet();
    assert_eq!(p.genesis_time, MAINNET_GENESIS_TIME);
    assert_eq!(p.genesis_message, MAINNET_GENESIS_MESSAGE);
    // Final exactly when the launched values are pinned here.
    assert_eq!(
        MAINNET_GENESIS_FINAL,
        LAUNCHED_GENESIS.is_some(),
        "final values must be pinned in LAUNCHED_GENESIS, and only final ones"
    );
    match LAUNCHED_GENESIS {
        Some((time, message)) => {
            assert_eq!(
                (MAINNET_GENESIS_TIME, MAINNET_GENESIS_MESSAGE),
                (time, message)
            );
            assert_ne!(MAINNET_GENESIS_MESSAGE, ORIGINAL_GENESIS_MESSAGE);
            assert!(time > 1_764_892_800, "after the placeholder");
        }
        None => {
            // Placeholders, exactly as before the freeze.
            assert_eq!(MAINNET_GENESIS_TIME, 1_764_892_800);
            assert_eq!(MAINNET_GENESIS_MESSAGE, ORIGINAL_GENESIS_MESSAGE);
        }
    }
    // The testnet and regtest keep their genesis whatever mainnet's is.
    assert_eq!(Params::testnet().genesis_message, ORIGINAL_GENESIS_MESSAGE);
    assert_eq!(Params::regtest().genesis_message, ORIGINAL_GENESIS_MESSAGE);
}

/// The exact issuance: Bitcoin's schedule, less the genesis block's 50
/// (its only output is worth zero), so 20,999,949.9769 BQP. Integer
/// halving makes the subsidy zero from era 33 on.
#[test]
fn total_issuance_is_exactly_20_999_949_9769_bqp() {
    let p = Params::mainnet();
    let interval = p.halving_interval as u64;
    // Era by era, from the subsidy function itself.
    let mut total: u64 = 0;
    let mut last_era = 0;
    for era in 0..64u64 {
        let first = era * interval;
        let subsidy = p.subsidy(first as u32);
        if subsidy == 0 {
            last_era = era;
            break;
        }
        // Every height in the era pays the same; the genesis pays nothing.
        assert_eq!(p.subsidy((first + interval - 1) as u32), subsidy);
        let blocks = if era == 0 { interval - 1 } else { interval };
        total = total.checked_add(blocks * subsidy).unwrap();
    }
    assert_eq!(last_era, 33, "the subsidy reaches zero in era 33");
    assert_eq!(total, 2_099_994_997_690_000);
    assert_eq!(total / COIN, 20_999_949);
    assert_eq!(total % COIN, 97_690_000);
    // The genesis block's single output is worth nothing.
    let g = bqpcoin::chain::genesis_block(&p);
    assert_eq!(g.txs[0].outputs.iter().map(|o| o.value).sum::<u64>(), 0);
    // And by brute force over the subsidy's boundaries, the same sum.
    let mut check: u64 = 0;
    let mut h: u64 = 1;
    while h < 34 * interval {
        let s = p.subsidy(h as u32);
        let next = ((h / interval) + 1) * interval;
        check += (next - h) * s;
        h = next;
    }
    assert_eq!(check, total);
}
