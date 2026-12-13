//! The difficulty simulator against the real chain: a chain mined with the
//! simulator's timestamps needs, at every height, the target the simulator
//! computed.

use bqpcoin::block::merkle_root;
use bqpcoin::difficulty::{Phase, SimConfig, simulate};
use bqpcoin::*;

/// Mines a regtest chain with one simulated history's timestamps and checks
/// every target. Returns the history's period targets.
fn cross_check(p: &Params, phases: &[Phase], seed: u64) -> Vec<u128> {
    let run = simulate(&SimConfig {
        params: p,
        eval_ms: 1000.0,
        phases,
        max_seconds: f64::INFINITY,
        max_blocks: 90,
        seed,
        rule: bqpcoin::difficulty::Rule::Window,
        launch_delay: 0,
        clock_jitter: 0,
    });
    assert_eq!(run.height(), 90);
    let mut chain = Chain::new(p.clone());
    let addr = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f).primary_address();
    for height in 1..=run.height() {
        let prev = chain.tip();
        let want = run
            .periods
            .iter()
            .rfind(|q| q.first_height <= height)
            .unwrap()
            .target;
        assert_eq!(
            chain.expected_target(&prev),
            want,
            "seed {seed}, height {height}"
        );
        let cb = Transaction::coinbase(
            height,
            vec![TxOut {
                value: p.subsidy(height),
                address: addr,
            }],
        );
        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: merkle_root(&[cb.wtxid()]),
                time: run.stamps[height as usize],
                target: want,
                nonce: 0,
            },
            txs: vec![cb],
        };
        miner::mine(&mut b, &p.pow, 1 << 20).unwrap();
        assert!(
            matches!(chain.submit_block(b, None), Ok(Accepted::NewTip { .. })),
            "seed {seed}, height {height}"
        );
    }
    run.periods.iter().map(|q| q.target).collect()
}

#[test]
fn the_simulators_targets_are_the_chains() {
    let p = Params::regtest();
    // Regtest: genesis expects 16 evaluations, retargets every 10 blocks,
    // floor 8× easier. At one evaluation a second per core:
    // * 0.02 cores, about 800 s a block: an unclamped first retarget (its
    //   window starts at block 1, not genesis);
    // * 0.004 cores, about 4,000 s a block: clamped easier, towards the
    //   floor;
    // * 50 cores for two seconds: clamped harder, with timestamps bunched
    //   up against the median-time-past rule;
    // * then 0.02 cores again, so later retargets land unclamped.
    let phase = |from_seconds, cores| Phase {
        from_seconds,
        cores,
    };
    let phases = [
        phase(0.0, 0.02),
        phase(7_000.0, 0.004),
        phase(60_000.0, 50.0),
        phase(60_002.0, 0.02),
    ];
    // Twenty histories, each checked block by block; together they cover
    // every kind of retarget.
    let (mut first_unclamped, mut floor, mut rise, mut fall, mut free) = (0, 0, 0, 0, 0);
    let clamped = |r: f64| (r - 4.0).abs() < 1e-9 || (r - 0.25).abs() < 1e-9;
    for seed in 0..20 {
        let targets = cross_check(&p, &phases, seed);
        let ratios: Vec<f64> = targets
            .windows(2)
            .map(|w| w[0] as f64 / w[1] as f64)
            .collect();
        first_unclamped += !clamped(ratios[0]) as u32;
        floor += targets.contains(&p.pow_limit) as u32;
        rise += ratios.iter().filter(|r| (*r - 4.0).abs() < 1e-9).count();
        fall += ratios.iter().filter(|r| (*r - 0.25).abs() < 1e-9).count();
        free += ratios[1..]
            .iter()
            .filter(|&&r| !clamped(r) && r != 1.0)
            .count();
    }
    assert!(
        first_unclamped >= 10 && floor >= 3,
        "{first_unclamped} {floor}"
    );
    assert!(
        rise >= 10 && fall >= 5 && free >= 50,
        "{rise} {fall} {free}"
    );
}
