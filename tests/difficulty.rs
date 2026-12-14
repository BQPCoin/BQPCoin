//! The difficulty simulator against the real chain: a chain mined with the
//! simulator's timestamps needs, at every height, the target the simulator
//! computed.

use bqpcoin::block::merkle_root;
use bqpcoin::difficulty::{Phase, SimConfig, simulate};
use bqpcoin::*;

/// Mines a regtest chain with one simulated history's timestamps and checks
/// every target. Returns the history's period targets.
fn cross_check(p: &Params, phases: &[Phase], seed: u64) -> Vec<u128> {
    cross_check_rule(p, phases, seed, bqpcoin::difficulty::Rule::Window, 1000.0)
}

/// The same under any rule, with `eval_ms` per evaluation.
fn cross_check_rule(
    p: &Params,
    phases: &[Phase],
    seed: u64,
    rule: bqpcoin::difficulty::Rule,
    eval_ms: f64,
) -> Vec<u128> {
    let run = simulate(&SimConfig {
        params: p,
        eval_ms,
        phases,
        max_seconds: f64::INFINITY,
        max_blocks: 90,
        seed,
        rule,
        launch_delay: 0,
        clock_jitter: 0,
    });
    assert_eq!(run.height(), 90);
    let mut chain = Chain::new(p.clone());
    let addr = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f).primary_address();
    for height in 1..=run.height() {
        let prev = chain.tip();
        // The simulated target of this very block (periods only report
        // each interval's first target, which under ASERT is not all).
        let want = run.targets[height as usize];
        if rule == bqpcoin::difficulty::Rule::Window {
            let period = run
                .periods
                .iter()
                .rfind(|q| q.first_height <= height)
                .unwrap();
            assert_eq!(period.target, want, "seed {seed}, height {height}");
        }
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
    // Window: each period's target; ASERT: every block's.
    if rule == bqpcoin::difficulty::Rule::Window {
        run.periods.iter().map(|q| q.target).collect()
    } else {
        run.targets[1..=run.height() as usize].to_vec()
    }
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

/// The command line: ASERT runs report its first target change, not the
/// window rule's retargets or settling; `--compare` refuses horizons too
/// short or fractional for its scenarios.
#[test]
fn difficulty_sim_reports_asert_on_its_own_terms() {
    let bin = env!("CARGO_BIN_EXE_bqpcoin");
    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();
    let out = run(&[
        "difficulty-sim",
        "--rule",
        "asert",
        "--cores",
        "1.2",
        "--days",
        "1",
        "--runs",
        "1",
        "--seed",
        "1",
    ]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    // Block 2 is published at 1,324.99 s; block 3's target differs.
    assert!(
        text.contains("first target change after     22.1 min"),
        "{text}"
    );
    for window_only in [
        "first retarget after",
        "settled (",
        "runs that settled",
        "by retarget period",
        "retarget every",
    ] {
        assert!(!text.contains(window_only), "{window_only}: {text}");
    }
    assert!(
        text.contains("by reporting interval of 2016 blocks"),
        "{text}"
    );
    assert!(
        text.lines()
            .next()
            .unwrap()
            .contains("ASERT with a 12 h half-life"),
        "{text}"
    );
    // The window rule keeps its own summary.
    let out = run(&[
        "difficulty-sim",
        "--rule",
        "window",
        "--cores",
        "1.2",
        "--days",
        "1",
        "--runs",
        "1",
    ]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("first retarget after") && !text.contains("first target change"),
        "{text}"
    );
    for days in ["0.5", "59", "90.5"] {
        let out = run(&["difficulty-sim", "--compare", "--days", days, "--runs", "1"]);
        assert!(!out.status.success(), "{days}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--days must be a whole number of at least 60"),
            "{days}: {err}"
        );
    }
}

/// Under ASERT (the rehearsal network: the testnet's rule, cheap PoW), the
/// simulator's targets are the chain's at every height, through fast,
/// slow and steady stretches that move the target both ways.
#[test]
fn the_simulators_asert_targets_are_the_chains() {
    let p = Params::testnet_rehearsal();
    let rule = bqpcoin::difficulty::Rule::of(&p);
    assert!(matches!(rule, bqpcoin::difficulty::Rule::Asert { .. }));
    // Genesis expects 16 evaluations; at 1 s each, 1 core is 16 s a block
    // (far ahead of schedule), 0.01 cores 1,600 s (behind).
    let phase = |from_seconds, cores| Phase {
        from_seconds,
        cores,
    };
    let phases = [phase(0.0, 1.0), phase(400.0, 0.01), phase(60_000.0, 0.027)];
    let (mut below, mut above) = (false, false);
    for seed in 0..10 {
        let targets = cross_check_rule(&p, &phases, seed, rule, 1000.0);
        below |= targets.iter().any(|&t| t < p.genesis_target);
        above |= targets.iter().any(|&t| t > p.genesis_target);
    }
    assert!(below && above, "the targets moved both ways");
}

/// A network whose genesis is at time 0 (custom parameters allow it): block
/// 1's virtual parent then predates time 0, and the anchor arithmetic stays
/// signed in both consensus and the simulator. Block 2 after a block 1 at
/// t = 1 is exactly on schedule, so it has the genesis target, and the
/// simulator agrees with a real chain from genesis.
#[test]
fn an_early_genesis_keeps_the_anchor_exact() {
    let p = Params {
        genesis_time: 0,
        ..Params::testnet_rehearsal()
    };
    p.validate().unwrap();
    let Retarget::Asert { half_life_secs } = p.retarget else {
        panic!()
    };
    assert_eq!(p.asert_target(half_life_secs, 1, 1, 1), p.genesis_target);
    // Simulated histories starting at time 0 (block 1 within the first
    // seconds), mined as real blocks.
    let rule = bqpcoin::difficulty::Rule::of(&p);
    let phases = [Phase {
        from_seconds: 0.0,
        cores: 2.0,
    }];
    for seed in 0..5 {
        cross_check_rule(&p, &phases, seed, rule, 1000.0);
    }
}
