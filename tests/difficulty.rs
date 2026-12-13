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
    ] {
        assert!(!text.contains(window_only), "{window_only}: {text}");
    }
    assert!(
        text.contains("by reporting interval of 2016 blocks"),
        "{text}"
    );
    // The window rule keeps its own summary.
    let out = run(&[
        "difficulty-sim",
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
