//! `bqpcoin qualify-block`, the end-to-end full-block validation gate
//! (docs/MAINNET.md, "Block capacity"; `bqpcoin::qualify`): the blocks it
//! builds, its verdict, and a small run of the real command.

use bqpcoin::qualify::{
    GATE_SECS, Measurement, Mix, Outcome, SPENDS, Scenario, Sizes, Spend, Verdict, full_block,
    qualification_params, scenarios, verdict, worst_mix,
};

/// The four spend paths' full blocks: the same counts as the signature-cost
/// projection (tests/block_capacity.rs, docs/MAINNET.md), the most each
/// limit allows.
#[test]
fn full_blocks_hold_what_the_limits_allow() {
    let params = qualification_params(0);
    assert_eq!(
        params.max_block_bytes,
        bqpcoin::params::Params::mainnet().max_block_bytes
    );
    assert_eq!(params.max_block_signatures, 2048);
    let sizes = Sizes::new();
    for (spend, want) in [
        (Spend::Slh256s, 560),
        (Spend::Slh192s, 1026),
        (Spend::Fallback, 1023),
        (Spend::OneTime, 2048),
    ] {
        let m = full_block(&params, &sizes, spend);
        assert_eq!(m.count(spend), want, "{}", spend.label());
        assert_eq!(m.inputs(), want);
        assert!(sizes.block_bytes(&m) <= params.max_block_bytes);
        if want < 2048 {
            let mut more = m;
            more.0[SPENDS.iter().position(|s| *s == spend).unwrap()] += 1;
            assert!(
                sizes.block_bytes(&more) > params.max_block_bytes,
                "{}: one more fits",
                spend.label()
            );
        }
    }
}

/// With verification times like the projection's (a 256s signature slower
/// than a one-time one, both much slower than nothing), the worst block is
/// the projection's worst pairwise mix: 505 × 256s + 1,543 × one-time,
/// at both limits at once.
#[test]
fn the_worst_mix_is_the_projections() {
    let params = qualification_params(0);
    let sizes = Sizes::new();
    let m = worst_mix(&params, &sizes, [2650.0, 1800.0, 1800.0, 2400.0]);
    assert_eq!(m, Mix([505, 0, 0, 1543]), "{}", m.label());
    assert_eq!(m.inputs() as usize, params.max_block_signatures);
    assert!(sizes.block_bytes(&m) <= params.max_block_bytes);
    let mut more = m;
    more.0[0] += 1;
    more.0[3] -= 1;
    assert!(
        sizes.block_bytes(&more) > params.max_block_bytes,
        "a 506th 256s input fits"
    );
    // If one-time signatures were the slowest, a block of nothing else is
    // worst; the search finds it among the single-path blocks too.
    let m = worst_mix(&params, &sizes, [1.0, 1.0, 1.0, 5.0]);
    assert_eq!(m, Mix([0, 0, 0, 2048]));
    // The scenarios: four full blocks and the worst mix, which is left out
    // when it is one of them.
    let names: Vec<String> = scenarios(&params, [2650.0, 1800.0, 1800.0, 2400.0], None, &[])
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["256s", "192s", "fallback", "one-time", "worst-mix"]);
    assert_eq!(scenarios(&params, [1.0, 1.0, 1.0, 5.0], None, &[]).len(), 4);
    let capped = scenarios(
        &params,
        [2650.0, 1800.0, 1800.0, 2400.0],
        Some(2),
        &["worst-mix".into()],
    );
    assert_eq!(capped.len(), 1);
    assert_eq!(capped[0].mix, Mix([2, 0, 0, 2]));
}

fn outcome(one_core_ms: Option<f64>) -> Outcome {
    let m = |cores, ms: f64| Measurement {
        cores,
        open_ms: 1.0,
        decode_ms: 10.0,
        submit_ms: ms - 10.0,
        pow_ms: 200.0,
        signatures_verified: 2048,
        pow_evaluated: 1,
        height: 2,
        tip: "00".repeat(64),
    };
    Outcome {
        scenario: Scenario {
            name: "worst-mix".into(),
            mix: Mix([505, 0, 0, 1543]),
        },
        transactions: 33,
        bytes: 16_000_000,
        all_cores: m(4, 1500.0),
        one_core: one_core_ms.map(|ms| m(1, ms)),
    }
}

/// The verdict: pass only if every full block was measured on one core and
/// validated within the gate; fail on any full block over it; otherwise no
/// verdict.
#[test]
fn the_verdict_needs_every_full_block_on_one_core() {
    let gate_ms = GATE_SECS * 1e3;
    let within = outcome(Some(gate_ms));
    let over = outcome(Some(gate_ms + 1.0));
    let unmeasured = outcome(None);
    assert_eq!(
        verdict(&[within.clone(), within.clone()], true),
        Verdict::Pass
    );
    assert_eq!(
        verdict(&[within.clone(), over.clone()], true),
        Verdict::Fail
    );
    assert_eq!(
        verdict(&[within.clone(), unmeasured.clone()], true),
        Verdict::Incomplete
    );
    assert_eq!(
        verdict(&[unmeasured, over.clone()], true),
        Verdict::Fail,
        "a measured failure fails"
    );
    assert_eq!(
        verdict(std::slice::from_ref(&within), false),
        Verdict::Incomplete,
        "not full blocks"
    );
    assert_eq!(
        verdict(&[over], false),
        Verdict::Incomplete,
        "a capped block is no failure either"
    );
    assert_eq!(verdict(&[], true), Verdict::Incomplete);
    let v = within.all_cores.to_json();
    assert_eq!(Measurement::from_json(&v), Some(within.all_cores.clone()));
    assert_eq!(v["validate_ms"].as_f64(), Some(1500.0));
}

/// The command itself, on small blocks (two inputs per spend path): every
/// signature checked once, cold, in a fresh process; the PoW checked once;
/// the one-core run pinned to one core (Linux); and no verdict, as the
/// blocks aren't full.
#[test]
fn a_small_run_validates_every_block_cold() {
    let dir = std::env::temp_dir().join(format!("bqpcoin-qualify-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let json = dir.join("out.json");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bqpcoin"))
        .args([
            "qualify-block",
            "--max-inputs",
            "2",
            "--scenario",
            "192s",
            "--scenario",
            "one-time",
        ])
        .args(["--scenario", "worst-mix", "--dir"])
        .arg(&dir)
        .arg("--json")
        .arg(&json)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(3),
        "no verdict on capped blocks\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("NO VERDICT"), "{stdout}");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    assert_eq!(doc["verdict"], "incomplete");
    assert_eq!(doc["full"], false);
    let blocks = doc["blocks"].as_array().unwrap();
    let names: Vec<&str> = blocks
        .iter()
        .map(|b| b["scenario"].as_str().unwrap())
        .collect();
    // The worst mix depends on the verification times measured, and is left
    // out when it is one path's full block (one-time signatures can time
    // slowest on a loaded machine). The report says what was measured.
    let verify_us = SPENDS.map(|s| doc["verify_one_us"][s.label()].as_f64().unwrap());
    let only = ["192s", "one-time", "worst-mix"].map(String::from);
    let expected: Vec<String> = scenarios(&qualification_params(0), verify_us, Some(2), &only)
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, expected, "{verify_us:?}");
    assert_eq!(names[..2], ["192s", "one-time"]);
    let sizes = Sizes::new();
    for (i, b) in blocks.iter().enumerate() {
        let inputs = b["inputs"].as_u64().unwrap();
        assert!(inputs >= 2, "{b}");
        let mix =
            Mix(["256s", "192s", "fallback", "one-time"]
                .map(|k| b["mix"][k].as_u64().unwrap() as u32));
        assert_eq!(mix.inputs() as u64, inputs);
        assert!(
            b["bytes"].as_u64().unwrap() as usize <= sizes.block_bytes(&mix),
            "the size model bounds the block"
        );
        let runs = [&b["all_cores"], &b["one_core"]];
        for m in runs.iter().filter(|m| !m.is_null()) {
            assert_eq!(
                m["signatures_verified"].as_u64(),
                Some(inputs),
                "every signature, cold: {m}"
            );
            assert_eq!(m["pow_evaluated"].as_u64(), Some(1), "{m}");
            assert_eq!(m["height"].as_u64(), Some(i as u64 + 2), "{m}");
        }
        assert_eq!(
            b["all_cores"]["tip"], b["one_core"]["tip"],
            "both runs validated the same block"
        );
        if cfg!(target_os = "linux") {
            assert_eq!(
                b["one_core"]["cores"].as_u64(),
                Some(1),
                "pinned to one core"
            );
        }
    }
    // The working directory it made is gone.
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from("out.json")], "{left:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
