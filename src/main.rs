use bqpcoin::miner::{build_template, mine};
use bqpcoin::*;
use std::time::Instant;

/// `println!` for the one-shot commands: a failed write follows the
/// command's rule (`bqpcoin::cli_output`), never a panic.
macro_rules! out {
    () => {
        bqpcoin::cli_output::write_fmt(format_args!("\n"))
    };
    ($($t:tt)*) => {
        bqpcoin::cli_output::write_fmt(format_args!("{}\n", format_args!($($t)*)))
    };
}

/// `print!`, the same way.
macro_rules! out_raw {
    ($($t:tt)*) => {
        bqpcoin::cli_output::write_fmt(format_args!($($t)*))
    };
}

/// Write to standard error and ignore a failure: for the usage and
/// argument errors, which exit with their own code next whatever happens.
macro_rules! note {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

fn parse_scheme(s: &str) -> Option<SigScheme> {
    SigScheme::from_short_name(s)
}

fn usage() -> ! {
    note!(
        "bqpcoin — a hash-based post-quantum blockchain (assumes P = BQP)

USAGE:
    bqpcoin demo   [--scheme 128f|128s|192s|256s|hybrid] [--blocks N]
    bqpcoin keygen [--scheme 128f|128s|192s|256s|hybrid]
    bqpcoin params
    bqpcoin pow-bench [--evals N]
    bqpcoin pow-quantum [--mean SECS] [--overhead SECS] [--machines N] [--trials N]
                   (a Grover mining cost model for the PoW, and a block race)
    bqpcoin difficulty-sim [--network main|test] [--cores SCHEDULE] [--days N]
                   [--runs N] [--seed N] [--interval N] [--eval-ms MS]
                   [--rule window|asert] [--half-life HOURS] [--anchor first|genesis]
                   [--floor EVALS] [--launch-delay HOURS] [--jitter SECS] [--sustain DAYS]
                   [--compare]
                   (how retargeting meets a network of the wrong size; SCHEDULE is
                   CORES[@HOURS],..., e.g. 100,1@720; default: the launch assumption.
                   --rule defaults to the network's (ASERT on main and test);
                   --compare prints the comparison tables of ARCHITECTURE §4)
    bqpcoin node   [--network regtest|test|test-rehearsal|main] [--listen HOST:PORT]
                   [--connect [NODEID@]HOST:PORT]... [--seed [NODEID@]HOST:PORT]...
                   [--no-default-seeds] [--seeds-only] [--local-peers]
                   [--max-outbound N] [--datadir DIR] [--identity-seed TEXT]
                   [--mine-to ADDRESS [--mine-every SECS] [--mine-paused]
                   [--pause-mining-if-isolated SECS]] [--verbose]
                   [--rpc HOST:PORT] [--snapshot FILE] [--utxo-cache MIB]
                   [--min-chain-work N] [--min-relay-rate N]
    bqpcoin import-chain --from OLD_DB --datadir DIR [--network regtest|test|test-rehearsal|main]
                   (after a consensus upgrade whose rules still accept the old chain:
                   rebuild DIR/chain.redb from a database the previous release wrote,
                   validating every block; docs/OPERATING.md, \"Consensus upgrades\")
    bqpcoin qualify-block [--scenario 256s|192s|fallback|one-time|worst-mix]...
                   [--dir DIR] [--keep] [--json FILE] [--max-inputs N]
                   (the launch-hardware gate: build full blocks under mainnet's rules
                   and time their validation on all cores and on one; docs/MAINNET.md,
                   \"Block capacity\". Exits 0 if every full block validates within
                   60 s on one core, 1 if one doesn't, 3 if there is no verdict)

    Wallet and co-signing (talk to a running node over its RPC; give the
    node's --datadir, which holds the cookie, and --network if not regtest):
    bqpcoin wallet create [--scheme S] | restore [--seed-file F] [--keys N] [--scheme S]
                   | unlock [SECONDS] | lock | rescan [--keys N] | info | address | balance | balances
                   | unspent | seed
    bqpcoin send ADDRESS AMOUNT [--fee N]
    bqpcoin descriptor newkey | import DESCRIPTOR | list | coins
                   | preimage [--preimage-file F] | preimages | sweep OUTPOINT ADDRESS [--fee N]
    bqpcoin partial create INPUTS OUTPUTS | sign P | release P INPUT
                   | combine P P... | decode P | finalize P [--no-broadcast]
    bqpcoin claim  --snapshot FILE [--key-file F] --to ADDRESS [--fee N]
                   [--outpoint TXID:VOUT[,...]] [--dry-run]
    bqpcoin rpc    METHOD [ARG...]          (any method; `rpc help` lists them;
                                             `-` reads an argument from stdin)
      common:      [--datadir DIR] [--rpc HOST:PORT] [--network regtest|test|main]

    AMOUNT and --fee N say their unit: coins as a decimal or with bqp (1.5,
    2.0, 2bqp), or base units with base (2000base; 1 coin = 100000000).
    A bare whole number such as 2 is refused as ambiguous. A --fee is paid
    as given, or refused if the node asks for more. Without one, the fee is
    10,000 base units, or what the node asks if that is more. P is a partial
    transaction: hex, @FILE, or - for stdin. INPUTS is JSON
    [[\"TXID:INDEX\", CLAUSE], ...]; OUTPUTS is JSON [[\"ADDRESS\", N], ...]
    with N in base units. Secrets are never arguments: a restored
    seed, a claim's Bitcoin key (WIF or hex) and a hashlock preimage come
    from the file option or standard input, and passphrases from
    BQPCOIN_PASSPHRASE or standard input (after the seed or key). With
    `rpc`, secret parameters must be `-` and are read from standard input.
    After restoring before the node has synced, `wallet rescan` finds
    addresses funded in the blocks that arrived since.
    With --datadir the node serves its RPC (default port: P2P port + 1) and
    keeps its wallet there, encrypted under the passphrase.

    NODEID is a peer's bqp1… identity address. When given, the peer must
    prove it holds that identity (defeats man-in-the-middle); without it
    the identity is learned on first use. With --datadir the chain and the
    node identity persist across restarts; without it everything is in memory.
    The UTXO set stays in the database; --utxo-cache (default 190 MiB, about
    a million outputs; 0 for none) is how much of it the node keeps in memory.

    Peer discovery keeps up to --max-outbound (default 10) outbound peers:
    8 full-relay and 2 block-relay-only (block-relay-only peers are at most
    half of N, and none with --seeds-only). It also makes a short feeler
    connection every 2 minutes.
    --max-outbound 0 disables all automatic connections, feelers included.
    Peers are dialled from the address book with their identities pinned.
    --seed adds bootstrap peers; --connect dials a peer immediately. With
    --datadir the address book and last outbound peers also persist.

    Seeds are the last resort: the last run's outbound peers and the address
    book are dialled first, and a node that starts knowing peers waits 30 s
    before using a seed. Without --seed, the network's default seeds are
    used (identity-pinned; none on regtest, none on main until launch);
    any --seed replaces them, and --no-default-seeds turns them off. For a
    private network, pass --no-default-seeds and --connect, with
    --max-outbound 0 to dial nothing else.

    A node that accepts connections has its IP address passed on by its
    peers, for others to dial. --seeds-only is for one that shouldn't: it
    accepts none and connects only to its seeds (and any --connect peer),
    never to an address it heard of, so only those peers see its address.
    Give several seeds: with none of them up, the node has no peers.

    --pause-mining-if-isolated SECS: once the node has had no peers for SECS
    seconds, its miner waits until one is back and the node has caught up.
    What a node mines alone is lost if the others mined more meanwhile.
    Without this the miner goes on. Peers that send no blocks don't stop it.

    --min-chain-work N: while this node's chain has less work than N (in
    PoW evaluations, as getinfo's chain_work), it downloads blocks only from
    a peer whose headers prove at least N. The default is the release's
    (bqpcoin params); 0 turns it off.

    --min-relay-rate N: what a transaction must pay for this node to relay
    and mine it, in base units per 1,000 bytes. It counts as at least 8,190
    bytes for each signature, an equal share of a block. The default is 250,
    or 0 (no minimum) on regtest. This is only the node's own policy: a
    block with cheaper transactions is still valid.

    Networks: regtest (local, trivial PoW), test (the public testnet:
    mainnet's rules under its own name, genesis and port 19333; BTC claims
    disabled) and main. Signatures are bound to the network and its
    genesis, so nothing signed on one is valid on another, or after a
    testnet reset. --local-peers lets several nodes of a public network run
    on one machine (loopback addresses allowed, no one-peer-per-network-
    group rule)."
    );
    std::process::exit(2)
}

/// A command-line mistake: say what, and exit before doing anything.
fn arg_error(m: impl std::fmt::Display) -> ! {
    note!("error: {m} (bqpcoin with no arguments shows the usage)");
    std::process::exit(2)
}

fn main() {
    use bqpcoin::cli_output::{self, Closed};
    let args: Vec<String> = std::env::args().skip(1).collect();
    // What a failed write to standard output means (`cli_output`): output
    // that must arrive whole fails with the command's failure code; for
    // informational output, a reader that stopped early ends it quietly.
    // The node writes with `say!`, which ignores a closed output.
    match args.first().map(String::as_str) {
        Some("node") => return run_node(&args[1..]),
        Some("import-chain") => {
            cli_output::set(Closed::Fail(1));
            return import_chain(&args[1..]);
        }
        Some("qualify-block") => {
            // 3: no verdict, as when the measurement itself fails.
            cli_output::set(Closed::Fail(3));
            return qualify_block(&args[1..]);
        }
        Some(c @ ("rpc" | "wallet" | "send" | "descriptor" | "partial" | "claim")) => {
            cli_output::set(Closed::Fail(1));
            return client::run(c, &args[1..]);
        }
        // A seed.
        Some("keygen") => cli_output::set(Closed::Fail(1)),
        _ => cli_output::set(Closed::Stop),
    }
    let mut scheme = SigScheme::SlhDsaShake256s;
    let mut blocks = 5u32;
    // Each command takes only its own options, each once.
    let command = args.first().map(String::as_str).unwrap_or("");
    let allowed: &[&str] = match command {
        "demo" => &["--scheme", "--blocks"],
        "keygen" => &["--scheme"],
        "pow-bench" => &["--evals"],
        "pow-quantum" => &["--mean", "--overhead", "--machines", "--trials"],
        "difficulty-sim" => &[
            "--network",
            "--cores",
            "--days",
            "--runs",
            "--seed",
            "--interval",
            "--eval-ms",
            "--rule",
            "--half-life",
            "--anchor",
            "--floor",
            "--launch-delay",
            "--jitter",
            "--sustain",
            "--compare",
        ],
        _ => &[],
    };
    let mut values: std::collections::HashMap<String, String> = Default::default();
    let mut seen = std::collections::HashSet::new();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if !allowed.contains(&a.as_str()) {
            arg_error(format!("{command} doesn't take {a:?}"));
        }
        if !seen.insert(a.clone()) {
            arg_error(format!("{a} given twice"));
        }
        match a.as_str() {
            "--scheme" => {
                scheme = it
                    .next()
                    .and_then(|s| parse_scheme(s))
                    .unwrap_or_else(|| usage())
            }
            "--compare" => {
                values.insert(a.clone(), String::new());
            }
            "--blocks" | "--evals" => {
                blocks = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            _ => {
                values.insert(a.clone(), it.next().cloned().unwrap_or_else(|| usage()));
            }
        }
    }
    match args.first().map(String::as_str) {
        Some("demo") => demo(scheme, blocks.max(3)),
        Some("keygen") => keygen(scheme),
        Some("params") => params(),
        Some("pow-bench") => pow_bench(blocks.max(1)),
        Some("pow-quantum") => {
            let num = |k: &str, default: f64, ok: fn(f64) -> bool| -> f64 {
                match values.get(k) {
                    None => default,
                    Some(v) => v
                        .parse::<f64>()
                        .ok()
                        .filter(|x| x.is_finite() && ok(*x))
                        .unwrap_or_else(|| arg_error(format!("pow-quantum: bad {k} {v:?}"))),
                }
            };
            pow_quantum(RaceOptions {
                mean: num("--mean", 600.0, |x| (1.0..=86_400.0).contains(&x)),
                overhead: num("--overhead", 0.0, |x| (0.0..=86_400.0).contains(&x)),
                machines: num("--machines", 1.0, |x| {
                    (1.0..=1e6).contains(&x) && x.fract() == 0.0
                }) as u32,
                trials: num("--trials", 0.0, |x| {
                    (0.0..=1e8).contains(&x) && x.fract() == 0.0
                }) as u64,
            })
        }
        Some("difficulty-sim") => difficulty_sim(&values),
        _ => usage(),
    }
}

/// `bqpcoin difficulty-sim`: seeded histories of the retarget rule under a
/// schedule of cores (`bqpcoin::difficulty`). Not consensus.
fn difficulty_sim(values: &std::collections::HashMap<String, String>) {
    use bqpcoin::difficulty::{self, SimConfig};
    let bad = |k: &str, v: &str| -> ! { arg_error(format!("difficulty-sim: bad {k} {v:?}")) };
    let num = |k: &str, default: f64, ok: fn(f64) -> bool| -> f64 {
        match values.get(k) {
            None => default,
            Some(v) => v
                .parse::<f64>()
                .ok()
                .filter(|x| x.is_finite() && ok(*x))
                .unwrap_or_else(|| bad(k, v)),
        }
    };
    let mut params = match values.get("--network").map(String::as_str) {
        None | Some("main") => Params::mainnet(),
        Some("test") => Params::testnet(),
        Some(v) => bad("--network", v),
    };
    let real_interval = params.retarget_interval;
    params.retarget_interval = num("--interval", real_interval as f64, |x| {
        (3.0..=1e6).contains(&x) && x.fract() == 0.0
    }) as u32;
    let eval_ms = num(
        "--eval-ms",
        bqpcoin::params::MAINNET_POW_EVAL_MS as f64,
        |x| (0.001..=1e6).contains(&x),
    );
    let genesis_evals = difficulty::evals_per_block(params.genesis_target);
    let calibrated = genesis_evals * eval_ms / 1000.0 / params.target_spacing_secs as f64;
    let phases = match values.get("--cores") {
        None => vec![difficulty::Phase {
            from_seconds: 0.0,
            cores: calibrated,
        }],
        Some(v) => difficulty::parse_schedule(v)
            .unwrap_or_else(|e| arg_error(format!("difficulty-sim: {e}"))),
    };
    let days = num("--days", 365.0, |x| {
        (0.0..=36_500.0).contains(&x) && x > 0.0
    });
    let runs = num("--runs", 100.0, |x| {
        (1.0..=100_000.0).contains(&x) && x.fract() == 0.0
    }) as u64;
    let seed = num("--seed", 1.0, |x| {
        (0.0..=1e15).contains(&x) && x.fract() == 0.0
    }) as u64;
    let own = difficulty::Rule::of(&params);
    let default_hl = match own {
        difficulty::Rule::Asert { half_life, .. } => half_life as f64 / 3600.0,
        difficulty::Rule::Window => 12.0,
    };
    let half_life =
        (num("--half-life", default_hl, |x| (0.1..=10_000.0).contains(&x)) * 3600.0) as u64;
    let anchor = match values.get("--anchor").map(String::as_str) {
        None | Some("first") => difficulty::Anchor::FirstBlock,
        Some("genesis") => difficulty::Anchor::Genesis,
        Some(v) => bad("--anchor", v),
    };
    // Without --rule, the network's own (mainnet and the testnet: ASERT).
    let rule = match values.get("--rule").map(String::as_str) {
        None if own == difficulty::Rule::Window => difficulty::Rule::Window,
        None | Some("asert") => difficulty::Rule::Asert { half_life, anchor },
        Some("window") => difficulty::Rule::Window,
        Some(v) => bad("--rule", v),
    };
    for k in ["--half-life", "--anchor"] {
        if values.contains_key(k) && rule == difficulty::Rule::Window {
            arg_error(format!("difficulty-sim: {k} needs --rule asert"));
        }
    }
    if let Some(v) = values.get("--floor") {
        let evals = num("--floor", 0.0, |x| {
            x >= 1.0 && x.fract() == 0.0 && x <= 2f64.powi(64)
        });
        params.pow_limit = u128::MAX / evals as u128;
        if params.pow_limit < params.genesis_target {
            bad("--floor", v);
        }
    }
    let launch_delay =
        (num("--launch-delay", 0.0, |x| (0.0..=87_600.0).contains(&x)) * 3600.0) as u64;
    let jitter = num("--jitter", 0.0, |x| {
        (0.0..=3600.0).contains(&x) && x.fract() == 0.0
    }) as u64;
    let sustain = num("--sustain", 7.0, |x| (0.0..=3650.0).contains(&x)) * 86_400.0;
    if values.contains_key("--compare") {
        let only: Vec<&str> = [
            "--network",
            "--runs",
            "--seed",
            "--eval-ms",
            "--days",
            "--compare",
        ]
        .to_vec();
        if let Some(k) = values.keys().find(|k| !only.contains(&k.as_str())) {
            arg_error(format!(
                "difficulty-sim: --compare takes its own scenarios, not {k}"
            ));
        }
        return difficulty_compare(
            &params,
            eval_ms,
            values.get("--days").map(|_| days),
            runs,
            seed,
        );
    }
    let spacing = params.target_spacing_secs as f64;
    let day = 86_400.0;
    out!(
        "difficulty-sim: {}, {}, {} s spacing",
        params.network,
        match rule {
            difficulty::Rule::Window => format!(
                "retarget every {} blocks{}",
                params.retarget_interval,
                if params.retarget_interval == real_interval {
                    String::new()
                } else {
                    format!(" (the network's interval is {real_interval})")
                }
            ),
            difficulty::Rule::Asert { half_life, .. } => {
                format!("ASERT with a {} h half-life", half_life as f64 / 3600.0)
            }
        },
        params.target_spacing_secs
    );
    out!(
        "  genesis expects {genesis_evals:.0} evaluations a block: {calibrated:.2} cores at {eval_ms} ms"
    );
    out!(
        "  PoW floor:  {:.0} evaluations a block",
        difficulty::evals_per_block(params.pow_limit)
    );
    let schedule: Vec<String> = phases
        .iter()
        .map(|q| format!("{} cores from hour {}", q.cores, q.from_seconds / 3600.0))
        .collect();
    out!(
        "  rule:       {}",
        match rule {
            difficulty::Rule::Window => format!(
                "window of {} blocks, 4× clamp{}",
                params.retarget_interval,
                if own == difficulty::Rule::Window {
                    " (the network's rule)"
                } else {
                    " (not the network's rule)"
                }
            ),
            difficulty::Rule::Asert { half_life, anchor } => format!(
                "ASERT, half-life {} h, anchored at {}{}",
                half_life as f64 / 3600.0,
                match anchor {
                    difficulty::Anchor::Genesis => "genesis",
                    difficulty::Anchor::FirstBlock => "block 1",
                },
                if rule == own {
                    " (the network's rule)"
                } else {
                    " (not the network's rule)"
                }
            ),
        }
    );
    if launch_delay > 0 || jitter > 0 {
        out!(
            "  mining starts {} after the genesis timestamp; clocks off by up to {jitter} s",
            human_secs(launch_delay as f64)
        );
    }
    out!("  schedule:   {}", schedule.join(", "));
    out!("  horizon:    {days} days, {runs} runs (seed {seed})\n");
    let supply = difficulty::total_supply(&params) as f64;
    let last_change = phases.last().map_or(0.0, |q| q.from_seconds);
    let horizon = days * day;
    let since = if last_change > 0.0 {
        format!("hour {}", last_change / 3600.0)
    } else {
        "the start".to_string()
    };
    // Times over every run, a run that never got there counting as beyond
    // the horizon; heights and coins only among the runs that settled.
    let (mut first_retarget, mut settled_after, mut first_block, mut gap) =
        (vec![], vec![], vec![], vec![]);
    let (mut settled_height, mut settled_blocks, mut settled_coins, mut longest) =
        (vec![], vec![], vec![], vec![]);
    let (mut stalled, mut held, mut lead) = (0u64, 0u64, 0f64);
    let mut rec = Recoveries::default();
    let mut first_change = vec![];
    let window = rule == difficulty::Rule::Window;
    for i in 0..runs {
        let cfg = SimConfig {
            params: &params,
            eval_ms,
            phases: &phases,
            max_seconds: horizon,
            max_blocks: 50_000_000,
            seed: seed.wrapping_add(i),
            rule,
            launch_delay,
            clock_jitter: jitter,
        };
        let run = difficulty::simulate(&cfg);
        if i == 0 {
            if window {
                out!("run 1, by retarget period:");
            } else {
                out!(
                    "run 1, by reporting interval of {} blocks (ASERT moves the target at every block; each interval shows its first block's):",
                    params.retarget_interval
                );
            }
            out!("  period  first block    day  evals/block  mean interval");
            let n = run.periods.len();
            for (k, q) in run.periods.iter().enumerate() {
                if k < 12 || k + 1 == n {
                    out!(
                        "  {:>6}  {:>11}  {:>5.1}  {:>11.0}  {:>13}{}",
                        k,
                        q.first_height,
                        q.start / day,
                        q.evals_per_block(),
                        human_secs(q.mean_interval()),
                        if q.complete { "" } else { "  (unfinished)" }
                    );
                } else if k == 12 {
                    out!("     ...");
                }
            }
            out!();
        }
        let never = f64::INFINITY;
        first_retarget.push(
            run.periods
                .iter()
                .find(|q| q.complete)
                .map_or(never, |q| q.end),
        );
        // The first block after the last change, and the blocks before it.
        let changed = run.times.partition_point(|&t| t <= last_change);
        first_block.push(run.times.get(changed).map_or(never, |t| t - last_change));
        // Measured to the horizon: a stalled run keeps waiting too.
        gap.extend(run.longest_gap(last_change, horizon));
        match run.settled(&params, last_change) {
            Some(q) => {
                settled_after.push(q.start - last_change);
                settled_height.push(q.first_height as f64);
                settled_blocks.push((q.first_height as usize).saturating_sub(changed) as f64);
                settled_coins.push(
                    (difficulty::issued_before(&params, q.first_height)
                        - difficulty::issued_before(&params, (changed as u32).max(1)))
                        as f64,
                );
            }
            None => settled_after.push(never),
        }
        longest.extend(run.longest_period());
        rec.add(&run, &cfg, last_change, sustain, None);
        // Under ASERT the first target change is the first block whose
        // target differs from its parent's (set when the parent was
        // published).
        first_change.push(
            (2..run.targets.len())
                .find(|&h| run.targets[h] != run.targets[h - 1])
                .map_or(f64::INFINITY, |h| run.times[h - 1]),
        );
        stalled += run.stalled as u64;
        held += run.held as u64;
        lead = lead.max(run.max_lead);
    }
    let n_settled = settled_height.len();
    out!(
        "over {runs} runs, median [5% to 95%]; a run that never got there counts as beyond the horizon:"
    );
    if window {
        out!(
            "  first retarget after          {}",
            spread(&mut first_retarget, &human_secs)
        );
        out!(
            "  settled ({:.0} to {:.0} s blocks)  {} after {since}; {n_settled} of {runs} runs settled",
            0.75 * spacing,
            spacing * 4.0 / 3.0,
            spread(&mut settled_after, &human_secs),
        );
    } else {
        out!(
            "  first target change after     {}",
            spread(&mut first_change, &human_secs)
        );
    }
    if last_change > 0.0 {
        out!(
            "  first block after {since}     {}",
            spread(&mut first_block, &human_secs)
        );
    }
    if gap.is_empty() {
        out!("  longest wait for a block after {since}: no time observed after it");
    } else {
        out!(
            "  longest wait for a block after {since}: {}",
            spread(&mut gap, &human_secs)
        );
    }
    let finished = longest.len();
    if !window {
        // Periods, settling and their coins are the window rule's; ASERT's
        // recovery is in the expected-interval summary below.
    } else if finished == 0 {
        out!("  longest finished period       none finished");
    } else {
        out!(
            "  longest finished period       {}, among the {finished} of {runs} runs that finished one",
            spread(&mut longest, &human_secs)
        );
    }
    if window {
        out!("among the {n_settled} runs that settled:");
        out!(
            "  settled at block              {}",
            spread(&mut settled_height, &|x| format!("{x:.0}"))
        );
        out!(
            "  blocks mined until settled    {}",
            spread(&mut settled_blocks, &|x| format!("{x:.0}"))
        );
        out!(
            "  coins mined until settled     {}",
            spread(&mut settled_coins, &|x| format!(
                "{:.0} BQP ({:.3}% of supply)",
                x / bqpcoin::tx::COIN as f64,
                100.0 * x / supply
            ))
        );
    }
    out!(
        "timestamps ahead of real time up to {}; {held} blocks held for being over 2 h ahead",
        human_secs(lead)
    );
    out!("stalled (no cores left within the horizon): {stalled} of {runs} runs");
    rec.print(&since, sustain, spacing);
}

/// One cell of `difficulty-sim --compare`: a rule on a schedule.
struct Cell {
    params: Params,
    rule: bqpcoin::difficulty::Rule,
    phases: Vec<bqpcoin::difficulty::Phase>,
    since: f64,
    launch_delay: u64,
    jitter: u64,
    /// Blocks per day are counted from here (seconds) if given; otherwise
    /// from the first in-band stretch.
    window_from: Option<f64>,
}

/// `bqpcoin difficulty-sim --compare`: the window rules and ASERT at four
/// half-lives over a fixed set of scenarios, as Markdown tables
/// (ARCHITECTURE §4, "ASERT"). Cells run in parallel; each is seeded the
/// same way, so the output is reproducible.
fn difficulty_compare(base: &Params, eval_ms: f64, days: Option<f64>, runs: u64, seed: u64) {
    use bqpcoin::difficulty::{self, Anchor, Phase, Rule, SimConfig};
    let days = days.unwrap_or(365.0);
    // The drops come at day 30 and the steady figures are counted from day
    // 31, so shorter or fractional horizons would compare nothing.
    if days < 60.0 || days.fract() != 0.0 {
        arg_error(format!(
            "difficulty-sim --compare: --days must be a whole number of at least 60 (its drops come at day 30), not {days}"
        ));
    }
    let (day, horizon, sustain) = (86_400.0, days * 86_400.0, 7.0 * 86_400.0);
    let spacing = base.target_spacing_secs as f64;
    let ideal_day = day / spacing;
    let phase = |d: f64, cores: f64| Phase {
        from_seconds: d * day,
        cores,
    };
    let calibrated = difficulty::evals_per_block(base.genesis_target) * eval_ms / 1000.0 / spacing;
    let asert = |h: u64| Rule::Asert {
        half_life: h * 3600,
        anchor: Anchor::FirstBlock,
    };
    let rules: Vec<(&str, u32, Rule)> = vec![
        ("2,016-block window", 2016, Rule::Window),
        ("144-block window", 144, Rule::Window),
        ("ASERT, 6 h", base.retarget_interval, asert(6)),
        ("ASERT, 12 h", base.retarget_interval, asert(12)),
        ("ASERT, 24 h", base.retarget_interval, asert(24)),
        ("ASERT, 48 h", base.retarget_interval, asert(48)),
    ];
    let with = |interval: u32, floor: Option<u64>| {
        let mut p = base.clone();
        p.retarget_interval = interval;
        if let Some(e) = floor {
            p.pow_limit = u128::MAX / e as u128;
        }
        p
    };
    let floor_now = difficulty::evals_per_block(base.pow_limit).round() as u64;
    let departures = [
        (100.0, "1,000 → 100 cores at day 30 (−90%)"),
        (10.0, "1,000 → 10 (−99%)"),
        (1.0, "1,000 → 1 (−99.9%)"),
    ];
    let launches = [
        (1000.0, "1,000 cores"),
        (0.1, "0.1 cores"),
        (0.01, "0.01 cores"),
    ];
    let intermittent = difficulty::daily_bursts(days, 100.0, 6.0, 1.0);
    let floors = [256, 16, 1];
    // Every cell, in print order.
    let mut cells = vec![];
    let cell = |params: Params, rule, phases: Vec<Phase>, since: f64, launch_delay, jitter| Cell {
        params,
        rule,
        phases,
        since,
        launch_delay,
        jitter,
        window_from: None,
    };
    // Steady and intermittent blocks per day are counted over the same
    // explicit window for every rule: days 31 to the horizon, after any
    // launch transient.
    let observed = Some(30.0 * day);
    for &(cores, _) in &departures {
        for &(_, iv, rule) in &rules {
            cells.push(cell(
                with(iv, None),
                rule,
                vec![phase(0.0, 1000.0), phase(30.0, cores)],
                30.0 * day,
                0,
                0,
            ));
        }
    }
    for &(cores, _) in &launches {
        for &(_, iv, rule) in &rules {
            cells.push(cell(
                with(iv, None),
                rule,
                vec![phase(0.0, cores)],
                0.0,
                0,
                0,
            ));
        }
    }
    for jitter in [0, 600, 3600] {
        for &(_, iv, rule) in &rules {
            cells.push(Cell {
                window_from: observed,
                ..cell(
                    with(iv, None),
                    rule,
                    vec![phase(0.0, calibrated)],
                    0.0,
                    0,
                    jitter,
                )
            });
        }
    }
    for &(_, iv, rule) in &rules {
        cells.push(Cell {
            window_from: observed,
            ..cell(with(iv, None), rule, intermittent.clone(), 0.0, 0, 0)
        });
    }
    let floor_rules = [&rules[0], &rules[3]];
    for &&(_, iv, rule) in &floor_rules {
        for &f in &floors {
            cells.push(cell(
                with(iv, Some(f)),
                rule,
                vec![phase(0.0, calibrated), phase(30.0, 0.01)],
                30.0 * day,
                0,
                0,
            ));
            cells.push(cell(
                with(iv, Some(f)),
                rule,
                vec![phase(0.0, 0.01)],
                0.0,
                0,
                0,
            ));
        }
    }
    let anchors = [
        (Anchor::FirstBlock, "block 1"),
        (Anchor::Genesis, "genesis"),
    ];
    let delays = [(0u64, "none"), (86_400, "1 day"), (30 * 86_400, "30 days")];
    for &(a, _) in &anchors {
        for &(d, _) in &delays {
            let rule = Rule::Asert {
                half_life: 12 * 3600,
                anchor: a,
            };
            cells.push(cell(
                with(base.retarget_interval, None),
                rule,
                vec![phase(0.0, calibrated)],
                0.0,
                d,
                0,
            ));
        }
    }
    // Run them, a cell per worker at a time.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Recoveries>>> =
        cells.iter().map(|_| Default::default()).collect();
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(c) = cells.get(i) else { break };
                    let mut rec = Recoveries::default();
                    for r in 0..runs {
                        let cfg = SimConfig {
                            params: &c.params,
                            eval_ms,
                            phases: &c.phases,
                            max_seconds: horizon,
                            max_blocks: 50_000_000,
                            seed: seed.wrapping_add(r),
                            rule: c.rule,
                            launch_delay: c.launch_delay,
                            clock_jitter: c.jitter,
                        };
                        rec.add(
                            &difficulty::simulate(&cfg),
                            &cfg,
                            c.since,
                            sustain,
                            c.window_from,
                        );
                    }
                    *results[i].lock().unwrap() = Some(rec);
                }
            });
        }
    });
    let mut out: std::collections::VecDeque<Recoveries> = results
        .into_iter()
        .map(|m| m.into_inner().unwrap().unwrap())
        .collect();
    // Median, with the 95th percentile in brackets when it differs.
    let mp = |v: &mut Vec<f64>, f: &dyn Fn(f64) -> String| -> String {
        if v.is_empty() {
            return "—".into();
        }
        v.sort_by(f64::total_cmp);
        let q = |x: f64| v[((v.len() - 1) as f64 * x).round() as usize];
        let show = |x: f64| {
            if x.is_infinite() {
                "never".to_string()
            } else {
                f(x)
            }
        };
        let (m, hi) = (show(q(0.5)), show(q(0.95)));
        if m == hi { m } else { format!("{m} ({hi})") }
    };
    let count = |x: f64| format!("{x:.0}");
    out!(
        "difficulty-sim --compare: {}, {} s blocks, genesis {:.0} evaluations a block ({calibrated:.2} cores at {eval_ms} ms), floor {floor_now}.",
        base.network,
        base.target_spacing_secs,
        difficulty::evals_per_block(base.genesis_target)
    );
    out!(
        "{runs} runs a cell, {days} days each. Medians, 95th percentile in brackets; \"in band\": the expected block interval within 450–800 s at the hash rate then mining; \"7-day stretch\": the first time it then stays in band for 7 days on end, which says nothing about afterwards (\"left the band again after\" and \"time out of band after\" do). ASERT anchored at block 1, as consensus has it (rules version 8); the window rows are the rule before it.\n"
    );
    out!("**Miners leaving** (1,000 cores from launch; time after the drop):\n");
    for &(_, title) in &departures {
        out!("_{title}_\n");
        out!(
            "| Rule | first block | in band | 7-day stretch starts | left the band again after | time out of band after | longest wait | blocks in 30 days (ideal {:.0}) |",
            30.0 * ideal_day
        );
        out!("|---|---:|---:|---:|---:|---:|---:|---:|");
        for &(name, _, _) in &rules {
            let mut r = out.pop_front().unwrap();
            let started = r.blocks_until.len();
            out!(
                "| {name} | {} | {} | {} | {} | {} | {} | {} |",
                mp(&mut r.first_block, &human_secs),
                mp(&mut r.first, &human_secs),
                mp(&mut r.sustained, &human_secs),
                if started == 0 {
                    "—".into()
                } else {
                    format!("{} of {started}", r.left)
                },
                mp(&mut r.out_share, &|x| format!("{:.2}%", 100.0 * x)),
                mp(&mut r.wait, &human_secs),
                mp(&mut r.blocks_30, &count)
            );
        }
        out!();
    }
    out!("**Launching at the wrong size** (genesis assumes {calibrated:.2} cores):\n");
    for &(_, title) in &launches {
        out!("_{title} from the start_\n");
        out!(
            "| Rule | 7-day stretch starts | blocks until it starts | blocks in the first day (ideal {ideal_day:.0}) | blocks in the first 30 days | longest wait |"
        );
        out!("|---|---:|---:|---:|---:|---:|");
        for &(name, _, _) in &rules {
            let mut r = out.pop_front().unwrap();
            out!(
                "| {name} | {} | {} | {} | {} | {} |",
                mp(&mut r.sustained, &human_secs),
                mp(&mut r.blocks_until, &count),
                mp(&mut r.blocks_1, &count),
                mp(&mut r.blocks_30, &count),
                mp(&mut r.wait, &human_secs)
            );
        }
        out!();
    }
    let daily = |r: &Recoveries| {
        r.daily_stats()
            .map_or("—".into(), |(m, sd)| format!("{m:.1} ± {sd:.1}"))
    };
    let steady: Vec<Vec<Recoveries>> = (0..3)
        .map(|_| (0..rules.len()).map(|_| out.pop_front().unwrap()).collect())
        .collect();
    let mut inter: Vec<Recoveries> = (0..rules.len()).map(|_| out.pop_front().unwrap()).collect();
    out!(
        "**Steady state and timestamps** and **intermittent mining** (100 cores for 6 hours a day, 1 core otherwise): blocks per day over days 31 to {days} for every rule, mean ± sd (ideal {ideal_day:.0}; a steady Poisson rate alone gives ± {:.1}), and separately over the whole run including the launch transient:\n",
        ideal_day.sqrt()
    );
    out!(
        "| Rule | steady {calibrated:.2} cores | clocks ± 600 s | clocks ± 3,600 s | intermittent | intermittent, whole run | intermittent: longest wait |"
    );
    out!("|---|---:|---:|---:|---:|---:|---:|");
    let whole = |r: &Recoveries| {
        mean_sd(&r.daily_all).map_or("—".into(), |(m, sd)| format!("{m:.1} ± {sd:.1}"))
    };
    for (i, &(name, _, _)) in rules.iter().enumerate() {
        out!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            daily(&steady[0][i]),
            daily(&steady[1][i]),
            daily(&steady[2][i]),
            daily(&inter[i]),
            whole(&inter[i]),
            mp(&mut inter[i].wait, &human_secs)
        );
    }
    out!("\n**The floor** (the easiest target, in evaluations a block):\n");
    out!(
        "| Rule | floor | {calibrated:.2} → 0.01 cores at day 30: 7-day stretch starts | longest wait | launch at 0.01 cores: 7-day stretch starts |"
    );
    out!("|---|---:|---:|---:|---:|");
    for &&(name, _, _) in &floor_rules {
        for &f in &floors {
            let mut drop = out.pop_front().unwrap();
            let mut tiny = out.pop_front().unwrap();
            out!(
                "| {name} | {f} | {} | {} | {} |",
                mp(&mut drop.sustained, &human_secs),
                mp(&mut drop.wait, &human_secs),
                mp(&mut tiny.sustained, &human_secs)
            );
        }
    }
    out!(
        "\n**Launch delay** (ASERT, 12 h, a steady {calibrated:.2} cores; mining starts this long after the genesis timestamp):\n"
    );
    out!(
        "| Anchor | delay | blocks in the first day (ideal {ideal_day:.0}) | blocks in the first 30 days (ideal {:.0}) |",
        30.0 * ideal_day
    );
    out!("|---|---|---:|---:|");
    for &(_, a) in &anchors {
        for &(_, d) in &delays {
            let mut r = out.pop_front().unwrap();
            out!(
                "| {a} | {d} | {} | {} |",
                mp(&mut r.blocks_1, &count),
                mp(&mut r.blocks_30, &count)
            );
        }
    }
    assert!(out.is_empty());
}

/// `v`'s median and 5th–95th percentiles (order statistics), with infinite
/// values (an event a run never reached) shown as beyond the horizon.
fn spread(v: &mut [f64], f: &dyn Fn(f64) -> String) -> String {
    if v.is_empty() {
        return "none".into();
    }
    v.sort_by(f64::total_cmp);
    let at = |q: f64| {
        let x = v[((v.len() - 1) as f64 * q).round() as usize];
        if x.is_infinite() {
            "beyond the horizon".to_string()
        } else {
            f(x)
        }
    };
    let (lo, mid, hi) = (at(0.05), at(0.5), at(0.95));
    if lo == hi {
        mid
    } else {
        format!("{mid} [{lo} to {hi}]")
    }
}

/// The rule-independent recovery figures over many runs (see
/// `difficulty::Recovery`): times over every run (unreached: beyond the
/// horizon), block counts among the runs that reached the event.
#[derive(Default)]
struct Recoveries {
    runs: usize,
    first_block: Vec<f64>,
    first: Vec<f64>,
    sustained: Vec<f64>,
    blocks_until: Vec<f64>,
    wait: Vec<f64>,
    blocks_1: Vec<f64>,
    blocks_30: Vec<f64>,
    /// Runs whose expected interval left the band again after their first
    /// in-band stretch began; the share of time out of band after it; the
    /// expected interval furthest from the spacing after it.
    left: usize,
    out_share: Vec<f64>,
    worst: Vec<f64>,
    /// Blocks per whole day over the observation window (an explicit
    /// start, or else from the first in-band stretch, or the change if
    /// there is none) to the horizon, pooled over runs.
    daily: Vec<f64>,
    /// Blocks per whole day over the whole run, launch included.
    daily_all: Vec<f64>,
}

impl Recoveries {
    fn add(
        &mut self,
        run: &bqpcoin::difficulty::Run,
        cfg: &bqpcoin::difficulty::SimConfig,
        since: f64,
        sustain: f64,
        window_from: Option<f64>,
    ) {
        let r = run.recovery(cfg, since, sustain);
        let never = f64::INFINITY;
        self.runs += 1;
        self.first_block.push(r.first_block.unwrap_or(never));
        self.first.push(r.first.unwrap_or(never));
        self.sustained.push(r.sustained.unwrap_or(never));
        self.blocks_until
            .extend(r.blocks_until_sustained.map(f64::from));
        self.wait.extend(r.longest_wait);
        self.blocks_30.extend(r.blocks_30_days.map(f64::from));
        if since + 86_400.0 <= cfg.max_seconds {
            let n = run
                .times
                .iter()
                .skip(1)
                .filter(|&&t| t > since && t <= since + 86_400.0)
                .count();
            self.blocks_1.push(n as f64);
        }
        self.left += (r.left_after == Some(true)) as usize;
        self.out_share.extend(r.time_out_after);
        self.worst.extend(r.worst_after);
        let from = window_from.unwrap_or(since + r.sustained.unwrap_or(0.0));
        let per_day = |from: f64| {
            run.blocks_per_day(from, cfg.max_seconds)
                .into_iter()
                .map(f64::from)
                .collect::<Vec<f64>>()
        };
        self.daily.extend(per_day(from));
        self.daily_all.extend(per_day(0.0));
    }

    /// Mean and standard deviation of blocks per day over the observation
    /// window.
    fn daily_stats(&self) -> Option<(f64, f64)> {
        mean_sd(&self.daily)
    }

    fn print(&mut self, since: &str, sustain: f64, spacing: f64) {
        let sustained = self.blocks_until.len();
        out!(
            "recovery after {since}, by the expected block interval ({:.0} to {:.0} s at the hash rate then mining; a stretch: in band for {} on end):",
            0.75 * spacing,
            spacing * 4.0 / 3.0,
            human_secs(sustain)
        );
        out!(
            "  first block                   {}",
            spread(&mut self.first_block, &human_secs)
        );
        out!(
            "  first in band                 {}",
            spread(&mut self.first, &human_secs)
        );
        out!(
            "  first in-band stretch starts  {}; {sustained} of {} runs",
            spread(&mut self.sustained, &human_secs),
            self.runs
        );
        out!(
            "  blocks until it starts        {}",
            spread(&mut self.blocks_until, &|x| format!("{x:.0}"))
        );
        if sustained > 0 {
            out!(
                "  after it starts: left the band again in {} of {sustained} runs; time out of band {}; furthest excursion (among those) {}",
                self.left,
                spread(&mut self.out_share, &|x| format!("{:.2}%", 100.0 * x)),
                spread(&mut self.worst, &human_secs)
            );
        }
        out!(
            "  longest wait for a block      {}",
            spread(&mut self.wait, &human_secs)
        );
        out!(
            "  blocks in the 30 days after   {} (ideal {:.0})",
            spread(&mut self.blocks_30, &|x| format!("{x:.0}")),
            30.0 * 86_400.0 / spacing
        );
        if let Some((mean, sd)) = self.daily_stats() {
            out!(
                "  blocks per day, after         mean {mean:.1}, sd {sd:.1} (ideal {:.0}; a steady Poisson rate alone gives sd {:.1})",
                86_400.0 / spacing,
                (86_400.0 / spacing).sqrt()
            );
        }
    }
}

/// Mean and (sample) standard deviation, if there are two values or more.
fn mean_sd(v: &[f64]) -> Option<(f64, f64)> {
    let n = v.len() as f64;
    if n < 2.0 {
        return None;
    }
    let mean = v.iter().sum::<f64>() / n;
    let var = v.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / (n - 1.0);
    Some((mean, var.sqrt()))
}

/// Seconds as the largest sensible unit.
fn human_secs(s: f64) -> String {
    if s < 120.0 {
        format!("{s:.1} s")
    } else if s < 7200.0 {
        format!("{:.1} min", s / 60.0)
    } else if s < 172_800.0 {
        format!("{:.1} h", s / 3600.0)
    } else if s < 2.0 * 31_557_600.0 {
        format!("{:.1} days", s / 86_400.0)
    } else {
        format!("{:.1} years", s / 31_557_600.0)
    }
}

fn keygen(scheme: SigScheme) {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).expect("OS randomness unavailable");
    let w = Wallet::from_seed(seed, scheme);
    out!("scheme:  {}", scheme.name());
    out!("seed:    {}", bqpcoin::hash::to_hex(&seed));
    out!("address: {}", w.primary_address());
    out!("\nKeep the seed secret. It is the only thing needed to restore the wallet.");
}

fn params() {
    for p in [Params::mainnet(), Params::testnet(), Params::regtest()] {
        out!("{}", p.network);
        out!("  chain id:          {}", &p.chain_id().to_hex()[..32]);
        out!(
            "  spendable schemes: {:?}",
            p.allowed_schemes
                .iter()
                .map(|s| s.name())
                .collect::<Vec<_>>()
        );
        out!(
            "  max block size:    {} MiB, at most {} signatures",
            p.max_block_bytes / (1024 * 1024),
            p.max_block_signatures
        );
        out!(
            "  block spacing:     {} s, {}",
            p.target_spacing_secs,
            match p.retarget {
                bqpcoin::params::Retarget::Window => format!(
                    "retarget every {} blocks (window, 4× clamp)",
                    p.retarget_interval
                ),
                bqpcoin::params::Retarget::Asert { half_life_secs } => format!(
                    "ASERT at every block, half-life {} h, anchored at block 1",
                    half_life_secs as f64 / 3600.0
                ),
            }
        );
        out!(
            "  PoW:               {} MiB scratchpad, {} sequential SHAKE256 calls",
            p.pow.memory_bytes() / (1024 * 1024),
            p.pow.sequential_hashes()
        );
        out!(
            "  launch difficulty: ~{} PoW evaluations per block (floor ~{})",
            bqpcoin::block::work_for_target(p.genesis_target),
            bqpcoin::block::work_for_target(p.pow_limit)
        );
        out!(
            "  subsidy:           {} BQP, halving every {}",
            p.initial_subsidy / COIN,
            p.halving_interval
        );
        out!(
            "  default port:      {} (RPC {})",
            p.default_port,
            p.default_port + 1
        );
        out!("  default seeds:     {}", p.default_seeds.len());
        out!("  min chain work:    {}", p.min_chain_work);
        let genesis = if p.network != Params::mainnet().network {
            "fixed".to_string()
        } else if bqpcoin::params::MAINNET_GENESIS_FINAL {
            format!("final (time {})", p.genesis_time)
        } else {
            "provisional (launch-day value not set; docs/MAINNET.md)".to_string()
        };
        out!("  genesis:           {genesis}");
    }
    out!("\nsignature schemes:");
    for s in SigScheme::ALL {
        let sig = match s.one_time_signature_len() {
            Some(one_time) => format!("{one_time:>6} B one-time, {} B fallback", s.signature_len()),
            None => format!("{:>6} B", s.signature_len()),
        };
        out!(
            "  {:36} pk {:>3} B   sig {sig}",
            s.name(),
            s.public_key_len()
        );
    }
}

fn demo(scheme: SigScheme, blocks: u32) {
    let params = Params::regtest();
    let t0 = params.genesis_time;
    let mut chain = Chain::new(params);
    let mut pool = Mempool::new();
    out!(
        "network {} | genesis {}",
        chain.params().network,
        &chain.tip().to_hex()[..24]
    );

    let t = Instant::now();
    let alice = Wallet::from_seed([0xA1; 64], scheme);
    let bob = Wallet::from_seed([0xB0; 64], scheme);
    out!("{} keygen x2: {:?}", scheme.name(), t.elapsed());
    out!("alice {}", alice.primary_address());
    out!("bob   {}", bob.primary_address());

    let mine_one = |chain: &mut Chain, pool: &mut Mempool, to: Address| {
        let time = t0 + 600 * (chain.height() as u64 + 1);
        let mut b = build_template(chain, pool, to, time);
        let tries = mine(&mut b, &chain.params().pow, u64::MAX).unwrap();
        let n = b.txs.len();
        let size = b.to_bytes().len();
        let t = Instant::now();
        let r = chain.submit_block(b, None).expect("valid block");
        pool.sync_with_chain(chain)
            .expect("the demo's chain is in memory");
        out!(
            "  block {:>3} {}… {:>2} tx {:>7} B  pow {:>3} evals  validate {:?}  {:?}",
            chain.height(),
            &chain.tip().to_hex()[..16],
            n,
            size,
            tries,
            t.elapsed(),
            r
        );
    };

    out!("\nmining {blocks} blocks to alice…");
    for _ in 0..blocks {
        mine_one(&mut chain, &mut pool, alice.primary_address());
    }
    out!(
        "alice balance {} BQP",
        alice.balance(&chain).expect("in memory") as f64 / COIN as f64
    );

    let t = Instant::now();
    let tx = alice
        .pay(
            &chain,
            bob.primary_address(),
            12 * COIN + 34_567_890,
            20_000,
        )
        .unwrap();
    out!(
        "\nalice -> bob 12.3456789 BQP: {} input(s), {} B, signed in {:?}",
        tx.inputs.len(),
        tx.serialized_size(),
        t.elapsed()
    );
    let t = Instant::now();
    let txid = pool.add(tx, &mut chain).expect("valid tx");
    out!(
        "mempool accepted {}… (verified in {:?})",
        &txid.to_hex()[..16],
        t.elapsed()
    );

    mine_one(&mut chain, &mut pool, alice.primary_address());
    out!(
        "\nalice balance {} BQP",
        alice.balance(&chain).expect("in memory") as f64 / COIN as f64
    );
    out!(
        "bob   balance {} BQP",
        bob.balance(&chain).expect("in memory") as f64 / COIN as f64
    );
    out!("height {} | utxos {}", chain.height(), chain.utxo_count());
}

fn pow_bench(evals: u32) {
    let p = Params::mainnet().pow;
    let mut header = bqpcoin::chain::genesis_block(&Params::mainnet()).header;
    let mut scratch = bqpcoin::pow::Scratchpad::new();
    scratch.pow_hash(&header, &p); // warm up allocation
    let t = Instant::now();
    for i in 0..evals {
        header.nonce = i as u64;
        scratch.pow_hash(&header, &p);
    }
    let per = t.elapsed() / evals;
    out!(
        "mainnet PoW: {} MiB, {} chained SHAKE256 calls -> {:?} per evaluation (one core)",
        p.memory_bytes() / (1024 * 1024),
        p.sequential_hashes(),
        per
    );
}

/// The quantum resource model (`pow_quantum`) for mainnet's PoW, and the
/// trade-off as the PoW shrinks or grows. Everything is read from the
/// configured parameters: the PoW size, the target spacing (the window)
/// and the launch target (the marked fraction).
/// A probability given by its natural log, in scientific notation, also
/// where it is too small for an `f64` (a share that underflows to 0).
fn from_log(ln: f64) -> String {
    if ln == f64::NEG_INFINITY {
        return "0".into();
    }
    let l10 = ln / std::f64::consts::LN_10;
    let e = l10.floor();
    format!("{:.3}e{}", 10f64.powf(l10 - e), e)
}

/// The block race's inputs (`pow-quantum` options).
struct RaceOptions {
    /// The rest of the network's mean seconds per block.
    mean: f64,
    /// Seconds per quantum attempt beyond its Grover iterations.
    overhead: f64,
    /// Identical quantum machines measuring together.
    machines: u32,
    /// Simulated races per optimistic row, to check the closed form (0: none).
    trials: u64,
}

fn pow_quantum(race: RaceOptions) {
    use bqpcoin::pow_quantum::*;
    let params = Params::mainnet();
    let main = params.pow;
    let window = params.target_spacing_secs as f64;
    let eval = bqpcoin::params::MAINNET_POW_EVAL_MS as f64 / 1000.0;
    let p = marked_fraction(params.genesis_target);
    let trials = classical_evaluations_per_core(eval, window);
    out!(
        "mainnet PoW: M = {}, R = {}, {} sequential Keccak-f per evaluation, {eval} s on one core",
        main.memory_blocks,
        main.rounds,
        keccak_calls_per_evaluation(&main)
    );
    out!(
        "launch target: 1 nonce in {:.0}; window: one {window} s block interval",
        1.0 / p
    );
    out!(
        "one core: {trials:.0} evaluations in the window, P(at least one block) = {:.4}\n",
        classical_success(trials, p)
    );
    out!("Fixed window, one measurement (not a block race):");
    for a in [
        QuantumAssumptions::PROJECTED,
        QuantumAssumptions::OPTIMISTIC,
    ] {
        let e = estimate(&main, &a, window);
        out!("{}:", a.name);
        out!(
            "  one Grover iteration {:.1} s (T-depth {:.2e}, Keccak-dominated); {} complete in {window} s",
            e.iteration_seconds,
            e.oracle_t_depth,
            e.iterations_in_window
        );
        out!(
            "  P(block) = {:.4} after all of them, {:.4} at the best stopping point",
            grover_success(e.iterations_in_window, p),
            grover_best_success(e.iterations_in_window, p)
        );
        out!(
            "  in a block race (exponential arrivals, mean {window} s): P(one iteration uninterrupted) = {:.2e}",
            uninterrupted(e.iteration_seconds, window)
        );
        out!(
            "  gate supply and width: T-count {:.2e} per oracle; {:.2e} logical qubits, {:.2e} physical\n",
            e.oracle_t_count,
            e.logical_qubits,
            e.physical_qubits
        );
    }
    let base = (main.memory_blocks.max(1) as f64).log2().round() as u32;
    out!("M = R = 2^k, optimistic hardware, same window and target, one measurement:");
    out!(
        "   k   verify (s)   iterations   P(quantum)   P(quantum, best stop)   P(one core)   logical qubits"
    );
    for r in sweep(
        &main,
        eval,
        window,
        p,
        &QuantumAssumptions::OPTIMISTIC,
        base.saturating_sub(4)..=base + 3,
    ) {
        out!(
            "  {:>2}   {:>10.4}   {:>10}   {:>10.4}   {:>21.4}   {:>11.4}   {:>14.2e}",
            r.log2,
            r.verify_seconds,
            r.iterations,
            r.quantum_success,
            r.quantum_best_success,
            r.classical_success,
            r.logical_qubits
        );
    }
    out!(
        "\nBlock race: the rest of the network finds a block every {} s on average (exponential); \
         a quantum attempt keeps one template, measures after its iterations ({} s overhead each), \
         starts over on a failure, and loses when a competing block comes first. {} machine(s); \
         one core races the same way, one evaluation per attempt.",
        race.mean,
        race.overhead,
        race.machines
    );
    out!(
        "   k   hardware     iterations   attempt (s)   P(attempt)   P(win race)   simulated    P(one core wins)"
    );
    for k in base.saturating_sub(1)..=base + 1 {
        let pp = bqpcoin::pow::PowParams {
            memory_blocks: 1 << k,
            rounds: 1 << k,
        };
        let core = eval * 2f64.powi(k as i32 - base as i32);
        for (n, a) in [
            QuantumAssumptions::OPTIMISTIC,
            QuantumAssumptions::PROJECTED,
        ]
        .iter()
        .enumerate()
        {
            let t = estimate(&pp, a, window).iteration_seconds;
            let b = best_race(t, race.overhead, p, race.mean, race.machines);
            let sim = if race.trials > 0 && n == 0 {
                format!(
                    "{:>10.4}",
                    simulate_race(
                        b.success,
                        b.attempt_seconds,
                        race.mean,
                        race.trials,
                        30 + k as u64
                    )
                )
            } else {
                format!("{:>10}", "-")
            };
            out!(
                "  {:>2}   {:<10}   {:>10}   {:>11.1}   {:>10.4}   {:>11}   {sim}   {:>16.4}",
                k,
                if n == 0 { "optimistic" } else { "projected" },
                b.iterations,
                b.attempt_seconds,
                b.success,
                from_log(b.log_share),
                classical_race_share(core, p, race.mean, 1)
            );
        }
    }
    out!(
        "Each row is a separate race against the same network; difficulty stays fixed. \
         Not modelled: propagation, retargeting, several quantum miners racing each other, \
         gate supply. Hardware timings are assumptions."
    );
}

/// Write a line to standard output, ignoring a closed one: a node run in
/// the background, its output piped to something that exits, must keep
/// running (`println!` panics on a broken pipe). The one-shot commands
/// use `out!` instead, which fails or stops by the command's rule.
macro_rules! say {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

/// The same, for standard error.
macro_rules! warn {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// Set by SIGINT or SIGTERM: the node stops cleanly at its next tick.
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn install_stop_signals() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic, which is
    // async-signal-safe, and it is a valid `extern "C"` function for the
    // whole program.
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

/// Elsewhere, only the `stop` RPC stops a node cleanly.
#[cfg(not(target_os = "linux"))]
fn install_stop_signals() {}

/// `bqpcoin import-chain`: rebuild a chain database written under the
/// previous consensus rules (see [`bqpcoin::chain::import_chain`]).
fn import_chain(args: &[String]) {
    let mut params = Params::regtest();
    let (mut from, mut datadir) = (None, None);
    let mut seen = std::collections::HashSet::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !seen.insert(a.clone()) {
            arg_error(format!("import-chain: {a} given twice"));
        }
        let mut val = || it.next().cloned().unwrap_or_else(|| usage());
        match a.as_str() {
            "--network" => params = Params::by_name(&val()).unwrap_or_else(|| usage()),
            "--from" => from = Some(std::path::PathBuf::from(val())),
            "--datadir" => datadir = Some(std::path::PathBuf::from(val())),
            other => arg_error(format!("import-chain: unknown option {other}")),
        }
    }
    let from = from.unwrap_or_else(|| arg_error("import-chain: --from OLD_DB is required"));
    let datadir = datadir.unwrap_or_else(|| arg_error("import-chain: --datadir DIR is required"));
    let to = datadir.join(bqpcoin::net::node::CHAIN_DB_FILE);
    if let Err(e) = std::fs::create_dir_all(&datadir) {
        eprintln!("import-chain: {}: {e}", datadir.display());
        std::process::exit(1);
    }
    let started = std::time::Instant::now();
    let mut last = std::time::Instant::now();
    let result = bqpcoin::chain::import_chain(params, &from, &to, |h, top| {
        if h == top || last.elapsed().as_secs() >= 10 {
            eprintln!("import-chain: block {h} of {top}");
            last = std::time::Instant::now();
        }
    });
    match result {
        Ok(r) => out!(
            "imported {} blocks in {:.0} s\ntip {}\nutxo digest {} ({} outputs)\nnullifiers {}",
            r.height,
            started.elapsed().as_secs_f64(),
            r.tip.to_hex(),
            r.utxo_digest.to_hex(),
            r.utxos,
            r.nullifiers
        ),
        Err(e) => {
            eprintln!("import-chain: {e}");
            std::process::exit(1);
        }
    }
}

/// `bqpcoin qualify-block`: the end-to-end full-block validation gate
/// (`bqpcoin::qualify`). With `--measure`, the child process that times one
/// block's validation.
fn qualify_block(args: &[String]) {
    use bqpcoin::qualify;
    let mut only: Vec<String> = vec![];
    let (mut dir, mut json, mut cap) = (None, None, None);
    let mut keep = false;
    let (mut measure, mut genesis_time, mut db, mut block) = (false, None, None, None);
    let mut seen = std::collections::HashSet::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a != "--scenario" && !seen.insert(a.clone()) {
            arg_error(format!("qualify-block: {a} given twice"));
        }
        let mut val = || it.next().cloned().unwrap_or_else(|| usage());
        match a.as_str() {
            "--scenario" => {
                let v = val();
                if !qualify::SCENARIO_NAMES.contains(&v.as_str()) {
                    arg_error(format!(
                        "qualify-block: unknown scenario {v} (one of {})",
                        qualify::SCENARIO_NAMES.join(", ")
                    ));
                }
                only.push(v);
            }
            "--dir" => dir = Some(std::path::PathBuf::from(val())),
            "--json" => json = Some(std::path::PathBuf::from(val())),
            "--keep" => keep = true,
            "--max-inputs" => {
                cap = Some(
                    val()
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n > 0)
                        .unwrap_or_else(|| {
                            arg_error("qualify-block: --max-inputs takes a positive number")
                        }),
                )
            }
            "--measure" => measure = true,
            "--genesis-time" => {
                genesis_time = Some(val().parse::<u64>().unwrap_or_else(|_| usage()));
            }
            "--db" => db = Some(std::path::PathBuf::from(val())),
            "--block" => block = Some(std::path::PathBuf::from(val())),
            other => arg_error(format!("qualify-block: unknown option {other}")),
        }
    }
    if measure {
        let (Some(t), Some(db), Some(block)) = (genesis_time, db, block) else {
            arg_error("qualify-block --measure needs --genesis-time, --db and --block");
        };
        match qualify::measure(t, &db, &block) {
            Ok(m) => out!("{}", m.to_json()),
            Err(e) => {
                eprintln!("qualify-block: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let exe = std::env::current_exe().unwrap_or_else(|e| {
        eprintln!("qualify-block: can't find this program's path: {e}");
        std::process::exit(1);
    });
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work = dir
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("bqpcoin-qualify-{}-{stamp}", std::process::id()));
    let started = Instant::now();
    eprintln!("qualify-block: measuring signature verification on this machine");
    let verify_us = qualify::measure_verify(15);
    for (s, us) in qualify::SPENDS.iter().zip(verify_us) {
        eprintln!("  verify one {}: {:.2} ms", s.label(), us / 1e3);
    }
    let params = qualify::qualification_params(0);
    let scenarios = qualify::scenarios(&params, verify_us, cap, &only);
    if scenarios.is_empty() {
        arg_error("qualify-block: no scenario selected");
    }
    for s in &scenarios {
        eprintln!("  block {}: {}", s.name, s.mix.label());
    }
    let full = cap.is_none() && only.is_empty();
    let result = qualify::run(qualify::Options {
        exe,
        dir: work.clone(),
        scenarios,
        progress: Box::new(|m| eprintln!("qualify-block: {m}")),
    });
    if keep {
        eprintln!("qualify-block: kept {}", work.display());
    } else {
        let _ = std::fs::remove_dir_all(&work);
    }
    let outcomes = result.unwrap_or_else(|e| {
        eprintln!("qualify-block: {e}");
        std::process::exit(1);
    });
    let verdict = qualify::verdict(&outcomes, full);
    let cores = outcomes.first().map_or(0, |o| o.all_cores.cores);
    out!(
        "bqpcoin {} ({}), {cores} core(s), {:.0} s in all\n",
        env!("CARGO_PKG_VERSION"),
        option_env!("BQPCOIN_BUILD_COMMIT").unwrap_or("commit unknown"),
        started.elapsed().as_secs_f64()
    );
    out_raw!("{}", qualify::table(&outcomes));
    let gate = qualify::GATE_SECS;
    let line = match verdict {
        qualify::Verdict::Pass => {
            format!("\nPASS: every full block validated within {gate:.0} s on one core.")
        }
        qualify::Verdict::Fail => {
            format!("\nFAIL: a full block took longer than {gate:.0} s on one core.")
        }
        qualify::Verdict::Incomplete if !full => {
            "\nNO VERDICT: not every full block was measured (--scenario or --max-inputs).".into()
        }
        qualify::Verdict::Incomplete => {
            "\nNO VERDICT: the one-core figures need Linux (a process pinned to one CPU).".into()
        }
    };
    out!("{line}");
    if let Some(path) = json {
        let doc = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "build_commit": option_env!("BQPCOIN_BUILD_COMMIT").unwrap_or("unknown"),
            "cores": cores,
            "gate_secs": gate,
            "full": full,
            "verify_one_us": qualify::SPENDS.iter().zip(verify_us).map(|(s, us)| (s.label().to_string(), serde_json::json!(us))).collect::<serde_json::Map<_, _>>(),
            "blocks": outcomes.iter().map(qualify::Outcome::to_json).collect::<Vec<_>>(),
            "verdict": format!("{verdict:?}").to_lowercase(),
        });
        if let Err(e) = std::fs::write(&path, format!("{doc:#}\n")) {
            eprintln!("qualify-block: {}: {e}", path.display());
            std::process::exit(1);
        }
    }
    std::process::exit(match verdict {
        qualify::Verdict::Pass => 0,
        qualify::Verdict::Fail => 1,
        qualify::Verdict::Incomplete => 3,
    });
}

fn run_node(args: &[String]) {
    use bqpcoin::net::node::{Node, NodeConfig};
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::time::Duration;

    let mut params = Params::regtest();
    let mut listen: Option<String> = None;
    let mut connects: Vec<String> = vec![];
    let mut seeds: Vec<String> = vec![];
    let mut max_outbound: Option<usize> = None;
    let mut seed: Option<String> = None;
    let mut datadir: Option<std::path::PathBuf> = None;
    let mut mine_to: Option<Address> = None;
    let mut mine_every = 10u64;
    let mut mine_paused = false;
    let mut pause_if_isolated: Option<u64> = None;
    let mut verbose = false;
    let mut rpc_listen: Option<String> = None;
    let mut snapshot: Option<std::path::PathBuf> = None;
    let mut default_seeds = true;
    let mut seeds_only = false;
    let mut local_peers = false;
    let mut utxo_cache_mib: Option<usize> = None;
    let mut min_chain_work: Option<u128> = None;
    let mut min_relay_rate: Option<bqpcoin::Amount> = None;
    let mut it = args.iter();
    // Every option but the repeatable --connect and --seed may be given
    // once: a second value would silently replace the first.
    let mut seen = std::collections::HashSet::new();
    while let Some(a) = it.next() {
        if !matches!(a.as_str(), "--connect" | "--seed") && !seen.insert(a.clone()) {
            arg_error(format!("node: {a} given twice"));
        }
        let mut val = || it.next().cloned().unwrap_or_else(|| usage());
        match a.as_str() {
            "--network" => params = Params::by_name(&val()).unwrap_or_else(|| usage()),
            "--local-peers" => local_peers = true,
            "--listen" => listen = Some(val()),
            "--connect" => connects.push(val()),
            "--seed" => seeds.push(val()),
            "--no-default-seeds" => default_seeds = false,
            "--seeds-only" => seeds_only = true,
            "--max-outbound" => max_outbound = Some(val().parse().unwrap_or_else(|_| usage())),
            "--identity-seed" => seed = Some(val()),
            "--datadir" => datadir = Some(val().into()),
            "--mine-to" => mine_to = Some(Address::decode(&val()).unwrap_or_else(|| usage())),
            "--mine-every" => mine_every = val().parse().unwrap_or_else(|_| usage()),
            "--mine-paused" => mine_paused = true,
            "--pause-mining-if-isolated" => {
                pause_if_isolated =
                    Some(val().parse().ok().filter(|s| *s > 0).unwrap_or_else(|| {
                        arg_error(
                            "node: --pause-mining-if-isolated takes a whole number of seconds, \
                             at least 1",
                        )
                    }))
            }
            "--verbose" => verbose = true,
            "--rpc" => rpc_listen = Some(val()),
            "--snapshot" => snapshot = Some(val().into()),
            "--utxo-cache" => {
                utxo_cache_mib = Some(val().parse().unwrap_or_else(|_| {
                    arg_error("node: --utxo-cache takes a whole number of MiB")
                }))
            }
            "--min-chain-work" => {
                min_chain_work = Some(val().parse().unwrap_or_else(|_| {
                    arg_error("node: --min-chain-work takes a whole number of PoW evaluations")
                }))
            }
            "--min-relay-rate" => {
                min_relay_rate = Some(val().parse().unwrap_or_else(|_| {
                    arg_error(
                        "node: --min-relay-rate takes a whole number of base units \
                         (per 1,000 bytes)",
                    )
                }))
            }
            _ => usage(),
        }
    }
    // A seeds-only node that listened would be announced after all, and one
    // that can't dial a seed would never have a peer.
    if seeds_only {
        if listen.is_some() {
            arg_error("node: --seeds-only accepts no connections, so it doesn't take --listen");
        }
        if max_outbound == Some(0) {
            arg_error("node: --seeds-only can't reach its seeds with --max-outbound 0");
        }
        if seeds.is_empty() && !(default_seeds && !params.default_seeds.is_empty()) {
            arg_error("node: --seeds-only needs at least one --seed NODEID@HOST:PORT");
        }
    }
    if pause_if_isolated.is_some() && mine_to.is_none() {
        arg_error("node: --pause-mining-if-isolated needs --mine-to");
    }
    let resolve = |s: &str| -> SocketAddr {
        s.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .unwrap_or_else(|| panic!("cannot resolve {s}"))
    };

    if let Some(f) = &snapshot {
        if !params.network.ends_with("regtest") {
            warn!(
                "--snapshot is for regtest only: a network's snapshot root is a consensus parameter"
            );
            std::process::exit(2);
        }
        let bytes = std::fs::read(f).unwrap_or_else(|e| panic!("cannot read {}: {e}", f.display()));
        let entries = bqpcoin::claim_tool::decode_snapshot(&bytes)
            .unwrap_or_else(|e| panic!("bad snapshot file: {e:?}"));
        params.snapshot_root = Some(bqpcoin::snapshot::snapshot_root(&entries));
    }
    let scheme = params.p2p_identity_scheme;
    let identity = match (&seed, &datadir) {
        (Some(s), _) => KeyPair::from_seed(scheme, s.as_bytes()),
        (None, Some(d)) => bqpcoin::net::node::load_or_create_identity(d, &params)
            .unwrap_or_else(|e| panic!("cannot load identity from {}: {e}", d.display())),
        (None, None) => KeyPair::generate(scheme),
    };
    let mut cfg = NodeConfig::new(params.clone(), identity);
    cfg.seeds_only = seeds_only;
    cfg.listen = (!seeds_only).then(|| {
        resolve(
            listen
                .as_deref()
                .unwrap_or(&format!("127.0.0.1:{}", params.default_port)),
        )
    });
    let requested_port = cfg.listen.map(|a| a.port());
    cfg.verbose = verbose;
    cfg.data_dir = datadir.clone();
    // Several nodes of a public network on one machine (a rehearsal):
    // accept loopback and private addresses, and drop the one-outbound-
    // per-network-group rule, which would otherwise allow one loopback peer.
    if local_peers {
        cfg.allow_local_peers();
    }
    let peer_spec = |c: &str| -> (Option<Address>, SocketAddr) {
        match c.split_once('@') {
            Some((id, hp)) => (
                Some(Address::decode(id).unwrap_or_else(|| usage())),
                resolve(hp),
            ),
            None => (None, resolve(c)),
        }
    };
    // The operator's --seed entries replace the network's defaults;
    // --no-default-seeds leaves none. IP literals are pinned now; names are
    // resolved by the node when it needs seeds (and again later), so DNS
    // that is down at start doesn't leave it isolated.
    let chosen = bqpcoin::net::seeds::choose(params.default_seeds, &seeds, default_seeds)
        .unwrap_or_else(|e| {
            warn!("bad seed: {e}");
            std::process::exit(2)
        });
    for spec in &chosen {
        match spec.literal() {
            Some(addr) => cfg.seeds.push((addr, spec.node_id)),
            None => cfg.seed_names.push(spec.clone()),
        }
    }
    if let Some(mib) = utxo_cache_mib {
        cfg.cache_caps.utxos = mib.saturating_mul(1 << 20) / bqpcoin::chain::UTXO_CACHE_ENTRY_BYTES;
    }
    if let Some(w) = min_chain_work {
        cfg.min_chain_work = w;
    }
    if let Some(rate) = min_relay_rate {
        cfg.min_relay_rate = rate;
    }
    if let Some(n) = max_outbound {
        cfg.set_max_outbound(n);
    }
    cfg.pause_mining_if_isolated = pause_if_isolated.map(Duration::from_secs);
    let node_seeds = match (seeds.is_empty(), default_seeds) {
        (false, _) => format!("{} given", chosen.len()),
        (true, true) => format!("{} default", chosen.len()),
        (true, false) => "none (--no-default-seeds)".to_string(),
    };
    if cfg.params.network == Params::mainnet().network && !bqpcoin::params::MAINNET_GENESIS_FINAL {
        eprintln!(
            "warning: mainnet's genesis time and message are provisional (not yet launched; \
             docs/MAINNET.md): this node's chain is not the launched mainnet"
        );
    }
    let node = std::sync::Arc::new(Node::start(cfg).expect("failed to start node"));
    install_stop_signals();
    let mut rpc = datadir.as_ref().map(|d| {
        // By default the RPC takes the port after the P2P one, so nodes
        // given distinct --listen ports get distinct RPC ports too (an
        // ephemeral P2P port gets an ephemeral RPC port), and one that
        // doesn't listen gets the port after the network's usual one. The
        // address is recorded in the data directory, where the client finds
        // it.
        let p2p_port = node.local_addr().map_or(params.default_port, |a| a.port());
        let rpc_port = match requested_port {
            Some(0) => 0,
            _ => p2p_port.checked_add(1).unwrap_or(0),
        };
        let listen = resolve(
            rpc_listen
                .as_deref()
                .unwrap_or(&format!("127.0.0.1:{rpc_port}")),
        );
        let server = bqpcoin::rpc::RpcServer::start(
            node.clone(),
            d,
            listen,
            bqpcoin::wallet_file::KdfParams::DEFAULT,
        )
        .unwrap_or_else(|e| panic!("cannot start the RPC on {listen}: {e}"));
        say!("rpc       {}", server.local_addr());
        server
    });
    say!("network   {}", params.network);
    say!("seeds     {}", node_seeds);
    say!("node id   {}", node.node_id());
    match node.local_addr() {
        Some(a) => say!("listening {a}"),
        None => say!("listening no (--seeds-only)"),
    }
    match &datadir {
        Some(d) => say!("datadir   {}", d.display()),
        None if seed.is_none() => {
            say!("(in-memory node with a random identity; pass --datadir to persist both)")
        }
        None => say!("(in-memory node; pass --datadir to persist the chain)"),
    }

    for c in &connects {
        let (expected, addr) = peer_spec(c);
        match node.connect(addr, expected) {
            Ok(p) => say!("connected to {} as {}", p.addr, p.identity),
            Err(e) => warn!("connect {c} failed: {e}"),
        }
    }

    // --mine-to mines on the node's own miner thread, so the control loop
    // below keeps answering a stop request during a search. The search
    // checks for shutdown, a new tip and a control change (`setmining`,
    // `--mine-paused`) before every PoW evaluation.
    if mine_paused && mine_to.is_none() {
        arg_error("node: --mine-paused needs --mine-to".to_string());
    }
    if let Some(to) = mine_to {
        node.start_miner(to, Duration::from_secs(mine_every), mine_paused);
    }

    let mut last_status = Instant::now() - Duration::from_secs(3600);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        // A clean stop (Ctrl-C, SIGTERM, or the `stop` RPC): the RPC stops
        // first (its open connections closed and drained), then the node
        // (admission stopped, peers and threads gone, one final mempool
        // save, the database closed). A failed final save is an error exit.
        if STOP.load(std::sync::atomic::Ordering::SeqCst)
            || rpc.as_ref().is_some_and(|r| r.stop_requested())
        {
            say!("stopping");
            // The miner gives up within one PoW evaluation (or 20 ms of its
            // wait between blocks); it is joined before the node stops, so
            // nothing of it outlives the database.
            node.stop_miner();
            if let Some(mut r) = rpc.take() {
                r.shutdown();
            }
            match node.shutdown() {
                Ok(()) => {
                    say!("stopped");
                    std::process::exit(0);
                }
                Err(e) => {
                    warn!("saving the mempool failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if last_status.elapsed() >= Duration::from_secs(10) {
            last_status = Instant::now();
            let (h, tip) = node.tip();
            let pool = node.with_state(|s| s.mempool.len());
            let peers = node.peers();
            let outbound = peers.iter().filter(|p| !p.inbound).count();
            say!(
                "height {h:>6}  tip {}…  peers {} out / {} in  known {}  mempool {pool}",
                &tip.to_hex()[..16],
                outbound,
                peers.len() - outbound,
                node.known_addresses()
            );
        }
    }
}

/// The wallet, co-signing and claim commands: clients of a running node's
/// RPC.
mod client {
    use bqpcoin::rpc::{self, RpcError};
    use bqpcoin::*;
    use serde_json::{Value, json};
    use std::io::Read;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::path::PathBuf;

    fn die(msg: impl std::fmt::Display) -> ! {
        eprintln!("error: {msg}");
        std::process::exit(1)
    }

    struct Conn {
        addr: SocketAddr,
        cookie: String,
    }

    impl Conn {
        fn call(&self, method: &str, params: Value) -> Value {
            rpc::call(self.addr, &self.cookie, method, params)
                .unwrap_or_else(|e: RpcError| die(format!("{} (code {})", e.message, e.code)))
        }
    }

    /// Take the common options (--datadir, --rpc, --network) and the
    /// command's own flags with values; the rest are positional.
    struct Args {
        positional: Vec<String>,
        flags: std::collections::HashMap<String, String>,
        switches: std::collections::HashSet<String>,
    }

    fn parse(args: &[String], with_value: &[&str], switches: &[&str]) -> Args {
        let mut a = Args {
            positional: vec![],
            flags: Default::default(),
            switches: Default::default(),
        };
        let mut it = args.iter();
        while let Some(x) = it.next() {
            let name = x.as_str();
            if ["--datadir", "--rpc", "--network"].contains(&name) || with_value.contains(&name) {
                let v = it
                    .next()
                    .unwrap_or_else(|| die(format!("{name} needs a value")));
                // A second value would silently replace the first.
                if a.flags.insert(name.to_string(), v.clone()).is_some() {
                    die(format!("{name} given twice"));
                }
            } else if switches.contains(&name) {
                if !a.switches.insert(name.to_string()) {
                    die(format!("{name} given twice"));
                }
            } else if name.starts_with("--") {
                die(format!("unknown option {name}"))
            } else {
                a.positional.push(x.clone());
            }
        }
        a
    }

    /// Every positional argument must be one the command takes: an extra
    /// one is an error, never ignored (`send ADDR 1.0 base` must not send
    /// 1 BQP, nor `--fee 1.0 base` pay 1 BQP). `min` and `max` bound the
    /// command's positionals (its subcommand included; `max` `None` for no
    /// limit). Checked before anything is sent.
    fn arity(a: &Args, min: usize, max: Option<usize>, usage: &str) {
        let n = a.positional.len();
        if let Some(m) = max
            && n > m
        {
            die(format!(
                "unexpected argument {:?} (a unit goes with its number, like 1.0bqp or 2000base); usage: {usage}",
                a.positional[m]
            ));
        }
        if n < min {
            die(format!("missing arguments; usage: {usage}"));
        }
    }

    /// Refuse an option the command (or subcommand) doesn't take, before
    /// anything connects: a command family parses all its members'
    /// options, so `wallet create --seed-file F` would otherwise create a
    /// fresh wallet, ignoring the seed. `--datadir`, `--rpc` and
    /// `--network` go with every command.
    fn options(a: &Args, allowed: &[&str], what: &str) {
        for name in a.flags.keys().chain(a.switches.iter()) {
            if !["--datadir", "--rpc", "--network"].contains(&name.as_str())
                && !allowed.contains(&name.as_str())
            {
                die(format!("{what} doesn't take {name}"));
            }
        }
    }

    /// The options and positional counts of a subcommand of `wallet`,
    /// `descriptor` or `partial` (its own name included), with its usage.
    fn sub_arity(command: &str, a: &Args) {
        let Some(sub) = a.positional.first() else {
            return;
        };
        let allowed: &[&str] = match (command, sub.as_str()) {
            ("wallet", "create") => &["--scheme"],
            ("wallet", "restore") => &["--seed-file", "--keys", "--scheme"],
            ("wallet", "rescan") => &["--keys"],
            ("descriptor", "sweep") => &["--fee"],
            ("descriptor", "preimage") => &["--preimage-file"],
            ("partial", "finalize") => &["--no-broadcast"],
            _ => &[],
        };
        options(a, allowed, &format!("{command} {sub}"));
        let (min, max, usage): (usize, Option<usize>, &str) = match (command, sub.as_str()) {
            ("wallet", "unlock") => (1, Some(2), "wallet unlock [SECONDS]"),
            ("wallet", "restore") | ("descriptor", "preimage") => return, // own message
            ("wallet", _) => (1, Some(1), "wallet COMMAND (no further arguments)"),
            ("descriptor", "import") => (2, Some(2), "descriptor import DESCRIPTOR"),
            ("descriptor", "sweep") => (3, Some(3), "descriptor sweep OUTPOINT ADDRESS [--fee N]"),
            ("descriptor", _) => (1, Some(1), "descriptor COMMAND (no further arguments)"),
            ("partial", "create") => (3, Some(3), "partial create INPUTS OUTPUTS"),
            ("partial", "release") => (3, Some(3), "partial release P INPUT"),
            ("partial", "combine") => (2, None, "partial combine P P..."),
            ("partial", _) => (2, Some(2), "partial COMMAND P"),
            _ => return,
        };
        arity(a, min, max, usage);
    }

    fn connect(a: &Args) -> Conn {
        let params = match a.flags.get("--network") {
            None => Params::regtest(),
            Some(n) => Params::by_name(n).unwrap_or_else(|| die(format!("unknown network {n}"))),
        };
        let datadir: PathBuf = a
            .flags
            .get("--datadir")
            .map(PathBuf::from)
            .unwrap_or_else(|| die("--datadir is needed to find the node's RPC cookie"));
        let cookie = rpc::read_cookie(&datadir).unwrap_or_else(|e| {
            die(format!(
                "no RPC cookie in {} (is the node running with this --datadir?): {e}",
                datadir.display()
            ))
        });
        // --rpc if given, else where the node recorded its RPC in the data
        // directory. A missing, unreadable or malformed record is an error,
        // never a guess at a default port: another node's listener there
        // would receive this cookie and the request.
        let addr = match a.flags.get("--rpc") {
            Some(spec) => spec
                .to_socket_addrs()
                .ok()
                .and_then(|mut x| x.next())
                .unwrap_or_else(|| die(format!("cannot resolve {spec}"))),
            None => rpc::read_rpc_addr(&datadir).unwrap_or_else(|e| {
                die(format!(
                    "cannot read the node's RPC address from {} ({e}); is the node running \
                     with this --datadir? (--rpc HOST:PORT overrides)",
                    datadir.join(rpc::RPC_ADDR_FILE).display()
                ))
            }),
        };
        let conn = Conn { addr, cookie };
        // The node must be on the network asked for (regtest unless
        // --network says otherwise) before anything is sent to it.
        let info = rpc::call(addr, &conn.cookie, "getinfo", json!([])).unwrap_or_else(|e| {
            die(format!(
                "cannot reach the node's RPC at {addr} (is the node running?): {} (code {})",
                e.message, e.code
            ))
        });
        if info["network"].as_str() != Some(params.network) {
            die(format!(
                "the node at {addr} is on {}, not {}: pass --network to match",
                info["network"], params.network
            ));
        }
        // The same name isn't enough: after a reset (a new genesis under
        // the same name) an old node's wallet would sign on the old chain.
        // The chain ID commits to the genesis.
        let want = params.chain_id().to_hex();
        if info["chain_id"].as_str() != Some(want.as_str()) {
            die(format!(
                "the node at {addr} runs {} with another genesis (chain ID {}, expected {}): \
                 it predates or postdates a reset of that network",
                params.network, info["chain_id"], want
            ));
        }
        conn
    }

    fn pos(a: &Args, i: usize, what: &str) -> String {
        a.positional
            .get(i)
            .cloned()
            .unwrap_or_else(|| die(format!("missing {what}")))
    }

    fn amount(s: &str) -> u64 {
        bqpcoin::amount::parse_amount(s).unwrap_or_else(|e| die(e))
    }

    /// A partial transaction argument: hex, @FILE, or - for stdin.
    fn partial_arg(s: &str) -> String {
        let text = if s == "-" {
            let mut t = String::new();
            std::io::stdin()
                .read_to_string(&mut t)
                .unwrap_or_else(|e| die(e));
            t
        } else if let Some(f) = s.strip_prefix('@') {
            std::fs::read_to_string(f).unwrap_or_else(|e| die(format!("{f}: {e}")))
        } else {
            s.to_string()
        };
        text.trim().to_string()
    }

    /// The next line of standard input, for a secret: never an argument,
    /// which shell history and the process list would keep. (Typed at a
    /// terminal it is echoed; pipe it in, or use the file options.)
    fn secret_line(prompt: &str) -> String {
        eprint!("{prompt}: ");
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .unwrap_or_else(|e| die(e));
        eprintln!();
        line.trim_end_matches(['\r', '\n']).to_string()
    }

    /// A secret from `--<name>-file FILE` if given, else standard input.
    fn secret(a: &Args, file_flag: &str, prompt: &str) -> String {
        match a.flags.get(file_flag) {
            Some(f) => std::fs::read_to_string(f)
                .unwrap_or_else(|e| die(format!("{f}: {e}")))
                .trim()
                .to_string(),
            None => secret_line(prompt),
        }
    }

    fn passphrase() -> String {
        if let Ok(p) = std::env::var("BQPCOIN_PASSPHRASE") {
            return p;
        }
        secret_line("passphrase")
    }

    fn json_arg(s: &str, what: &str) -> Value {
        serde_json::from_str(s).unwrap_or_else(|e| die(format!("{what}: bad JSON: {e}")))
    }

    fn print(v: &Value) {
        match v {
            Value::String(s) => out!("{s}"),
            Value::Null => {}
            v => out!("{}", serde_json::to_string_pretty(v).unwrap()),
        }
    }

    pub fn run(command: &str, args: &[String]) {
        match command {
            "rpc" => {
                let a = parse(args, &[], &[]);
                let method = pos(&a, 0, "METHOD");
                // Secret parameters never as arguments: these must be `-`,
                // read (one per line, in order) from standard input.
                let secret_at: &[usize] = match method.as_str() {
                    "createwallet" | "walletpassphrase" | "addpreimage" => &[0],
                    "restorewallet" => &[0, 1],
                    _ => &[],
                };
                for &i in secret_at {
                    if a.positional.get(i + 1).is_some_and(|x| x != "-") {
                        die(format!(
                            "{method}: give parameter {} as - and its value on standard input",
                            i + 1
                        ));
                    }
                }
                // Each argument as JSON if it parses, else as a string; `-`
                // reads a string from standard input.
                let params: Vec<Value> = a.positional[1..]
                    .iter()
                    .map(|x| {
                        if x == "-" {
                            json!(secret_line("value"))
                        } else {
                            serde_json::from_str(x).unwrap_or_else(|_| json!(x))
                        }
                    })
                    .collect();
                print(&connect(&a).call(&method, json!(params)));
            }
            "wallet" => {
                let a = parse(args, &["--scheme", "--seed-file", "--keys"], &[]);
                sub_arity("wallet", &a);
                let c = connect(&a);
                let scheme = a.flags.get("--scheme").cloned();
                let v = match pos(&a, 0, "a wallet command").as_str() {
                    "create" => {
                        let v = c.call("createwallet", json!([passphrase(), scheme]));
                        eprintln!(
                            "Back up the seed now: with the passphrase-protected wallet file lost, \
                             it is the only way to restore the wallet."
                        );
                        v
                    }
                    "restore" => {
                        if a.positional.len() > 1 {
                            die(
                                "give the seed on standard input or with --seed-file, never as an argument",
                            );
                        }
                        let seed = secret(&a, "--seed-file", "seed (hex)");
                        let keys: Option<u64> = a
                            .flags
                            .get("--keys")
                            .map(|k| k.parse().unwrap_or_else(|_| die("bad --keys")));
                        c.call("restorewallet", json!([seed, passphrase(), scheme, keys]))
                    }
                    "unlock" => {
                        let secs: u64 = a
                            .positional
                            .get(1)
                            .map(|s| s.parse().unwrap_or_else(|_| die("bad SECONDS")))
                            .unwrap_or(300);
                        c.call("walletpassphrase", json!([passphrase(), secs]))
                    }
                    "lock" => c.call("walletlock", json!([])),
                    "rescan" => {
                        let keys: Option<u64> = a
                            .flags
                            .get("--keys")
                            .map(|k| k.parse().unwrap_or_else(|_| die("bad --keys")));
                        c.call("rescanwallet", json!([keys]))
                    }
                    "info" => c.call("getwalletinfo", json!([])),
                    "address" => c.call("getnewaddress", json!([])),
                    "balance" => c.call("getbalance", json!([])),
                    "balances" => c.call("getwalletinfo", json!([]))["balances"].clone(),
                    "unspent" => c.call("listunspent", json!([])),
                    "seed" => c.call("dumpseed", json!([])),
                    x => die(format!("unknown wallet command {x}")),
                };
                print(&v);
            }
            "send" => {
                let a = parse(args, &["--fee"], &[]);
                options(&a, &["--fee"], "send");
                arity(&a, 2, Some(2), "send ADDRESS AMOUNT [--fee N]");
                let fee = a.flags.get("--fee").map(|f| amount(f));
                print(&connect(&a).call(
                    "send",
                    json!([pos(&a, 0, "ADDRESS"), amount(&pos(&a, 1, "AMOUNT")), fee]),
                ));
            }
            "descriptor" => {
                let a = parse(args, &["--fee", "--preimage-file"], &[]);
                sub_arity("descriptor", &a);
                let c = connect(&a);
                let fee = a.flags.get("--fee").map(|f| amount(f));
                let v = match pos(&a, 0, "a descriptor command").as_str() {
                    "newkey" => c.call("newpolicykey", json!([])),
                    "import" => c.call("importdescriptor", json!([pos(&a, 1, "DESCRIPTOR")])),
                    "list" => c.call("listdescriptors", json!([])),
                    "coins" => c.call("listpolicycoins", json!([])),
                    "preimage" => {
                        if a.positional.len() > 1 {
                            die(
                                "give the preimage on standard input or with --preimage-file, never as an argument",
                            );
                        }
                        c.call(
                            "addpreimage",
                            json!([secret(&a, "--preimage-file", "preimage (hex)")]),
                        )
                    }
                    "preimages" => c.call("dumppreimages", json!([])),
                    "sweep" => c.call(
                        "sweeppolicy",
                        json!([pos(&a, 1, "OUTPOINT"), pos(&a, 2, "ADDRESS"), fee]),
                    ),
                    x => die(format!("unknown descriptor command {x}")),
                };
                print(&v);
            }
            "partial" => {
                let a = parse(args, &[], &["--no-broadcast"]);
                sub_arity("partial", &a);
                let c = connect(&a);
                let p = |i| partial_arg(&pos(&a, i, "P"));
                let v = match pos(&a, 0, "a partial command").as_str() {
                    "create" => c.call(
                        "partialcreate",
                        json!([
                            json_arg(&pos(&a, 1, "INPUTS"), "INPUTS"),
                            json_arg(&pos(&a, 2, "OUTPUTS"), "OUTPUTS")
                        ]),
                    ),
                    "sign" => c.call("partialsign", json!([p(1)]))["hex"].clone(),
                    "release" => {
                        let input: u64 = pos(&a, 2, "INPUT")
                            .parse()
                            .unwrap_or_else(|_| die("bad INPUT"));
                        c.call("partialrelease", json!([p(1), input]))["hex"].clone()
                    }
                    "combine" => {
                        let all: Vec<String> =
                            a.positional[1..].iter().map(|x| partial_arg(x)).collect();
                        c.call("partialcombine", json!([all]))
                    }
                    "decode" => c.call("partialdecode", json!([p(1)])),
                    "finalize" => c.call(
                        "partialfinalize",
                        json!([p(1), !a.switches.contains("--no-broadcast")]),
                    ),
                    x => die(format!("unknown partial command {x}")),
                };
                print(&v);
            }
            "claim" => claim(args),
            _ => unreachable!(),
        }
    }

    /// Find the key's snapshot entries, prove a claim for each, and submit
    /// them (or print them with --dry-run).
    fn claim(args: &[String]) {
        use bqpcoin::claim_tool::*;
        let a = parse(
            args,
            &[
                "--snapshot",
                "--key-file",
                "--to",
                "--fee",
                "--key",
                "--outpoint",
            ],
            &["--dry-run"],
        );
        arity(
            &a,
            0,
            Some(0),
            "claim --snapshot FILE --to ADDRESS [--fee N] ...",
        );
        let need = |f: &str| {
            a.flags
                .get(f)
                .cloned()
                .unwrap_or_else(|| die(format!("{f} is required")))
        };
        let c = connect(&a);
        let info = c.call("getinfo", json!([]));
        let root = info["snapshot_root"]
            .as_str()
            .and_then(Hash512::from_hex)
            .unwrap_or_else(|| die("claims are disabled on this node's network"));
        let chain_id = info["chain_id"]
            .as_str()
            .and_then(Hash512::from_hex)
            .unwrap_or_else(|| die("bad getinfo reply"));
        let file = need("--snapshot");
        let entries =
            decode_snapshot(&std::fs::read(&file).unwrap_or_else(|e| die(format!("{file}: {e}"))))
                .unwrap_or_else(|e| die(format!("{file}: {e:?}")));
        if a.flags.contains_key("--key") {
            die("give the key on standard input or with --key-file, never as an argument");
        }
        let k = parse_secret_key(&secret(
            &a,
            "--key-file",
            "Bitcoin private key (WIF or hex)",
        ))
        .unwrap_or_else(|| die("not a WIF or hex secp256k1 private key"));
        let to = Address::decode(&need("--to")).unwrap_or_else(|| die("--to: not an address"));
        let given = a.flags.get("--fee").map(|f| amount(f));
        let rate = info["min_relay_rate"].as_u64().unwrap_or(0);
        // The file must be the node's snapshot before anything is
        // interpreted: skipping an entry as claimed or below the fee means
        // nothing for a different snapshot.
        if bqpcoin::snapshot::snapshot_root(&entries) != root {
            die(format!(
                "{file} is not this network's snapshot (its root differs from the node's snapshot root)"
            ));
        }
        let mut claims = claimable(&entries, &k).unwrap_or_else(|| die("bad key"));
        // Outpoints as Bitcoin shows them: the txid in the conventional
        // (reversed) byte order, as block explorers and wallets print it,
        // while the snapshot stores the internal order.
        let label = |e: &bqpcoin::snapshot::SnapshotEntry| {
            let mut txid = e.outpoint.txid;
            txid.reverse();
            format!("{}:{}", bqpcoin::hash::to_hex(&txid), e.outpoint.vout)
        };
        // --outpoint TXID:VOUT[,TXID:VOUT...]: only these entries (the
        // txid as Bitcoin prints it).
        if let Some(sel) = a.flags.get("--outpoint") {
            let wanted: Vec<String> = sel
                .split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .collect();
            claims.retain(|c| wanted.contains(&label(&c.entry)));
        }
        if claims.is_empty() {
            die("the snapshot holds no (selected) output of this key");
        }
        // Each entry on its own: one already claimed (an interrupted earlier
        // run), pending, or worth no more than the fee is reported and
        // skipped, and the rest are still claimed.
        let nullifiers: Vec<String> = claims
            .iter()
            .map(|c| c.entry.nullifier().to_hex())
            .collect();
        let status = c.call("claimstatus", json!([nullifiers]));
        let mut failed = 0;
        for (i, cl) in claims.iter().enumerate() {
            let name = label(&cl.entry);
            if status[i]["claimed"] == true {
                eprintln!("{name}: already claimed, skipped");
                continue;
            }
            if status[i]["pending"] == true {
                eprintln!("{name}: a pending transaction claims it, skipped");
                continue;
            }
            let most = largest_claim_fee(rate, &entries, cl, to);
            let fee = given.unwrap_or_else(|| {
                let most = Amount::try_from(most).unwrap_or(Amount::MAX);
                most.max(rpc::DEFAULT_FEE)
            });
            if cl.entry.value <= fee {
                eprintln!(
                    "{name}: worth {} base units, no more than the fee: skipped",
                    cl.entry.value
                );
                continue;
            }
            if (fee as u128) < most {
                eprintln!(
                    "{name}: a fee of {fee} base units may turn out too low: the node asks for \
                     up to {most}, depending on the size of the proof"
                );
            }
            eprintln!("{name}: proving ({} base units)...", cl.entry.value);
            let tx = match build_claim(&chain_id, &root, &entries, cl, &k, to, fee) {
                Ok(tx) => tx,
                Err(e) => {
                    eprintln!("{name}: {e:?}");
                    failed += 1;
                    continue;
                }
            };
            let hex = bqpcoin::hash::to_hex(&tx.to_bytes());
            if a.switches.contains("--dry-run") {
                out!("{hex}");
                continue;
            }
            match rpc::call(c.addr, &c.cookie, "sendrawtransaction", json!([hex])) {
                Ok(v) => print(&v),
                Err(e) => {
                    eprintln!("{name}: {} (code {})", e.message, e.code);
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            die(format!("{failed} claim(s) failed"));
        }
    }
}
