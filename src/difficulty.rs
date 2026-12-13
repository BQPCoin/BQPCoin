//! Launch-difficulty and network-growth simulation (not consensus).
//!
//! Models how the chain's retarget rule responds when the mining network
//! is not the size the genesis target assumes, or changes size: miners
//! joining, leaving, or never arriving. Each run mines a chain of block
//! *times* (no real blocks) under a schedule of CPU cores, and computes
//! every target with the chain's own arithmetic: [`Params::next_target`]
//! over the window [`Params::retarget_intervals`] describes, with header
//! timestamps chosen the way an honest miner chooses them.
//!
//! **Model.**
//! * Hash rate is `cores × 1000 / eval_ms` PoW evaluations a second, from a
//!   piecewise-constant schedule ([`Phase`]). A block needs a number of
//!   evaluations drawn from the exponential distribution with mean
//!   `2^128 / (target + 1)` (an evaluation succeeds when its hash is at most
//!   the target), spent at whatever rate each phase gives.
//! * A block's timestamp is the whole second it was found in, or the
//!   median of the last 11 timestamps plus one if that is later (the
//!   chain's rule). Mining starts at the genesis time.
//! * A block stamped more than [`MAX_FUTURE_BLOCK_TIME`] ahead of real time
//!   is refused by every node, so its miner holds it until it is not; the
//!   next search starts then. This only happens when blocks come many
//!   times a second.
//! * Propagation is instant and there is one chain: no orphans, no
//!   timestamp games. Everything here is about the retarget rule alone.
//!
//! Seeded, so a run is reproducible.

use crate::block::Target;
use crate::chain::MAX_FUTURE_BLOCK_TIME;
use crate::params::Params;
use crate::tx::Amount;

/// From `from_seconds` after mining starts (until the next phase), the
/// network mines with `cores` CPU cores. Fractions are allowed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Phase {
    pub from_seconds: f64,
    pub cores: f64,
}

/// What to simulate.
#[derive(Clone, Debug)]
pub struct SimConfig<'a> {
    pub params: &'a Params,
    /// Milliseconds per PoW evaluation on one core (mainnet: 176).
    pub eval_ms: f64,
    /// Starts at 0, in increasing order. The last phase lasts forever.
    pub phases: &'a [Phase],
    /// Stop after this much real time...
    pub max_seconds: f64,
    /// ...or after this many blocks, whichever comes first.
    pub max_blocks: u32,
    pub seed: u64,
}

/// One retarget period: the blocks mined at one target.
#[derive(Clone, Debug, PartialEq)]
pub struct Period {
    pub first_height: u32,
    pub blocks: u32,
    /// Real time the period's first search began, and its last block was
    /// found, in seconds since mining started.
    pub start: f64,
    pub end: f64,
    pub target: Target,
    /// Whether the period ran to its retarget.
    pub complete: bool,
}

impl Period {
    /// Expected PoW evaluations a block at this target.
    pub fn evals_per_block(&self) -> f64 {
        evals_per_block(self.target)
    }

    /// Mean real time between blocks in the period.
    pub fn mean_interval(&self) -> f64 {
        (self.end - self.start) / self.blocks.max(1) as f64
    }
}

/// One simulated history.
#[derive(Clone, Debug)]
pub struct Run {
    /// In order; the last may be incomplete.
    pub periods: Vec<Period>,
    /// Header timestamps by height; `stamps[0]` is genesis.
    pub stamps: Vec<u64>,
    /// When each block was published, in real seconds since mining
    /// started; `times[0]` is 0.
    pub times: Vec<f64>,
    /// Real time the last block was published.
    pub seconds: f64,
    /// The schedule's final phase, which has no cores, began within the
    /// horizon: no further block is ever found.
    pub stalled: bool,
    /// The furthest any timestamp ran ahead of real time, in seconds.
    pub max_lead: f64,
    /// Blocks held because their timestamp was too far ahead.
    pub held: u32,
}

impl Run {
    pub fn height(&self) -> u32 {
        self.stamps.len() as u32 - 1
    }

    /// The first finished period starting at or after `since` (seconds)
    /// whose mean interval was within a factor of 4/3 of the target spacing
    /// (450–800 s for 600 s blocks): where the difficulty matched the
    /// network again after the schedule's last change at `since`. An
    /// unfinished period never counts, however its blocks so far look.
    pub fn settled(&self, params: &Params, since: f64) -> Option<&Period> {
        let s = params.target_spacing_secs as f64;
        self.periods.iter().find(|p| {
            p.complete
                && p.start >= since
                && (0.75 * s..=s * 4.0 / 3.0).contains(&p.mean_interval())
        })
    }

    /// The longest wait for a block within `(since, end]`: from `since` to
    /// the first block published after it, between blocks, and from the
    /// last to `end` (the horizon). `None` if there is no such window.
    pub fn longest_gap(&self, since: f64, end: f64) -> Option<f64> {
        if since >= end {
            return None;
        }
        let mut prev = since;
        let mut gap = 0.0f64;
        let published = self
            .times
            .iter()
            .copied()
            .filter(|&t| t > since && t <= end);
        for t in published.chain([end]) {
            gap = gap.max(t - prev);
            prev = t;
        }
        Some(gap)
    }

    /// The longest finished period, in real seconds; `None` if no period
    /// finished. An unfinished period ends at its last block, so its
    /// duration says nothing about how long the run went on waiting.
    pub fn longest_period(&self) -> Option<f64> {
        self.periods
            .iter()
            .filter(|p| p.complete)
            .map(|p| p.end - p.start)
            .reduce(f64::max)
    }
}

/// Expected evaluations for one block at `target`: `2^128 / (target + 1)`.
pub fn evals_per_block(target: Target) -> f64 {
    2f64.powi(128) / (target as f64 + 1.0)
}

/// Coins issued by blocks `1..height` (the coinbases before `height`).
pub fn issued_before(params: &Params, height: u32) -> Amount {
    (1..height).map(|h| params.subsidy(h)).sum()
}

/// Every coin the schedule ever issues.
pub fn total_supply(params: &Params) -> Amount {
    let mut total: Amount = 0;
    let mut h = 1u32;
    while params.subsidy(h) > 0 {
        let next = (h / params.halving_interval + 1) * params.halving_interval;
        total += params.subsidy(h) * (next - h) as Amount;
        h = next;
    }
    total
}

/// Checks a schedule: starts at 0, increasing, finite, no negative cores.
pub fn check_phases(phases: &[Phase]) -> Result<(), String> {
    if phases.first().map(|p| p.from_seconds) != Some(0.0) {
        return Err("the schedule must start at time 0".into());
    }
    for w in phases.windows(2) {
        if w[1].from_seconds <= w[0].from_seconds {
            return Err("schedule times must increase".into());
        }
    }
    for p in phases {
        if !p.from_seconds.is_finite() || !p.cores.is_finite() || p.cores < 0.0 {
            return Err(format!("bad phase {p:?}"));
        }
    }
    Ok(())
}

/// Runs one history. Panics on an invalid configuration.
pub fn simulate(cfg: &SimConfig) -> Run {
    let p = cfg.params;
    check_phases(cfg.phases).expect("simulate: bad schedule");
    assert!(
        cfg.eval_ms.is_finite() && cfg.eval_ms > 0.0,
        "simulate: bad eval_ms"
    );
    assert!(cfg.max_seconds >= 0.0, "simulate: bad max_seconds");
    let per_core = 1000.0 / cfg.eval_ms;
    let mut rng = SplitMix(cfg.seed);
    let interval = p.retarget_interval;
    let mut stamps = vec![p.genesis_time];
    let mut times = vec![0.0f64];
    let mut periods: Vec<Period> = vec![];
    let mut target = p.genesis_target;
    let mut t = 0.0f64;
    let mut period = Period {
        first_height: 1,
        blocks: 0,
        start: 0.0,
        end: 0.0,
        target,
        complete: false,
    };
    let (mut max_lead, mut held, mut stalled) = (0.0f64, 0u32, false);
    let mut phase = 0usize;
    while stamps.len() as u32 <= cfg.max_blocks {
        let height = stamps.len() as u32;
        // The target for this block, exactly as Chain::expected_target.
        if height.is_multiple_of(interval) {
            let start = (height - interval).max(1) as usize;
            let span = stamps[height as usize - 1].saturating_sub(stamps[start]);
            target = p.next_target(target, span, p.retarget_intervals(height));
            debug_assert!(period.complete);
            periods.push(period);
            period = Period {
                first_height: height,
                blocks: 0,
                start: t,
                end: t,
                target,
                complete: false,
            };
        }
        // Evaluations this block needs, spent across the schedule up to
        // the horizon. A stall is reaching the schedule's final, empty
        // phase within the horizon; running out of horizon is not one.
        let mut work = rng.exponential() * evals_per_block(target);
        let mut found = None;
        let mut now = t;
        while now <= cfg.max_seconds {
            while phase + 1 < cfg.phases.len() && cfg.phases[phase + 1].from_seconds <= now {
                phase += 1;
            }
            let rate = cfg.phases[phase].cores * per_core;
            let next = cfg
                .phases
                .get(phase + 1)
                .map_or(f64::INFINITY, |q| q.from_seconds);
            if rate == 0.0 {
                if next.is_infinite() {
                    stalled = true;
                    break;
                }
                now = next;
                continue;
            }
            let room = (next - now) * rate;
            if work <= room {
                found = Some(now + work / rate);
                break;
            }
            work -= room;
            now = next;
        }
        let Some(mut at) = found else { break };
        // Found after the horizon, or later than any header timestamp can
        // say: not part of this run.
        if at > cfg.max_seconds || at >= (u64::MAX / 2 - p.genesis_time) as f64 {
            break;
        }
        // An honest timestamp: the current second, or one past the median
        // time past if that is later.
        let mtp = median_time_past(&stamps, p.median_time_span);
        let wall = p.genesis_time + at.floor() as u64;
        let stamp = wall.max(mtp + 1);
        if stamp > wall + MAX_FUTURE_BLOCK_TIME {
            // Too far ahead for any node: held until it is not.
            at = (stamp - MAX_FUTURE_BLOCK_TIME - p.genesis_time) as f64;
            held += 1;
        }
        // Published after the horizon, once held: not part of this run.
        if at > cfg.max_seconds {
            break;
        }
        max_lead = max_lead.max(stamp as f64 - (p.genesis_time as f64 + at));
        stamps.push(stamp);
        times.push(at);
        t = at;
        period.blocks += 1;
        period.end = t;
        // The period is finished once its last block is published, even if
        // the run stops before the next one starts.
        period.complete = (height + 1).is_multiple_of(interval);
    }
    if period.blocks > 0 {
        periods.push(period);
    }
    Run {
        periods,
        stamps,
        times,
        seconds: t,
        stalled,
        max_lead,
        held,
    }
}

/// Median of the last `span` timestamps (fewer near genesis), as
/// `Chain::median_time_past` computes it.
fn median_time_past(stamps: &[u64], span: usize) -> u64 {
    let mut last: Vec<u64> = stamps[stamps.len().saturating_sub(span)..].to_vec();
    last.sort_unstable();
    last[last.len() / 2]
}

/// splitmix64, as the block-race simulator uses.
struct SplitMix(u64);

impl SplitMix {
    fn uniform(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Exp(1): −ln U with U in (0, 1].
    fn exponential(&mut self) -> f64 {
        -(1.0 - self.uniform()).ln()
    }
}

/// Parses a core schedule: `CORES[@HOURS],...`, such as `100,1@720`
/// (100 cores from the start, 1 from hour 720). The first entry has no
/// hour (or `@0`).
pub fn parse_schedule(s: &str) -> Result<Vec<Phase>, String> {
    let mut out = vec![];
    for (i, part) in s.split(',').enumerate() {
        let (cores, hours) = match part.split_once('@') {
            Some((c, h)) => (c, Some(h)),
            None => (part, None),
        };
        let num = |x: &str| -> Result<f64, String> {
            x.trim()
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .ok_or_else(|| format!("bad number {x:?} in schedule {s:?}"))
        };
        let from = match (i, hours) {
            (0, None) => 0.0,
            (_, None) => {
                return Err(format!(
                    "{part:?}: every entry after the first needs @HOURS"
                ));
            }
            (_, Some(h)) => num(h)? * 3600.0,
        };
        out.push(Phase {
            from_seconds: from,
            cores: num(cores)?,
        });
    }
    check_phases(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg<'a>(p: &'a Params, phases: &'a [Phase], blocks: u32, seed: u64) -> SimConfig<'a> {
        SimConfig {
            params: p,
            eval_ms: 176.0,
            phases,
            max_seconds: f64::INFINITY,
            max_blocks: blocks,
            seed,
        }
    }

    fn cores(c: f64) -> Vec<Phase> {
        vec![Phase {
            from_seconds: 0.0,
            cores: c,
        }]
    }

    /// Cores that mine one genesis-difficulty block per target spacing.
    fn calibrated(p: &Params) -> f64 {
        evals_per_block(p.genesis_target) * 0.176 / p.target_spacing_secs as f64
    }

    #[test]
    fn a_calibrated_network_keeps_its_difficulty() {
        let p = Params::mainnet();
        let c = calibrated(&p);
        assert!((c - 1.2).abs() < 0.01, "the documented 1.2 cores: {c}");
        let run = simulate(&cfg(&p, &cores(c), 10 * 2016, 1));
        let periods = &run.periods;
        assert_eq!(
            periods.len(),
            11,
            "ten retargets, and the start of the next"
        );
        let mean = run.seconds / run.height() as f64;
        assert!((mean - 600.0).abs() < 600.0 * 0.03, "mean interval {mean}");
        for q in periods {
            let r = q.target as f64 / p.genesis_target as f64;
            assert!((0.85..1.15).contains(&r), "target drifted to {r}× genesis");
        }
        assert_eq!(run.settled(&p, 0.0), periods.first());
        assert_eq!((run.held, run.stalled), (0, false));
    }

    #[test]
    fn a_large_launch_takes_five_retargets() {
        // 1,000 cores against a 1.2-core genesis: 4^4 < 832 < 4^5, so the
        // clamp needs five retargets before blocks slow to ten minutes.
        let p = Params::mainnet();
        let run = simulate(&cfg(&p, &cores(1000.0), 7 * 2016, 2));
        let settled = run.settled(&p, 0.0).expect("settles");
        assert_eq!(settled.first_height, 5 * 2016);
        for (k, q) in run.periods.iter().take(4).enumerate() {
            let r = q.target as f64 / p.genesis_target as f64;
            let want = 4f64.powi(-(k as i32));
            assert!((r / want - 1.0).abs() < 1e-9, "period {k}: {r}× genesis");
        }
        // The first period: 2,015 blocks at about 0.72 s.
        let first = &run.periods[0];
        assert!((first.mean_interval() - 0.72).abs() < 0.05);
        assert!(
            issued_before(&p, settled.first_height) == 50 * crate::tx::COIN * (5 * 2016 - 1) as u64
        );
    }

    #[test]
    fn a_schedule_spends_work_across_its_phases() {
        // No cores for ten hours: the first block comes after that.
        let p = Params::mainnet();
        let c = calibrated(&p);
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 0.0,
            },
            Phase {
                from_seconds: 36_000.0,
                cores: c,
            },
        ];
        let run = simulate(&cfg(&p, &phases, 1, 3));
        assert_eq!(run.height(), 1);
        assert!(run.seconds > 36_000.0);
        // Halving the cores halfway through a block's work: the mean time
        // matches spending the first half at full rate.
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 2.0 * c,
            },
            Phase {
                from_seconds: 300.0,
                cores: c,
            },
        ];
        let n = 4000;
        let mut total = 0.0;
        for seed in 0..n {
            total += simulate(&cfg(&p, &phases, 1, seed)).seconds;
        }
        // E[T] = ∫ P(T > t) dt, with P(T > t) = e^(−t/300) before 300 s
        // and e^(−1 − (t − 300)/600) after.
        let e = (-1.0f64).exp();
        let want = 300.0 * (1.0 - e) + 600.0 * e;
        let got = total / n as f64;
        assert!((got / want - 1.0).abs() < 0.05, "mean {got} vs {want}");
    }

    #[test]
    fn a_network_with_no_cores_stalls() {
        let p = Params::mainnet();
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 5.0,
            },
            Phase {
                from_seconds: 7200.0,
                cores: 0.0,
            },
        ];
        let run = simulate(&cfg(&p, &phases, 1_000_000, 4));
        assert!(run.stalled);
        assert!(run.height() > 0 && run.seconds <= 7200.0);
    }

    #[test]
    fn timestamps_follow_the_chains_rules_however_fast_blocks_come() {
        // A million cores on mainnet: about 1,400 blocks a second, so
        // the median-time-past rule pushes timestamps ahead of real time.
        let p = Params::mainnet();
        // Each timestamp is the honest one: the second the block was
        // published, or one past the median of the last 11 if later, and
        // never more than two hours ahead of when it was published. The
        // clamp slows blocks within a few periods, so to hold blocks this
        // needs a window longer than any network's.
        let long = Params {
            retarget_interval: 100_000,
            ..Params::mainnet()
        };
        const SECONDS: f64 = 1e9;
        for (p, c, held) in [(&long, 1e6, true), (&p, 1e6, false), (&p, 1.2, false)] {
            let run = simulate(&SimConfig {
                max_seconds: SECONDS,
                ..cfg(p, &cores(c), 60_000, 5)
            });
            assert_eq!(run.held > 0, held, "{c} cores");
            assert_eq!(run.max_lead > 0.0, c > 1.2, "{c} cores");
            for h in 1..run.stamps.len() {
                let wall = p.genesis_time + run.times[h].floor() as u64;
                let mtp = median_time_past(&run.stamps[..h], 11);
                assert_eq!(run.stamps[h], wall.max(mtp + 1), "{c} cores, height {h}");
                assert!(run.stamps[h] <= wall + MAX_FUTURE_BLOCK_TIME);
                assert!(run.times[h] >= run.times[h - 1]);
                assert!(run.times[h] <= SECONDS);
            }
        }
    }

    #[test]
    fn only_a_finished_period_settles() {
        let p = Params::mainnet();
        let c = calibrated(&p);
        // A horizon of 518.4 s: one block, a period barely begun.
        let run = simulate(&SimConfig {
            max_seconds: 518.4,
            ..cfg(&p, &cores(c), u32::MAX, 1)
        });
        assert_eq!(run.height(), 1);
        assert!(!run.periods[0].complete);
        assert_eq!(run.settled(&p, 0.0), None);
        // Stopping at block 2,015, the first period's last, finishes it
        // although height 2,016 never starts.
        let run = simulate(&cfg(&p, &cores(c), 2015, 1));
        assert_eq!(run.periods.len(), 1);
        assert!(run.periods[0].complete);
        assert_eq!(run.settled(&p, 0.0), run.periods.first());
    }

    #[test]
    fn a_stall_is_only_one_inside_the_horizon() {
        // One hundredth of a core (no block for hours), then none from
        // hour 1: a stall only if the run lasts past hour 1.
        let p = Params::mainnet();
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 0.01,
            },
            Phase {
                from_seconds: 3600.0,
                cores: 0.0,
            },
        ];
        for (horizon, stalled) in [(864.0, false), (3599.0, false), (3601.0, true)] {
            let run = simulate(&SimConfig {
                max_seconds: horizon,
                ..cfg(&p, &phases, u32::MAX, 1)
            });
            assert_eq!(run.height(), 0);
            assert_eq!(run.stalled, stalled, "horizon {horizon}");
        }
    }

    #[test]
    fn a_held_block_published_after_the_horizon_is_left_out() {
        let long = Params {
            retarget_interval: 100_000,
            ..Params::mainnet()
        };
        let run = simulate(&SimConfig {
            max_seconds: 86.4,
            ..cfg(&long, &cores(1e6), u32::MAX, 1)
        });
        assert!(run.held > 0);
        assert!(
            run.times.iter().all(|&t| t <= 86.4),
            "{:?}",
            run.times.last()
        );
        assert!(run.seconds <= 86.4);
    }

    #[test]
    fn the_longest_wait_starts_at_the_change() {
        let p = Params::mainnet();
        // No cores until hour 23, then 1.2 cores: one hour observed after
        // the change.
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 0.0,
            },
            Phase {
                from_seconds: 23.0 * 3600.0,
                cores: 1.2,
            },
        ];
        let end = 86_400.0;
        let since = 23.0 * 3600.0;
        for seed in 0..50 {
            let run = simulate(&SimConfig {
                max_seconds: end,
                ..cfg(&p, &phases, u32::MAX, seed)
            });
            let gap = run.longest_gap(since, end).unwrap();
            assert!(gap <= end - since, "seed {seed}: {gap}");
            if seed == 1 {
                assert!((gap - 2126.98).abs() < 0.01, "{gap}");
            }
        }
        // No window, no wait.
        let run = simulate(&cfg(&p, &phases, 10, 1));
        assert_eq!(run.longest_gap(end, end), None);
        assert_eq!(run.longest_gap(end + 1.0, end), None);
    }

    #[test]
    fn a_discovery_after_the_horizon_is_never_held() {
        let long = Params {
            retarget_interval: 100_000,
            ..Params::mainnet()
        };
        let run = simulate(&SimConfig {
            max_seconds: 0.00099543 * 86_400.0,
            ..cfg(&long, &cores(1e6), u32::MAX, 1)
        });
        assert_eq!(run.held, 55);
        // A discovery past any timestamp: no overflow, nothing recorded.
        let p = Params::mainnet();
        let run = simulate(&SimConfig {
            max_seconds: 86_400.0,
            ..cfg(&p, &cores(1e-18), u32::MAX, 1)
        });
        assert_eq!(run.height(), 0);
        // With no horizon, the discovery is later than any timestamp.
        let run = simulate(&cfg(&p, &cores(1e-18), 1, 1));
        assert_eq!(run.height(), 0);
    }

    #[test]
    fn only_finished_periods_count_as_longest() {
        let p = Params::mainnet();
        let none = simulate(&SimConfig {
            max_seconds: 86_400.0,
            ..cfg(&p, &cores(0.0), u32::MAX, 1)
        });
        assert_eq!(none.longest_period(), None);
        let one = simulate(&SimConfig {
            max_seconds: 518.4,
            ..cfg(&p, &cores(calibrated(&p)), u32::MAX, 1)
        });
        assert_eq!(one.height(), 1);
        assert_eq!(one.longest_period(), None);
        let two = simulate(&cfg(&p, &cores(calibrated(&p)), 2 * 2016, 1));
        let first = &two.periods[0];
        assert!(two.longest_period().unwrap() >= first.end - first.start);
    }

    #[test]
    fn schedules_parse() {
        assert_eq!(parse_schedule("1.2").unwrap(), cores(1.2));
        assert_eq!(
            parse_schedule("100,1@720").unwrap(),
            vec![
                Phase {
                    from_seconds: 0.0,
                    cores: 100.0
                },
                Phase {
                    from_seconds: 720.0 * 3600.0,
                    cores: 1.0
                },
            ]
        );
        for bad in [
            "",
            "x",
            "-1",
            "1,2",
            "1@5",
            "1,2@0",
            "1,2@5,3@4",
            "inf",
            "1,2@nan",
        ] {
            assert!(parse_schedule(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn total_supply_matches_the_schedule() {
        let p = Params::mainnet();
        let sum: Amount = (1..=64 * 210_000u32).map(|h| p.subsidy(h)).sum();
        assert_eq!(total_supply(&p), sum);
    }
}
