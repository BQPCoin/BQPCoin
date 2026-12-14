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
    /// How each block's target is set.
    pub rule: Rule,
    /// Seconds from the genesis timestamp to the start of mining. The window
    /// rule never looks at genesis's time; ASERT anchored at genesis does.
    pub launch_delay: u64,
    /// Each block's timestamp is off from the true time by up to this many
    /// seconds either way (uniform; still subject to the median-time-past
    /// and two-hour rules). 0 for exact clocks.
    pub clock_jitter: u64,
}

/// How a simulated chain sets each block's target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The network's rule today: a retarget every `retarget_interval`
    /// blocks, clamped 4× ([`Params::next_target`]).
    Window,
    /// ASERT (src/asert.rs, not consensus): an exponential adjustment at
    /// every block towards the ideal schedule, by `half_life` seconds.
    Asert { half_life: u64, anchor: Anchor },
}

impl Rule {
    /// The network's own rule (`Params::retarget`): ASERT anchored at block
    /// 1, as consensus has it, or the window.
    pub fn of(p: &Params) -> Rule {
        match p.retarget {
            crate::params::Retarget::Window => Rule::Window,
            crate::params::Retarget::Asert { half_life_secs } => Rule::Asert {
                half_life: half_life_secs,
                anchor: Anchor::FirstBlock,
            },
        }
    }
}

/// The block ASERT's schedule is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// Genesis, with its parent's time taken as one spacing before the
    /// genesis timestamp: a launch after the genesis timestamp counts as
    /// the chain being behind, so early blocks get easier by a factor of 2
    /// per half-life of delay, down to the floor.
    Genesis,
    /// Block 1 (mined at the genesis target), with its parent's time taken
    /// as one spacing before block 1's own: the schedule starts when mining
    /// does.
    FirstBlock,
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
    /// The target of each block by height: `targets[0]` is genesis's, and
    /// if the run ended while searching, the last entry is the target the
    /// next block would have needed.
    pub targets: Vec<Target>,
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

    /// The expected interval for the next block, from `since` on: one point
    /// at `since` (the target pending then) and one at each block published
    /// after it (the target of the block after it), as (time, seconds). An
    /// empty network's expected interval is infinite.
    pub fn expected_intervals(&self, cfg: &SimConfig, since: f64) -> Vec<(f64, f64)> {
        let per_core = 1000.0 / cfg.eval_ms;
        let expected = |h: usize, t: f64| -> Option<(f64, f64)> {
            let target = *self.targets.get(h + 1)?;
            let rate = cores_at(cfg.phases, t) * per_core;
            Some((
                t,
                if rate > 0.0 {
                    evals_per_block(target) / rate
                } else {
                    f64::INFINITY
                },
            ))
        };
        let last_before = self.times.partition_point(|&t| t <= since) - 1;
        let mut out: Vec<(f64, f64)> = expected(last_before, since).into_iter().collect();
        for (h, &time) in self.times.iter().enumerate().skip(last_before + 1) {
            out.extend(expected(h, time));
        }
        out
    }

    /// How the run recovered after `since` (see [`Recovery`]); `sustain` is
    /// how long the expected interval must stay in band.
    pub fn recovery(&self, cfg: &SimConfig, since: f64, sustain: f64) -> Recovery {
        let s = cfg.params.target_spacing_secs as f64;
        let band = 0.75 * s..=s * 4.0 / 3.0;
        let end = if cfg.max_seconds.is_finite() {
            cfg.max_seconds
        } else {
            self.seconds
        };
        let points = self.expected_intervals(cfg, since);
        let ok: Vec<bool> = points.iter().map(|(_, e)| band.contains(e)).collect();
        // The next out-of-band point at or after each point.
        let mut next_bad = vec![usize::MAX; points.len() + 1];
        for i in (0..points.len()).rev() {
            next_bad[i] = if ok[i] { next_bad[i + 1] } else { i };
        }
        let first = (0..points.len())
            .find(|&i| ok[i])
            .map(|i| points[i].0 - since);
        let sustained = (0..points.len())
            .find(|&i| {
                let t = points[i].0;
                let stays = next_bad[i] == usize::MAX || points[next_bad[i]].0 > t + sustain;
                ok[i] && t + sustain <= end && stays
            })
            .map(|i| points[i].0);
        let published = |to: f64| {
            self.times
                .iter()
                .skip(1)
                .filter(|&&t| t > since && t <= to)
                .count() as u32
        };
        // After the stretch begins: excursions, the time out of band (each
        // point holds until the next, the last until the end), and the
        // furthest point.
        let (mut left_after, mut time_out_after, mut worst_after) = (None, None, None);
        if let Some(start) = sustained {
            let i0 = points.iter().position(|p| p.0 == start).unwrap();
            let mut out_time = 0.0;
            let mut worst: Option<f64> = None;
            let far = |e: f64| (e / s).ln().abs();
            for i in i0..points.len() {
                let until = points.get(i + 1).map_or(end, |p| p.0).min(end);
                if !ok[i] {
                    out_time += (until - points[i].0).max(0.0);
                    if worst.is_none_or(|w| far(points[i].1) > far(w)) {
                        worst = Some(points[i].1);
                    }
                }
            }
            left_after = Some(ok[i0..].iter().any(|&b| !b));
            time_out_after = Some(if end > start {
                out_time / (end - start)
            } else {
                0.0
            });
            worst_after = worst;
        }
        Recovery {
            first_block: self
                .times
                .iter()
                .copied()
                .find(|&t| t > since)
                .map(|t| t - since),
            first,
            sustained: sustained.map(|t| t - since),
            blocks_until_sustained: sustained.map(published),
            left_after,
            time_out_after,
            worst_after,
            longest_wait: self.longest_gap(since, end),
            blocks_30_days: (since + 30.0 * 86_400.0 <= end)
                .then(|| published(since + 30.0 * 86_400.0)),
        }
    }

    /// Blocks published in each whole day from `from` to `to` (seconds).
    pub fn blocks_per_day(&self, from: f64, to: f64) -> Vec<u32> {
        let days = ((to - from) / 86_400.0).floor().max(0.0) as usize;
        let mut out = vec![0u32; days];
        for &t in self.times.iter().skip(1) {
            if t > from {
                let d = ((t - from) / 86_400.0) as usize;
                if d < days {
                    out[d] += 1;
                }
            }
        }
        out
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

/// Cores mining at `t` seconds after mining started (0 before the first
/// phase).
pub fn cores_at(phases: &[Phase], t: f64) -> f64 {
    phases
        .iter()
        .rev()
        .find(|q| q.from_seconds <= t)
        .map_or(0.0, |q| q.cores)
}

/// How a run recovered after the schedule's last change at `since`,
/// judged by the *expected* block interval: the evaluations the next block
/// needs at its target, over the evaluations a second the network then
/// mines. That is the same measure for every rule, and doesn't depend on
/// any one block's luck. Times are in seconds after `since`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recovery {
    /// The first block published after `since`.
    pub first_block: Option<f64>,
    /// The first moment the expected interval is within 450–800 s (for
    /// 600 s blocks): at `since` itself, or at a block after it.
    pub first: Option<f64>,
    /// The start of the first stretch of `sustain` seconds (within the run)
    /// with the expected interval in that band throughout. That it starts
    /// says nothing about afterwards: see `left_after`.
    pub sustained: Option<f64>,
    /// After that stretch began: whether the expected interval ever left
    /// the band again, the share of the time to the end of the run it spent
    /// outside, and the furthest it went outside (the out-of-band expected
    /// interval furthest from the spacing, by ratio; `None` if it never
    /// left).
    pub left_after: Option<bool>,
    pub time_out_after: Option<f64>,
    pub worst_after: Option<f64>,
    /// Blocks published between `since` and `sustained`.
    pub blocks_until_sustained: Option<u32>,
    /// The longest wait for a block after `since`, to the end of the run.
    pub longest_wait: Option<f64>,
    /// Blocks published in the 30 days after `since` (ideal: 4,320 for
    /// 600 s blocks), if the run lasts that long.
    pub blocks_30_days: Option<u32>,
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
    let mut targets = vec![p.genesis_target];
    let mut t = 0.0f64;
    let start = p.genesis_time + cfg.launch_delay;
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
        let new_period = height.is_multiple_of(interval);
        target = match cfg.rule {
            // Exactly as Chain::expected_target.
            Rule::Window if new_period => {
                let first = (height - interval).max(1) as usize;
                let span = stamps[height as usize - 1].saturating_sub(stamps[first]);
                p.next_target(target, span, p.retarget_intervals(height))
            }
            Rule::Window => target,
            Rule::Asert { half_life, anchor } => {
                asert_target(p, &stamps, height, half_life, anchor)
            }
        };
        targets.push(target);
        // Under ASERT the target moves at every block; periods are then
        // just runs of `retarget_interval` blocks, each reported at its
        // first block's target.
        if new_period {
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
        if at > cfg.max_seconds || at >= (u64::MAX / 2 - start) as f64 {
            break;
        }
        // An honest timestamp: the current second (off by the miner's
        // clock, if jittered), or one past the median time past if that is
        // later.
        let mtp = median_time_past(&stamps, p.median_time_span);
        let wall = start + at.floor() as u64;
        let clock = if cfg.clock_jitter == 0 {
            wall
        } else {
            let off = (rng.uniform() * (2 * cfg.clock_jitter + 1) as f64).floor() as u64;
            (wall + off).saturating_sub(cfg.clock_jitter)
        };
        let stamp = clock.max(mtp + 1);
        if stamp > wall + MAX_FUTURE_BLOCK_TIME {
            // Too far ahead for any node: held until it is not.
            at = (stamp - MAX_FUTURE_BLOCK_TIME - start) as f64;
            held += 1;
        }
        // Published after the horizon, once held: not part of this run.
        if at > cfg.max_seconds {
            break;
        }
        max_lead = max_lead.max(stamp as f64 - (start as f64 + at));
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
        targets,
    }
}

/// The ASERT target for block `height` (its tip at `height - 1`).
fn asert_target(p: &Params, stamps: &[u64], height: u32, half_life: u64, anchor: Anchor) -> Target {
    let tip = height - 1;
    let spacing = p.target_spacing_secs;
    // Signed times: the virtual parent can predate time 0 on a network
    // whose genesis is that early.
    let (anchor_height, parent_time) = match anchor {
        Anchor::Genesis => (0, p.genesis_time as i128 - spacing as i128),
        // Block 1 is mined at the genesis target; the schedule starts there.
        Anchor::FirstBlock if height <= 1 => return p.genesis_target,
        Anchor::FirstBlock => (1, stamps[1] as i128 - spacing as i128),
    };
    crate::asert::next_target_wide(
        crate::asert::U256::from_u128(p.genesis_target),
        crate::asert::U256::from_u128(p.pow_limit),
        anchor_height,
        parent_time,
        tip as i128,
        stamps[tip as usize] as i128,
        spacing as i128,
        half_life as i128,
    )
    .to_u128()
    .expect("at most pow_limit")
}

/// Median of the last `span` timestamps (fewer near genesis), as
/// `Chain::median_time_past` computes it.
fn median_time_past(stamps: &[u64], span: usize) -> u64 {
    let last = &stamps[stamps.len().saturating_sub(span)..];
    if last.len() <= 16 {
        // The usual case (span 11): sort on the stack.
        let mut buf = [0u64; 16];
        buf[..last.len()].copy_from_slice(last);
        let sorted = &mut buf[..last.len()];
        sorted.sort_unstable();
        return sorted[sorted.len() / 2];
    }
    let mut v = last.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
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

/// A daily burst schedule over `days` (any positive length, fractional
/// included): `burst` cores for the first `hours` of each day, `base` cores
/// for the rest. Only phases starting within the horizon are kept, and the
/// schedule always starts at time 0.
pub fn daily_bursts(days: f64, burst: f64, hours: f64, base: f64) -> Vec<Phase> {
    assert!(
        days > 0.0 && (0.0..24.0).contains(&hours),
        "daily_bursts: bad days or hours"
    );
    let horizon = days * 86_400.0;
    let mut out = vec![];
    for d in 0..days.ceil() as u64 {
        let start = d as f64 * 86_400.0;
        for (from, cores) in [(start, burst), (start + hours * 3600.0, base)] {
            if from < horizon {
                out.push(Phase {
                    from_seconds: from,
                    cores,
                });
            }
        }
    }
    out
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
            rule: Rule::Window,
            launch_delay: 0,
            clock_jitter: 0,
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

    fn asert(h: u64, anchor: Anchor) -> Rule {
        Rule::Asert {
            half_life: h * 3600,
            anchor,
        }
    }

    #[test]
    fn asert_targets_are_the_asert_modules() {
        // Every simulated target, recomputed from the run's own timestamps
        // with src/asert.rs, under both anchors, a launch delay and a
        // changing network.
        let p = Params::mainnet();
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 50.0,
            },
            Phase {
                from_seconds: 86_400.0,
                cores: 0.3,
            },
        ];
        for anchor in [Anchor::FirstBlock, Anchor::Genesis] {
            let run = simulate(&SimConfig {
                rule: asert(12, anchor),
                launch_delay: 3 * 86_400,
                max_seconds: 10.0 * 86_400.0,
                ..cfg(&p, &phases, u32::MAX, 7)
            });
            assert!(run.height() > 500, "{}", run.height());
            for h in 1..=run.height() as usize {
                let want = match anchor {
                    Anchor::FirstBlock if h == 1 => p.genesis_target,
                    Anchor::FirstBlock => crate::asert::next_target(
                        p.genesis_target,
                        p.pow_limit,
                        1,
                        run.stamps[1] - 600,
                        h as u32 - 1,
                        run.stamps[h - 1],
                        600,
                        12 * 3600,
                    ),
                    Anchor::Genesis => crate::asert::next_target(
                        p.genesis_target,
                        p.pow_limit,
                        0,
                        p.genesis_time - 600,
                        h as u32 - 1,
                        run.stamps[h - 1],
                        600,
                        12 * 3600,
                    ),
                };
                assert_eq!(run.targets[h], want, "{anchor:?}, height {h}");
            }
        }
    }

    #[test]
    fn asert_holds_a_calibrated_network_on_schedule() {
        let p = Params::mainnet();
        let c = calibrated(&p);
        let run = simulate(&SimConfig {
            rule: asert(12, Anchor::FirstBlock),
            max_seconds: 365.0 * 86_400.0,
            ..cfg(&p, &cores(c), u32::MAX, 3)
        });
        // A year of blocks within 1%, and no target ever far from genesis.
        let ideal = 365.0 * 86_400.0 / 600.0;
        assert!(
            (run.height() as f64 / ideal - 1.0).abs() < 0.01,
            "{}",
            run.height()
        );
        for &t in &run.targets[1..] {
            let r = t as f64 / p.genesis_target as f64;
            assert!((0.7..1.4).contains(&r), "{r}");
        }
        let steady = cores(c);
        let rec = run.recovery(&cfg(&p, &steady, u32::MAX, 3), 0.0, 7.0 * 86_400.0);
        assert_eq!(rec.first, Some(0.0));
    }

    #[test]
    fn asert_recovers_from_a_99_percent_drop_in_about_four_days() {
        // 1,000 cores, then 10 from day 30: a 12-hour half-life brings the
        // expected interval back into 450–800 s in about 4 days (an
        // independent Python model of the same rule gave 4.0); the window
        // rule takes years.
        let p = Params::mainnet();
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 1000.0,
            },
            Phase {
                from_seconds: 30.0 * 86_400.0,
                cores: 10.0,
            },
        ];
        let since = 30.0 * 86_400.0;
        let mut firsts = vec![];
        for seed in 0..40 {
            let c = SimConfig {
                rule: asert(12, Anchor::FirstBlock),
                max_seconds: 120.0 * 86_400.0,
                ..cfg(&p, &phases, u32::MAX, seed)
            };
            let r = simulate(&c).recovery(&c, since, 7.0 * 86_400.0);
            firsts.push(r.first.unwrap() / 86_400.0);
            assert!(r.sustained.is_some());
        }
        firsts.sort_by(f64::total_cmp);
        let median = firsts[20];
        assert!((3.6..4.5).contains(&median), "{median}");
        let c = SimConfig {
            max_seconds: 120.0 * 86_400.0,
            ..cfg(&p, &phases, u32::MAX, 1)
        };
        assert_eq!(simulate(&c).recovery(&c, since, 7.0 * 86_400.0).first, None);
    }

    #[test]
    fn the_half_life_decides_whether_recovery_holds() {
        // After a 99% drop, a 6-hour half-life finds a 7-day in-band
        // stretch but then leaves the band again; 24 hours never does
        // within the year. The stretch starting is not the same as staying.
        let p = Params::mainnet();
        let phases = [
            Phase {
                from_seconds: 0.0,
                cores: 1000.0,
            },
            Phase {
                from_seconds: 30.0 * 86_400.0,
                cores: 10.0,
            },
        ];
        let since = 30.0 * 86_400.0;
        let left = |h| {
            (0..10)
                .filter(|&seed| {
                    let c = SimConfig {
                        rule: asert(h, Anchor::FirstBlock),
                        max_seconds: 365.0 * 86_400.0,
                        ..cfg(&p, &phases, u32::MAX, seed)
                    };
                    let r = simulate(&c).recovery(&c, since, 7.0 * 86_400.0);
                    assert!(r.sustained.is_some() && r.time_out_after.unwrap() < 0.2);
                    r.left_after.unwrap()
                })
                .count()
        };
        assert_eq!(left(6), 10);
        assert_eq!(left(24), 0);
    }

    #[test]
    fn a_launch_delay_matters_only_with_a_genesis_anchor() {
        let p = Params::mainnet();
        let c = calibrated(&p);
        let first_day = |anchor, delay| {
            let run = simulate(&SimConfig {
                rule: asert(12, anchor),
                launch_delay: delay,
                max_seconds: 86_400.0,
                ..cfg(&p, &cores(c), u32::MAX, 5)
            });
            run.height()
        };
        let base = first_day(Anchor::FirstBlock, 0);
        assert_eq!(first_day(Anchor::FirstBlock, 30 * 86_400), base);
        assert_eq!(first_day(Anchor::Genesis, 0), base);
        // 30 days late: genesis-anchored ASERT is 60 half-lives behind, so
        // it mines at the floor (16× easier) until it catches up.
        assert!(
            first_day(Anchor::Genesis, 30 * 86_400) > 10 * base,
            "{}",
            first_day(Anchor::Genesis, 30 * 86_400)
        );
        // The window rule never looks at genesis's time.
        let window = |delay| {
            simulate(&SimConfig {
                launch_delay: delay,
                max_seconds: 86_400.0,
                ..cfg(&p, &cores(c), u32::MAX, 5)
            })
            .height()
        };
        assert_eq!(window(0), window(30 * 86_400));
    }

    #[test]
    fn jittered_clocks_stay_within_the_rules() {
        let p = Params::mainnet();
        let c = calibrated(&p);
        let run = simulate(&SimConfig {
            rule: asert(12, Anchor::FirstBlock),
            clock_jitter: 3600,
            max_seconds: 30.0 * 86_400.0,
            ..cfg(&p, &cores(c), u32::MAX, 9)
        });
        let mut off = 0u64;
        for h in 1..run.stamps.len() {
            let wall = p.genesis_time + run.times[h].floor() as u64;
            let mtp = median_time_past(&run.stamps[..h], 11);
            assert!(run.stamps[h] > mtp);
            assert!(
                run.stamps[h] <= wall + 3600 || run.stamps[h] == mtp + 1,
                "{h}"
            );
            assert!(run.stamps[h] + 3600 >= wall, "{h}");
            off = off.max(run.stamps[h].abs_diff(wall));
        }
        assert!(off > 3000, "jitter used: {off}");
    }

    #[test]
    fn recovery_and_daily_counts_on_a_known_run() {
        let p = Params::mainnet();
        let steady = cores(calibrated(&p));
        let cf = SimConfig {
            max_seconds: 20.0 * 86_400.0,
            ..cfg(&p, &steady, u32::MAX, 2)
        };
        let run = simulate(&cf);
        let days = run.blocks_per_day(0.0, 20.0 * 86_400.0);
        assert_eq!(days.len(), 20);
        let in_days: u32 = days.iter().sum();
        assert_eq!(
            in_days as usize,
            run.times
                .iter()
                .skip(1)
                .filter(|&&t| t <= 20.0 * 86_400.0)
                .count()
        );
        // Calibrated: in band from the start, for good.
        let r = run.recovery(&cf, 0.0, 7.0 * 86_400.0);
        assert_eq!(
            (r.first, r.sustained, r.blocks_until_sustained),
            (Some(0.0), Some(0.0), Some(0))
        );
        assert_eq!(r.blocks_30_days, None, "the run is only 20 days");
        // The window rule with a calibrated network never leaves the band.
        assert_eq!((r.left_after, r.time_out_after), (Some(false), Some(0.0)));
        // Too short to sustain 30 days.
        assert_eq!(run.recovery(&cf, 0.0, 30.0 * 86_400.0).sustained, None);
        // No cores: never in band.
        let empty = cores(0.0);
        let none = SimConfig {
            max_seconds: 86_400.0,
            ..cfg(&p, &empty, u32::MAX, 2)
        };
        let r = simulate(&none).recovery(&none, 0.0, 3600.0);
        assert_eq!((r.first, r.first_block), (None, None));
    }

    #[test]
    fn daily_bursts_cover_fractional_horizons() {
        for days in [0.1, 0.5, 1.0, 1.5, 2.25, 365.0] {
            let phases = daily_bursts(days, 100.0, 6.0, 1.0);
            check_phases(&phases).unwrap();
            assert!(
                phases.iter().all(|p| p.from_seconds < days * 86_400.0),
                "{days}"
            );
            // Every day that starts within the horizon has its burst.
            let bursts = phases.iter().filter(|p| p.cores == 100.0).count();
            assert_eq!(bursts as f64, days.ceil(), "{days}");
        }
        assert_eq!(
            daily_bursts(0.1, 100.0, 6.0, 1.0).len(),
            1,
            "2.4 h: the burst only"
        );
        let one_and_a_half = daily_bursts(1.5, 100.0, 6.0, 1.0);
        assert_eq!(
            one_and_a_half.len(),
            4,
            "day 2's burst and its end are both inside"
        );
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
