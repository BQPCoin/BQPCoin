//! What the peers' download threads share, so that several peers offering
//! the same chain cost one download and one proof-of-work check, not one
//! per peer.
//!
//! **Bodies** ([`Downloads`]). A block is fetched from one peer at a time;
//! others that have it stand by. Asking everyone had one virtue, that no
//! single peer could hold a block back, and these rules keep it:
//! * A fetch has an allowance: a fixed wait, plus time for the bytes that
//!   do arrive at a modest rate. Once it is overdue, every peer standing by
//!   may ask for its blocks at once, and the late peer never again keeps
//!   others waiting on this connection.
//! * A block that a peer was asked for and didn't deliver (it left, lacked
//!   it, or sent a body we refused) is open to everyone from then on.
//!   Otherwise colluding peers could pass it on, each just within its
//!   allowance.
//! * A peer that delivers in time, but far slower than one standing by is
//!   likely to, gives way between batches.
//!
//! So a block can be delayed by one allowance, whoever colludes, and a peer
//! can do that once per connection.
//!
//! **Headers** ([`PowChecks`]). A header one thread is evaluating isn't
//! evaluated by another, which takes the next ones instead, or waits.

use crate::block::BlockHeader;
use crate::hash::Hash512;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How often a peer standing by looks whether its blocks have arrived, or
/// are its to fetch.
pub(crate) const STANDBY_TICK: Duration = Duration::from_millis(100);
/// A peer standing by that hasn't looked for this long isn't waited for (it
/// may be checking headers, or gone).
const STANDBY_FRESH: Duration = Duration::from_millis(500);
/// Arriving bytes extend a fetch's allowance at this rate, per second: a
/// slow link delivering a large block isn't overdue.
const MIN_RATE: f64 = 512.0 * 1024.0;
/// Undelivered blocks remembered. Each took a header with valid
/// proof-of-work, so pushing one out isn't free.
const MAX_FAILED: usize = 1024;
/// Seconds per unit (one block, or 1 MiB) presumed of a peer that hasn't
/// delivered yet.
const PRESUMED_PACE: f64 = 0.1;

/// Another peer standing by at pace `other` is worth handing over to from
/// `mine`. Not for small differences: a handover costs up to a
/// [`STANDBY_TICK`].
fn much_faster(other: f64, mine: f64) -> bool {
    mine > 2.0 * other + 0.05
}

struct Claim {
    peer: u64,
    /// Anyone may fetch it: the claimant is late, or was before, or
    /// another failed to deliver it.
    open: bool,
}

/// One peer's fetching.
struct Fetcher {
    /// Bytes received on its link, counted as they arrive.
    received: Arc<AtomicU64>,
    /// The current batch: when it was requested, the blocks still to come
    /// and delivered, the bytes credited, and `received` when the last
    /// credit was taken.
    since: Instant,
    left: usize,
    done: usize,
    credited: u64,
    mark: u64,
    /// Seconds per unit over its last batch.
    pace: Option<f64>,
    /// It has been overdue on this connection.
    late: bool,
    /// The first block it is standing by for, and when it last looked.
    standby: Option<(Hash512, Instant)>,
}

impl Fetcher {
    fn pace(&self) -> f64 {
        if self.late {
            f64::INFINITY
        } else {
            self.pace.unwrap_or(PRESUMED_PACE)
        }
    }
}

struct Table {
    /// Blocks being fetched. Every entry belongs to a connected peer's
    /// current batch, so there are few.
    claims: HashMap<Hash512, Claim>,
    /// Blocks some peer failed to deliver, oldest first.
    failed: VecDeque<Hash512>,
    fetchers: HashMap<u64, Fetcher>,
}

impl Table {
    fn note_failed(&mut self, hash: Hash512) {
        if !self.failed.contains(&hash) {
            if self.failed.len() == MAX_FAILED {
                self.failed.pop_front();
            }
            self.failed.push_back(hash);
        }
    }
}

/// Which peer fetches which block (see the module docs).
pub(crate) struct Downloads {
    table: Mutex<Table>,
    /// The fixed part of a fetch's allowance.
    wait: Duration,
    /// Unfinished bytes count towards an allowance up to this many, so
    /// other traffic can't stretch it without end.
    max_block: u64,
}

impl Downloads {
    pub(crate) fn new(wait: Duration, max_block: usize) -> Self {
        Downloads {
            table: Mutex::new(Table {
                claims: HashMap::new(),
                failed: VecDeque::new(),
                fetchers: HashMap::new(),
            }),
            wait,
            max_block: max_block as u64,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A peer connected; `received` counts its link's incoming bytes.
    pub(crate) fn join(&self, peer: u64, received: Arc<AtomicU64>) {
        self.lock().fetchers.insert(
            peer,
            Fetcher {
                received,
                since: Instant::now(),
                left: 0,
                done: 0,
                credited: 0,
                mark: 0,
                pace: None,
                late: false,
                standby: None,
            },
        );
    }

    /// A peer is gone: what it was fetching is anyone's.
    pub(crate) fn leave(&self, peer: u64) {
        let mut t = self.lock();
        t.fetchers.remove(&peer);
        let left: Vec<Hash512> = t
            .claims
            .iter()
            .filter(|(_, c)| c.peer == peer)
            .map(|(h, _)| *h)
            .collect();
        for h in left {
            t.claims.remove(&h);
            t.note_failed(h);
        }
    }

    fn credit(&self, f: &Fetcher) -> u64 {
        (f.received.load(Ordering::Relaxed) - f.mark).min(self.max_block)
    }

    fn overdue(&self, f: &Fetcher, now: Instant) -> bool {
        let bytes = f.credited + self.credit(f);
        let allowed = self.wait + Duration::from_secs_f64(bytes as f64 / MIN_RATE);
        now.saturating_duration_since(f.since) > allowed
    }

    /// `peer` has nothing in flight and wants `want`, in chain order. How
    /// many of them, from the first, it should ask for now; 0: stand by, and
    /// ask again within a [`STANDBY_TICK`].
    ///
    /// Call it under the lock that says `want` aren't stored, and
    /// [`finished`](Self::finished) only once a delivered block is: then no
    /// block is seen as neither stored nor being fetched.
    pub(crate) fn request(&self, peer: u64, want: &[Hash512], now: Instant) -> usize {
        let Some(first) = want.first() else { return 0 };
        let mut t = self.lock();
        let t = &mut *t;
        if !t.fetchers.contains_key(&peer) {
            return want.len(); // gone already: nothing to share
        }
        // A late peer's blocks are everyone's.
        if let Some(c) = t.claims.get(first)
            && c.peer != peer
            && !c.open
            && t.fetchers.get(&c.peer).is_none_or(|f| self.overdue(f, now))
        {
            let slow = c.peer;
            if let Some(f) = t.fetchers.get_mut(&slow) {
                f.late = true;
            }
            for c in t.claims.values_mut().filter(|c| c.peer == slow) {
                c.open = true;
            }
        }
        let closed = |h: &Hash512| matches!(t.claims.get(h), Some(c) if c.peer != peer && !c.open);
        let free = want.iter().take_while(|h| !closed(h)).count();
        let mine = t.fetchers[&peer].pace();
        let give_way = !t.claims.contains_key(first)
            && t.fetchers.iter().any(|(id, f)| {
                *id != peer
                    && f.standby.is_some_and(|(h, at)| {
                        h == *first && now.saturating_duration_since(at) < STANDBY_FRESH
                    })
                    && much_faster(f.pace(), mine)
            });
        let f = t.fetchers.get_mut(&peer).expect("checked above");
        if free == 0 || give_way {
            f.standby = Some((*first, now));
            return 0;
        }
        f.standby = None;
        f.since = now;
        f.left = free;
        f.done = 0;
        f.credited = 0;
        f.mark = f.received.load(Ordering::Relaxed);
        let late = f.late;
        for h in &want[..free] {
            let open = late || t.failed.contains(h);
            t.claims.entry(*h).or_insert(Claim { peer, open });
        }
        free
    }

    /// `peer` answered for `hash`: with the block, now stored
    /// (`delivered`), or with one we refused, or that it doesn't have it.
    pub(crate) fn finished(&self, peer: u64, hash: &Hash512, delivered: bool, now: Instant) {
        let mut t = self.lock();
        if delivered {
            t.claims.remove(hash);
            t.failed.retain(|h| h != hash);
        } else if t.claims.get(hash).is_some_and(|c| c.peer == peer) {
            t.claims.remove(hash);
            t.note_failed(*hash);
        }
        let Some(f) = t.fetchers.get_mut(&peer) else {
            return;
        };
        f.credited += self.credit(f);
        f.mark = f.received.load(Ordering::Relaxed);
        f.left = f.left.saturating_sub(1);
        f.done += delivered as usize;
        if f.left == 0 && f.done > 0 {
            let units = f.done as f64 + f.credited as f64 / (1 << 20) as f64;
            f.pace = Some(now.saturating_duration_since(f.since).as_secs_f64() / units);
        }
    }
}

/// Headers whose proof-of-work is being evaluated now.
#[derive(Default)]
pub(crate) struct PowChecks {
    busy: Mutex<HashSet<Hash512>>,
    done: Condvar,
    /// Headers looked at when choosing what to take.
    #[cfg(test)]
    visits: AtomicU64,
}

/// Headers taken for evaluation, given back when dropped.
struct Taken<'a> {
    checks: &'a PowChecks,
    hashes: Vec<Hash512>,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let mut busy = self.checks.lock();
        for h in &self.hashes {
            busy.remove(h);
        }
        self.checks.done.notify_all();
    }
}

impl PowChecks {
    fn lock(&self) -> MutexGuard<'_, HashSet<Hash512>> {
        self.busy.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Make sure every one of `headers` has valid proof-of-work, evaluating
    /// `batch` at a time those nobody has or is. `known` tells which of some
    /// hashes are verified already; `verify` evaluates a batch, and `record`
    /// makes a verified one known. Stops at the first batch that fails.
    ///
    /// A header that fails for another caller is evaluated again here, so
    /// each caller learns of its own bad headers.
    pub(crate) fn check<E>(
        &self,
        headers: &[BlockHeader],
        batch: usize,
        known: impl Fn(&[Hash512]) -> Vec<bool>,
        verify: impl Fn(&[BlockHeader]) -> Result<(), E>,
        record: impl Fn(&[Hash512]),
    ) -> Result<(), E> {
        let hashes: Vec<Hash512> = headers.iter().map(|h| h.hash()).collect();
        let mut todo: VecDeque<(Hash512, &BlockHeader)> = hashes
            .iter()
            .zip(known(&hashes))
            .zip(headers)
            .filter(|((_, known), _)| !known)
            .map(|((h, _), header)| (*h, header))
            .collect();
        // Busy when their turn came: looked at again after all the others,
        // so that a long run is walked through, not rescanned per batch.
        let mut deferred = VecDeque::new();
        loop {
            // Take what is free first and ask what is known second: a
            // header is given back only after it is recorded, so one that is
            // neither busy nor known is really unverified.
            let mut taken: Vec<(Hash512, &BlockHeader)> = vec![];
            {
                let mut busy = self.lock();
                while taken.len() < batch.max(1) {
                    let Some(next) = todo.pop_front() else { break };
                    #[cfg(test)]
                    self.visits.fetch_add(1, Ordering::Relaxed);
                    if busy.insert(next.0) {
                        taken.push(next);
                    } else {
                        deferred.push_back(next);
                    }
                }
                if taken.is_empty() {
                    let Some((first, _)) = deferred.front() else {
                        return Ok(());
                    };
                    while busy.contains(first) {
                        busy = self.done.wait(busy).unwrap_or_else(|e| e.into_inner());
                    }
                    std::mem::swap(&mut todo, &mut deferred);
                    continue;
                }
            }
            let hashes: Vec<Hash512> = taken.iter().map(|(h, _)| *h).collect();
            let given_back = Taken {
                checks: self,
                hashes: hashes.clone(),
            };
            let need: Vec<BlockHeader> = taken
                .iter()
                .zip(known(&hashes))
                .filter(|(_, known)| !known)
                .map(|((_, h), _)| (*h).clone())
                .collect();
            if !need.is_empty() {
                verify(&need)?;
                record(&need.iter().map(|h| h.hash()).collect::<Vec<_>>());
            }
            drop(given_back);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    const WAIT: Duration = Duration::from_secs(10);
    const MIB: u64 = 1 << 20;

    fn h(i: u8) -> Hash512 {
        Hash512([i; 64])
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    /// Peers 1 to `n`, and their byte counters.
    fn downloads(n: u64) -> (Downloads, Vec<Arc<AtomicU64>>) {
        let d = Downloads::new(WAIT, 16 * MIB as usize);
        let c: Vec<_> = (1..=n).map(|_| Arc::new(AtomicU64::new(0))).collect();
        for (i, c) in c.iter().enumerate() {
            d.join(i as u64 + 1, c.clone());
        }
        (d, c)
    }

    #[test]
    fn one_peer_fetches_and_the_others_stand_by() {
        let (d, _) = downloads(3);
        let t = Instant::now();
        let want = [h(1), h(2), h(3)];
        assert_eq!(d.request(1, &want[..2], t), 2);
        assert_eq!(d.request(2, &want, t), 0);
        // Another branch isn't held up.
        assert_eq!(d.request(3, &[h(9)], t), 1);
        d.finished(1, &h(1), true, t);
        assert_eq!(d.request(2, &want[1..], t), 0);
        d.finished(1, &h(2), true, t);
        assert_eq!(d.request(2, &want[2..], t), 1);
        // Only up to a block someone else is fetching.
        assert_eq!(d.request(1, &[h(5), h(3), h(6)], t), 1);
    }

    /// A block one peer lacked, or left with, is open to all from then on:
    /// peers can't pass it round, each within its allowance.
    #[test]
    fn an_undelivered_block_is_open_to_all() {
        for gone in [false, true] {
            let (d, _) = downloads(3);
            let t = Instant::now();
            assert_eq!(d.request(1, &[h(1)], t), 1);
            assert_eq!(d.request(2, &[h(1)], t), 0);
            if gone {
                d.leave(1);
            } else {
                d.finished(1, &h(1), false, t);
            }
            assert_eq!(d.request(2, &[h(1)], t), 1);
            assert_eq!(d.request(3, &[h(1)], t), 1);
            d.finished(3, &h(1), true, t);
            // Only that block, and only until it is delivered.
            assert_eq!(d.request(2, &[h(2)], t), 1);
            assert_eq!(d.request(3, &[h(2)], t), 0);
            let mut t = d.lock();
            assert!(t.failed.is_empty());
            for i in 0..=MAX_FAILED as u32 {
                t.note_failed(crate::hash::tagged_hash("t", &[&i.to_le_bytes()]));
            }
            assert_eq!(t.failed.len(), MAX_FAILED);
            drop(t);
            (1..=3).for_each(|p| d.leave(p));
            assert!(d.lock().claims.is_empty() && d.lock().fetchers.is_empty());
        }
    }

    /// Overdue: everyone standing by may ask, and the late peer's next
    /// fetch never keeps anyone waiting.
    #[test]
    fn an_overdue_fetch_is_open_to_all() {
        let (d, _) = downloads(3);
        let t = Instant::now();
        let want = [h(1), h(2)];
        assert_eq!(d.request(1, &want, t), 2);
        assert_eq!(d.request(2, &want, t + WAIT), 0);
        let t = t + WAIT + secs(0.1);
        assert_eq!(d.request(2, &want, t), 2);
        assert_eq!(d.request(3, &want, t), 2);
        for x in &want {
            d.finished(2, x, true, t);
        }
        assert_eq!(d.request(1, &[h(3)], t), 1);
        assert_eq!(d.request(2, &[h(3)], t), 1);
        // The other way round, one peer is enough.
        assert_eq!(d.request(3, &[h(4)], t), 1);
        assert_eq!(d.request(1, &[h(4)], t), 0);
    }

    /// Bytes arriving at a modest rate extend the allowance, but no more
    /// than one block's worth without a block.
    #[test]
    fn a_large_block_on_a_slow_link_isnt_overdue() {
        let (d, c) = downloads(2);
        let t = Instant::now();
        assert_eq!(d.request(1, &[h(1), h(2)], t), 2);
        c[0].store(15 * MIB, Ordering::Relaxed);
        assert_eq!(d.request(2, &[h(1)], t + secs(39.0)), 0);
        d.finished(1, &h(1), true, t + secs(39.0));
        c[0].store(1000 * MIB, Ordering::Relaxed);
        // 10 s + (15 + 16) MiB at 512 KiB/s.
        assert_eq!(d.request(2, &[h(2)], t + secs(71.0)), 0);
        assert_eq!(d.request(2, &[h(2)], t + secs(73.0)), 1);
    }

    /// A peer that is slow, but never overdue, keeps the lead for one batch
    /// only; peers of similar speed don't hand over.
    #[test]
    fn a_slow_peer_gives_way_between_batches() {
        let (d, _) = downloads(2);
        let t = Instant::now();
        assert_eq!(d.request(1, &[h(1)], t), 1);
        d.finished(1, &h(1), true, t + secs(9.0));
        let t = t + secs(9.0);
        // Nobody else wants it: carry on.
        assert_eq!(d.request(1, &[h(2)], t), 1);
        assert_eq!(d.request(2, &[h(2)], t), 0);
        d.finished(1, &h(2), true, t + secs(9.0));
        let t = t + secs(9.0);
        assert_eq!(d.request(2, &[h(9)], t), 1); // busy elsewhere
        d.finished(2, &h(9), true, t + secs(0.1));
        // Peer 2 last stood by for another block.
        assert_eq!(d.request(1, &[h(3)], t), 1);
        assert_eq!(d.request(2, &[h(3), h(4)], t), 0);
        assert_eq!(d.request(2, &[h(3), h(4)], t + secs(8.9)), 0);
        d.finished(1, &h(3), true, t + secs(9.0));
        // Standing by for the block peer 1 wants next: it takes over.
        assert_eq!(d.request(2, &[h(4)], t + secs(9.0)), 1);
        assert_eq!(d.request(1, &[h(4)], t + secs(9.0)), 0);
        d.finished(2, &h(4), true, t + secs(9.1));
        assert_eq!(d.request(1, &[h(5)], t + secs(9.2)), 1);
        assert_eq!(d.request(2, &[h(5)], t + secs(17.9)), 0);
        d.finished(1, &h(5), true, t + secs(18.0));
        d.lock().fetchers.get_mut(&2).unwrap().standby = Some((h(6), t + secs(18.0)));
        assert_eq!(d.request(1, &[h(6)], t + secs(18.0)), 0, "gives way");
        // Unless the other has stopped looking.
        assert_eq!(d.request(1, &[h(6)], t + secs(18.6)), 1);
        assert!(!much_faster(0.10, 0.12) && !much_faster(0.0, 0.01));
        assert!(!much_faster(f64::INFINITY, f64::INFINITY));
    }

    fn headers(n: u64) -> Vec<BlockHeader> {
        (0..n)
            .map(|nonce| BlockHeader {
                version: 1,
                prev: Hash512::ZERO,
                merkle_root: Hash512::ZERO,
                time: 0,
                target: 1,
                nonce,
            })
            .collect()
    }

    /// Several threads with the same headers evaluate each once between
    /// them, and none returns before all are verified.
    #[test]
    fn concurrent_checks_evaluate_each_header_once() {
        let (checks, hs) = (PowChecks::default(), headers(40));
        let known = Mutex::new(HashSet::new());
        let evaluated = AtomicU64::new(0);
        let start = Barrier::new(4);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    start.wait();
                    checks
                        .check(
                            &hs,
                            3,
                            |ids| {
                                let k = known.lock().unwrap();
                                ids.iter().map(|i| k.contains(i)).collect()
                            },
                            |b| {
                                evaluated.fetch_add(b.len() as u64, Ordering::SeqCst);
                                thread::sleep(Duration::from_millis(2));
                                Ok::<_, ()>(())
                            },
                            |ids| known.lock().unwrap().extend(ids.iter().copied()),
                        )
                        .unwrap();
                    assert_eq!(known.lock().unwrap().len(), 40);
                });
            }
        });
        assert_eq!(evaluated.into_inner(), 40);
        assert!(checks.lock().is_empty());
    }

    /// The bookkeeping is linear in the run: each header is looked at once,
    /// or, already known, not at all; a few times under contention.
    #[test]
    fn long_runs_are_walked_through_once() {
        for n in [2_000u64, 12_000] {
            let hs = headers(n);
            let checks = PowChecks::default();
            let lookups = AtomicU64::new(0);
            let run = |known: bool| {
                checks
                    .check(
                        &hs,
                        4,
                        |ids| {
                            lookups.fetch_add(1, Ordering::Relaxed);
                            vec![known; ids.len()]
                        },
                        |_| Ok::<_, ()>(()),
                        |_| {},
                    )
                    .unwrap()
            };
            run(true);
            assert_eq!(checks.visits.load(Ordering::Relaxed), 0);
            assert_eq!(lookups.load(Ordering::Relaxed), 1);
            run(false);
            assert_eq!(checks.visits.swap(0, Ordering::Relaxed), n);
            thread::scope(|s| {
                s.spawn(|| run(false));
                run(false);
            });
            let visits = checks.visits.load(Ordering::Relaxed);
            assert!(visits <= 10 * n, "{visits} visits for {n} headers");
        }
    }

    /// Every caller finds the bad header itself, and nothing stays taken.
    #[test]
    fn each_caller_finds_its_own_bad_header() {
        let (checks, hs) = (PowChecks::default(), headers(8));
        thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    let r = checks.check(
                        &hs,
                        2,
                        |ids| vec![false; ids.len()],
                        |b| {
                            thread::sleep(Duration::from_millis(2));
                            if b.iter().any(|h| h.nonce == 5) {
                                Err("bad")
                            } else {
                                Ok(())
                            }
                        },
                        |_| {},
                    );
                    assert_eq!(r, Err("bad"));
                });
            }
        });
        assert!(checks.lock().is_empty());
    }
}
