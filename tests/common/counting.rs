//! A counting global allocator for the scale benchmarks, one per test
//! binary (each benchmark is its own binary, so two never share these
//! counters).

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Counts live heap bytes (as requested) and their peak, so a measurement
/// can report what an operation allocated at most on top of what was live
/// before it. Every call, `realloc` included, goes straight to the system
/// allocator, so a growing buffer is resized in place where the system
/// allocator can: the counts change by the size difference only. Set
/// `BQPCOIN_SCALE_NO_COUNT` to skip the counting (for timings).
struct Counting;
pub static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Every byte ever allocated, freed since or not.
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicBool = AtomicBool::new(true);

fn grew(by: usize) {
    if COUNT.load(Ordering::Relaxed) {
        let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
        PEAK.fetch_max(now, Ordering::Relaxed);
        TOTAL.fetch_add(by, Ordering::Relaxed);
    }
}

fn shrank(by: usize) {
    if COUNT.load(Ordering::Relaxed) {
        LIVE.fetch_sub(by, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged to the system allocator.
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from this allocator with layout `l`.
        unsafe { System.dealloc(p, l) };
        shrank(l.size());
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged; the caller upholds realloc's contract.
        let q = unsafe { System.realloc(p, l, new_size) };
        if !q.is_null() {
            if new_size >= l.size() {
                grew(new_size - l.size());
            } else {
                shrank(l.size() - new_size);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Run `f`; return its result, its time, and the most it had allocated at
/// once on top of what was live when it started.
pub fn measure<R>(f: impl FnOnce() -> R) -> (R, Duration, usize) {
    let (r, took, peak, _) = measure_kept(f);
    (r, took, peak)
}

/// [`measure`], also returning what stayed allocated once `f` returned (on
/// top of what was live when it started).
pub fn measure_kept<R>(f: impl FnOnce() -> R) -> (R, Duration, usize, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let t = Instant::now();
    let r = f();
    let took = t.elapsed();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    (
        r,
        took,
        peak,
        LIVE.load(Ordering::Relaxed).saturating_sub(base),
    )
}

/// Run `f`; return its result and how much it allocated in all, whether or
/// not it was freed again: a measure of copying that no timing disturbs.
pub fn allocated<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = TOTAL.load(Ordering::Relaxed);
    let r = f();
    (r, TOTAL.load(Ordering::Relaxed) - before)
}

pub fn mib(b: usize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

/// Count allocations unless `BQPCOIN_SCALE_NO_COUNT` is set (for timings:
/// peaks then read 0). Each benchmark calls this first.
pub fn configure() {
    if std::env::var_os("BQPCOIN_SCALE_NO_COUNT").is_some() {
        COUNT.store(false, Ordering::Relaxed);
    }
}
