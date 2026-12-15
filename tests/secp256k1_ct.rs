//! The claim prover's constant-time secp256k1 arithmetic
//! (`src/stark/secp256k1.rs`): the same answers as the variable-time
//! reference and as `k256`, on edge cases and many random keys, and a
//! statistical timing check.
//!
//! Timing (`#[ignore]`d: it needs a quiet machine and minutes): a
//! dudect-style test. Two classes of keys, one fixed and one random, are
//! timed in random interleaving, and Welch's t-statistic compares their
//! times; |t| above 4.5 is evidence of a leak. Two statistics are
//! reported: the raw one, over every sample, and one with the slowest 10%
//! dropped, at a threshold taken from both classes pooled (so a slowdown
//! confined to one class is still visible). The test asserts on the
//! cropped one, which interrupts and preemption disturb less, and flags a
//! large raw |t| for investigation. A positive control runs the same
//! harness on the variable-time reference, which must show a leak. A low
//! |t| is evidence, not proof: it says this machine, this build and these
//! inputs showed no difference.
//!
//! ```bash
//! cargo test --release --test secp256k1_ct -- --ignored --nocapture --test-threads=1
//! ```

use bqpcoin::stark::secp256k1::{self, group_order};
use num_bigint::BigUint;
use rand::{RngExt, SeedableRng, rngs::StdRng};

fn bytes(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut k = [0u8; 32];
    k[32 - b.len()..].copy_from_slice(&b);
    k
}

fn k256_compressed(k: &[u8; 32]) -> Vec<u8> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let sk = k256::SecretKey::from_slice(k).unwrap();
    sk.public_key().to_encoded_point(true).as_bytes().to_vec()
}

fn k256_uncompressed(k: &[u8; 32]) -> Vec<u8> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let sk = k256::SecretKey::from_slice(k).unwrap();
    sk.public_key().to_encoded_point(false).as_bytes().to_vec()
}

/// Keys at the edges: tiny, near the order, every window 0 or 15, one bit
/// set at each end, and alternating windows.
fn edge_keys() -> Vec<[u8; 32]> {
    let n = group_order();
    let mut keys = vec![
        bytes(&BigUint::from(1u32)),
        bytes(&BigUint::from(2u32)),
        bytes(&BigUint::from(15u32)),
        bytes(&BigUint::from(16u32)),
        bytes(&(n - 1u32)),
        bytes(&(n - 2u32)),
        bytes(&(BigUint::from(1u32) << 255)),
        bytes(&((BigUint::from(1u32) << 252) - 1u32)),
    ];
    keys.push({
        let mut k = [0xf0u8; 32];
        k[0] = 0x70;
        k
    });
    keys.push({
        let mut k = [0x0fu8; 32];
        k[0] = 0x0f;
        k
    });
    keys
}

#[test]
fn public_keys_match_the_reference_and_k256() {
    let mut rng = StdRng::seed_from_u64(42);
    let mut keys = edge_keys();
    while keys.len() < 200 {
        let k: [u8; 32] = rng.random();
        if secp256k1::scalar(&k).is_some() {
            keys.push(k);
        }
    }
    for k in &keys {
        let q = secp256k1::public_point(k).unwrap();
        assert_eq!(q.compressed().to_vec(), k256_compressed(k), "{k:02x?}");
        assert_eq!(q.uncompressed().to_vec(), k256_uncompressed(k), "{k:02x?}");
        assert_eq!(
            secp256k1::public_key(k).unwrap(),
            secp256k1::public_key_vartime(k).unwrap()
        );
    }
}

/// The range check: 0 and everything from n up are refused, 1 and n − 1
/// accepted.
#[test]
fn the_range_check_is_exact() {
    let n = group_order();
    for v in [
        BigUint::ZERO,
        n.clone(),
        n + 1u32,
        (BigUint::from(1u32) << 256) - 1u32,
    ] {
        assert!(secp256k1::scalar(&bytes(&v)).is_none(), "{v}");
        assert!(secp256k1::public_key(&bytes(&v)).is_none(), "{v}");
    }
    for v in [BigUint::from(1u32), n - 1u32] {
        assert!(secp256k1::scalar(&bytes(&v)).is_some(), "{v}");
    }
}

/// The three exceptional keys (public: derived from the offset) still get
/// their public key, from the reference arithmetic, and only they.
#[test]
fn exceptional_keys_still_have_public_keys() {
    let n = group_order();
    let s = secp256k1::offset_scalar();
    for v in [
        (n - &s) % n,
        (BigUint::from(4u32) + n - &s) % n,
        (n + n - (BigUint::from(2u32) * &s) % n) % n,
    ] {
        let k = bytes(&v);
        assert!(matches!(
            bqpcoin::stark::claim::generate_trace(&k),
            Err(secp256k1::ScalarError::Exceptional)
        ));
        assert_eq!(
            secp256k1::public_key(&k).unwrap().to_vec(),
            k256_compressed(&k)
        );
    }
}

// ---------------------------------------------------------------------------
// Timing
// ---------------------------------------------------------------------------

/// Welch's t between two samples. With no variance in either, the classes
/// are either identical (0) or perfectly separated (a signed infinity).
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |v: &[f64]| {
        let m = v.iter().sum::<f64>() / v.len() as f64;
        let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() - 1) as f64;
        (m, var, v.len() as f64)
    };
    let ((ma, va, na), (mb, vb, nb)) = (stats(a), stats(b));
    let se = (va / na + vb / nb).sqrt();
    if se == 0.0 {
        if ma == mb {
            0.0
        } else {
            (ma - mb).signum() * f64::INFINITY
        }
    } else {
        (ma - mb) / se
    }
}

/// The value below which `keep` of `pooled` falls.
fn percentile(pooled: &[f64], keep: f64) -> f64 {
    let mut v = pooled.to_vec();
    v.sort_by(|x, y| x.partial_cmp(y).unwrap());
    v[((v.len() as f64 * keep) as usize).min(v.len() - 1)]
}

/// Welch's t, raw and with the slowest 10% dropped at a threshold taken
/// from both classes pooled.
struct Stats {
    raw: f64,
    cropped: f64,
}

fn welch_stats(a: &[f64], b: &[f64]) -> Stats {
    let pooled: Vec<f64> = a.iter().chain(b).copied().collect();
    let cut = percentile(&pooled, 0.9);
    let keep = |v: &[f64]| v.iter().copied().filter(|&x| x <= cut).collect::<Vec<_>>();
    Stats {
        raw: welch(a, b),
        cropped: welch(&keep(a), &keep(b)),
    }
}

/// The review's example: a slowdown in 10% of one class. Each class's own
/// slowest 10% would drop exactly the slow samples and hide it (t = 0);
/// the raw statistic and the pooled threshold both still see it.
#[test]
fn a_slowdown_in_one_class_is_not_cropped_away() {
    let a: Vec<f64> = [99.0; 500].into_iter().chain([101.0; 500]).collect();
    let b: Vec<f64> = [99.0; 500]
        .into_iter()
        .chain([101.0; 400])
        .chain([201.0; 100])
        .collect();
    let per_class = |v: &[f64]| {
        let mut v = v.to_vec();
        v.sort_by(|x, y| x.partial_cmp(y).unwrap());
        v[..v.len() * 9 / 10].to_vec()
    };
    assert_eq!(welch(&per_class(&a), &per_class(&b)), 0.0, "the blind spot");
    let s = welch_stats(&a, &b);
    assert!((s.raw + 10.41).abs() < 0.01, "raw t = {}", s.raw);
    assert!(
        s.cropped != 0.0,
        "pooled cropping still differs: {}",
        s.cropped
    );
}

/// Constant classes: equal ones give 0, different ones a signed infinity
/// (never 0), raw and cropped.
#[test]
fn constant_classes_are_identical_or_separated() {
    let (a, b) = (vec![100.0; 1000], vec![101.0; 1000]);
    assert_eq!(welch(&a, &a), 0.0);
    assert_eq!(welch(&a, &b), f64::NEG_INFINITY);
    assert_eq!(welch(&b, &a), f64::INFINITY);
    let s = welch_stats(&a, &b);
    assert_eq!((s.raw, s.cropped), (f64::NEG_INFINITY, f64::NEG_INFINITY));
    let s = welch_stats(&a, &a);
    assert_eq!((s.raw, s.cropped), (0.0, 0.0));
}

/// Time `f` on a fixed key (class 0) and on random keys (class 1),
/// interleaved at random: Welch's t of the two classes, raw and cropped.
fn dudect(samples: usize, fixed: [u8; 32], f: impl Fn(&[u8; 32])) -> Stats {
    let mut rng = StdRng::seed_from_u64(7);
    let (mut a, mut b) = (Vec::new(), Vec::new());
    // Inputs first, so drawing them isn't timed.
    let plan: Vec<(bool, [u8; 32])> = (0..samples)
        .map(|_| {
            if rng.random::<bool>() {
                (false, fixed)
            } else {
                loop {
                    let k: [u8; 32] = rng.random();
                    if secp256k1::scalar(&k).is_some() {
                        break (true, k);
                    }
                }
            }
        })
        .collect();
    for _ in 0..samples / 20 {
        f(&fixed); // warm up
    }
    for (random, k) in &plan {
        let start = std::time::Instant::now();
        f(std::hint::black_box(k));
        let t = start.elapsed().as_nanos() as f64;
        if *random { b.push(t) } else { a.push(t) }
    }
    welch_stats(&a, &b)
}

/// Print both statistics, and flag a large raw one for investigation.
fn report(name: &str, s: &Stats) {
    println!("{name}: t = {:.2} (raw {:.2})", s.cropped, s.raw);
    if s.raw.abs() > 4.5 {
        println!(
            "  {name}: raw |t| = {:.2} > 4.5: investigate (outliers, or a slow path in one class)",
            s.raw.abs()
        );
    }
}

/// A fixed key with few bits set: what makes double-and-add fast.
fn sparse_key() -> [u8; 32] {
    bytes(&BigUint::from(3u32))
}

#[test]
#[ignore = "timing: run on a quiet machine with --release --ignored --nocapture"]
fn public_point_shows_no_timing_difference() {
    // 100,000 samples: at 20,000 a regression to variable-time inversion
    // (crypto-bigint's `invert_vartime`) reached only |t| = 4.0; at this
    // size it is caught.
    let t = dudect(100_000, sparse_key(), |k| {
        std::hint::black_box(secp256k1::public_point(k));
    });
    report("public_point", &t);
    // Positive control: the same harness sees the variable-time reference.
    let control = dudect(20_000, sparse_key(), |k| {
        std::hint::black_box(secp256k1::public_key_vartime(k));
    });
    report("variable-time reference (control)", &control);
    assert!(
        control.cropped.abs() > 4.5,
        "the harness can't see a known leak"
    );
    assert!(
        t.cropped.abs() < 4.5,
        "public_point: |t| = {:.2}",
        t.cropped.abs()
    );
}

#[test]
#[ignore = "timing: run on a quiet machine with --release --ignored --nocapture"]
fn claim_witness_generation_shows_no_timing_difference() {
    let t = dudect(4_000, sparse_key(), |k| {
        std::hint::black_box(bqpcoin::stark::claim::generate_trace(k).unwrap());
    });
    report("claim::generate_trace", &t);
    assert!(
        t.cropped.abs() < 4.5,
        "generate_trace: |t| = {:.2}",
        t.cropped.abs()
    );
}
