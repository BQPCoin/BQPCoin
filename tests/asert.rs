//! ASERT arithmetic (src/asert.rs) against Bitcoin Cash's published
//! aserti3-2d test vectors and BQPCoin's own 128-bit vectors.

use bqpcoin::asert::{U256, next_target, next_target_wide};

/// Bitcoin's compact target encoding, as the vectors use it.
fn from_compact(bits: u32) -> U256 {
    let (size, word) = (bits >> 24, (bits & 0x007f_ffff) as u128);
    if size <= 3 {
        U256::from_u128(word >> (8 * (3 - size)))
    } else {
        U256::from_u128(word).checked_shl(8 * (size - 3)).unwrap()
    }
}

fn to_compact(t: U256) -> u32 {
    let mut size = t.bits().div_ceil(8);
    let mut compact = if size <= 3 {
        (t.low_u64() << (8 * (3 - size))) as u32
    } else {
        t.shifted_right(8 * (size - 3)).low_u64() as u32
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | (size << 24)
}

#[test]
fn every_bitcoin_cash_aserti3_2d_vector() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/aserti3-2d");
    let pow_limit = from_compact(0x1d00_ffff);
    let (mut runs, mut rows) = (0, 0);
    for n in 1..=12 {
        let text = std::fs::read_to_string(dir.join(format!("run{n:02}"))).unwrap();
        let header = |key: &str| -> i128 {
            let line = text
                .lines()
                .find(|l| l.starts_with("##") && l.contains(&format!("{key}:")))
                .unwrap_or_else(|| panic!("run{n:02}: no {key}"));
            let v = line.rsplit(':').next().unwrap().trim();
            match v.strip_prefix("0x") {
                Some(h) => i128::from_str_radix(h, 16).unwrap(),
                None => v.parse().unwrap(),
            }
        };
        let anchor = from_compact(header("anchor nBits") as u32);
        let (ah, apt) = (header("anchor height"), header("anchor parent time"));
        let mut count = 0;
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (height, time): (i128, i128) = (f[1].parse().unwrap(), f[2].parse().unwrap());
            let want = u32::from_str_radix(f[3].trim_start_matches("0x"), 16).unwrap();
            let got = next_target_wide(anchor, pow_limit, ah, apt, height, time, 600, 172_800);
            assert_eq!(
                to_compact(got),
                want,
                "run{n:02}, height {height}, time {time}"
            );
            count += 1;
        }
        assert_eq!(count, header("iterations"), "run{n:02}");
        rows += count;
        runs += 1;
    }
    assert_eq!((runs, rows), (12, 14_000));
}

/// BQPCoin's vectors, from scripts/asert_reference.py (an independent
/// Python implementation); CI runs it with --check against this block:
/// (name, anchor target, floor, anchor height, anchor parent time, tip
/// height, tip time, half-life, target).
type Vector = (&'static str, u128, u128, u32, i128, u32, i128, u64, u128);

#[rustfmt::skip]
const VECTORS: &[Vector] = &[
    // BEGIN asert_reference.py vectors
        ("6h, on schedule, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 21600, 0x000fffffffffffffffffffffffffffff),
        ("6h, on schedule, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 21600, 0x000fffffffffffffffffffffffffffff),
        ("6h, one half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 81600, 21600, 0x001ffffffffffffffffffffffffffffe),
        ("6h, one half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 81600, 21600, 0x001ffffffffffffffffffffffffffffe),
        ("6h, one half-life ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 38400, 21600, 0x0007ffffffffffffffffffffffffffff),
        ("6h, one half-life ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 38400, 21600, 0x0007ffffffffffffffffffffffffffff),
        ("6h, a quarter half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 65400, 21600, 0x0013071ffffffffffffffffffffffffe),
        ("6h, a quarter half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 65400, 21600, 0x0013071ffffffffffffffffffffffffe),
        ("6h, one second behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 21600, 0x0010001ffffffffffffffffffffffffe),
        ("6h, one second behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 21600, 0x0010001ffffffffffffffffffffffffe),
        ("6h, one second ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 21600, 0x000fffdfffffffffffffffffffffffff),
        ("6h, one second ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 21600, 0x000fffdfffffffffffffffffffffffff),
        ("6h, a thousand blocks in one second, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 21600, 0x00000000012aa7ffffffffffffffffff),
        ("6h, a thousand blocks in one second, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 21600, 0x00000000012aa7ffffffffffffffffff),
        ("6h, a year without blocks, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 21600, 0x00ffffffffffffffffffffffffffffff),
        ("6h, a year without blocks, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 21600, 0xffffffffffffffffffffffffffffffff),
        ("12h, on schedule, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 43200, 0x000fffffffffffffffffffffffffffff),
        ("12h, on schedule, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 43200, 0x000fffffffffffffffffffffffffffff),
        ("12h, one half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 103200, 43200, 0x001ffffffffffffffffffffffffffffe),
        ("12h, one half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 103200, 43200, 0x001ffffffffffffffffffffffffffffe),
        ("12h, one half-life ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 16800, 43200, 0x0007ffffffffffffffffffffffffffff),
        ("12h, one half-life ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 16800, 43200, 0x0007ffffffffffffffffffffffffffff),
        ("12h, a quarter half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 70800, 43200, 0x0013071ffffffffffffffffffffffffe),
        ("12h, a quarter half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 70800, 43200, 0x0013071ffffffffffffffffffffffffe),
        ("12h, one second behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 43200, 0x0010000ffffffffffffffffffffffffe),
        ("12h, one second behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 43200, 0x0010000ffffffffffffffffffffffffe),
        ("12h, one second ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 43200, 0x000ffff7ffffffffffffffffffffffff),
        ("12h, one second ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 43200, 0x000ffff7ffffffffffffffffffffffff),
        ("12h, a thousand blocks in one second, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 43200, 0x0000004521ffffffffffffffffffffff),
        ("12h, a thousand blocks in one second, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 43200, 0x0000004521ffffffffffffffffffffff),
        ("12h, a year without blocks, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 43200, 0x00ffffffffffffffffffffffffffffff),
        ("12h, a year without blocks, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 43200, 0xffffffffffffffffffffffffffffffff),
        ("24h, on schedule, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, on schedule, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, one half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 146400, 86400, 0x001ffffffffffffffffffffffffffffe),
        ("24h, one half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 146400, 86400, 0x001ffffffffffffffffffffffffffffe),
        ("24h, one half-life ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, -26400, 86400, 0x0007ffffffffffffffffffffffffffff),
        ("24h, one half-life ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, -26400, 86400, 0x0007ffffffffffffffffffffffffffff),
        ("24h, a quarter half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 81600, 86400, 0x0013071ffffffffffffffffffffffffe),
        ("24h, a quarter half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 81600, 86400, 0x0013071ffffffffffffffffffffffffe),
        ("24h, one second behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, one second behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, one second ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, one second ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 86400, 0x000fffffffffffffffffffffffffffff),
        ("24h, a thousand blocks in one second, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 86400, 0x000021427fffffffffffffffffffffff),
        ("24h, a thousand blocks in one second, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 86400, 0x000021427fffffffffffffffffffffff),
        ("24h, a year without blocks, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 86400, 0x00ffffffffffffffffffffffffffffff),
        ("24h, a year without blocks, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 86400, 0xffffffffffffffffffffffffffffffff),
        ("48h, on schedule, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, on schedule, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60000, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, one half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 232800, 172800, 0x001ffffffffffffffffffffffffffffe),
        ("48h, one half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 232800, 172800, 0x001ffffffffffffffffffffffffffffe),
        ("48h, one half-life ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, -112800, 172800, 0x0007ffffffffffffffffffffffffffff),
        ("48h, one half-life ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, -112800, 172800, 0x0007ffffffffffffffffffffffffffff),
        ("48h, a quarter half-life behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 103200, 172800, 0x0013071ffffffffffffffffffffffffe),
        ("48h, a quarter half-life behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 103200, 172800, 0x0013071ffffffffffffffffffffffffe),
        ("48h, one second behind, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, one second behind, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 60001, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, one second ahead, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, one second ahead, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 100, 59999, 172800, 0x000fffffffffffffffffffffffffffff),
        ("48h, a thousand blocks in one second, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 172800, 0x0001710cffffffffffffffffffffffff),
        ("48h, a thousand blocks in one second, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1000, 1, 172800, 0x0001710cffffffffffffffffffffffff),
        ("48h, a year without blocks, mainnet floor", 0x000fffffffffffffffffffffffffffff, 0x00ffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 172800, 0x00ffffffffffffffffffffffffffffff),
        ("48h, a year without blocks, no floor", 0x000fffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 5, 31536000, 172800, 0xffffffffffffffffffffffffffffffff),
        ("anchor at the 128-bit limit, far behind", 0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, 1000000000, 43200, 0xffffffffffffffffffffffffffffffff),
        ("anchor at the 128-bit limit, far ahead", 0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, -1000000000, 43200, 0x00000000000000000000000000000001),
        ("anchor at the 128-bit limit, far on schedule", 0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, 1200, 43200, 0xffffffffffffffffffffffffffffffff),
        ("anchor of 1, far behind", 0x00000000000000000000000000000001, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, 1000000000, 43200, 0xffffffffffffffffffffffffffffffff),
        ("anchor of 1, far ahead", 0x00000000000000000000000000000001, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, -1000000000, 43200, 0x00000000000000000000000000000001),
        ("anchor of 1, far on schedule", 0x00000000000000000000000000000001, 0xffffffffffffffffffffffffffffffff, 1, 0, 1, 1200, 43200, 0x00000000000000000000000000000001),
    // END asert_reference.py vectors
];

#[test]
fn bqpcoin_vectors_match_the_reference() {
    assert!(VECTORS.len() >= 60);
    for &(name, anchor, floor, ah, apt, h, t, hl, want) in VECTORS {
        let got = next_target_wide(
            U256::from_u128(anchor),
            U256::from_u128(floor),
            ah as i128,
            apt,
            h as i128,
            t,
            600,
            hl as i128,
        );
        assert_eq!(got.to_u128(), Some(want), "{name}");
        // The 128-bit entry point agrees wherever its unsigned times can
        // say the same thing.
        if let (Ok(apt), Ok(t)) = (u64::try_from(apt), u64::try_from(t)) {
            assert_eq!(
                next_target(anchor, floor, ah, apt, h, t, 600, hl),
                want,
                "{name}"
            );
        }
    }
}
