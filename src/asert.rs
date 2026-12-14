//! ASERT difficulty arithmetic (aserti3-2d): mainnet's and the testnet's
//! retarget rule since consensus rules version 8.
//!
//! Absolutely Scheduled Exponentially Rising Targets, as Bitcoin Cash has
//! used since November 2020: each block's target is computed from one fixed
//! anchor block and the tip, doubling for every `half_life` seconds the chain
//! is behind its ideal schedule (one block per `spacing` since the anchor's
//! parent) and halving for every `half_life` ahead. There is no window: the
//! target moves at every block, and a hash-rate change is answered in hours
//! rather than retarget periods.
//!
//! This module is the arithmetic only, in integers, so every implementation
//! computes the same target: the exponent in 1/65536ths of a half-life
//! (division truncated toward zero), its whole part a shift, and its
//! fractional part through the specification's cubic approximation of
//! `2^x` (within 0.013%). [`next_target_wide`] works on 256-bit targets and
//! is checked against Bitcoin Cash's published test vectors (14,000 rows,
//! `tests/asert.rs`); [`next_target`] is the same on BQPCoin's 128-bit
//! targets, pinned against an independent Python implementation
//! (`scripts/asert_reference.py`). Consensus calls it through
//! `Params::asert_target` (anchored at block 1, `Retarget::Asert`);
//! regtest keeps the window rule (`Params::next_target`).
//! `bqpcoin difficulty-sim` simulates both (docs: ARCHITECTURE §4,
//! "ASERT").

use crate::block::Target;
use std::cmp::Ordering;

/// Significant bits of a little-endian limb array.
fn bits_of<const N: usize>(w: &[u64; N]) -> u32 {
    for i in (0..N).rev() {
        if w[i] != 0 {
            return 64 * i as u32 + 64 - w[i].leading_zeros();
        }
    }
    0
}

/// `w · 2^n`, dropping bits above `64·N` (callers check first).
fn shift_left<const N: usize>(w: [u64; N], n: u32) -> [u64; N] {
    let mut out = [0u64; N];
    let (words, bits) = ((n / 64) as usize, n % 64);
    for i in (words..N).rev() {
        out[i] = w[i - words] << bits;
        if bits > 0 && i > words {
            out[i] |= w[i - words - 1] >> (64 - bits);
        }
    }
    out
}

/// `floor(w / 2^n)`.
fn shift_right<const N: usize>(w: [u64; N], n: u32) -> [u64; N] {
    let mut out = [0u64; N];
    if n as usize >= 64 * N {
        return out;
    }
    let (words, bits) = ((n / 64) as usize, n % 64);
    for i in 0..N - words {
        out[i] = w[i + words] >> bits;
        if bits > 0 && i + words + 1 < N {
            out[i] |= w[i + words + 1] << (64 - bits);
        }
    }
    out
}

/// A 256-bit unsigned integer, just enough for the ASERT product: a target
/// times a 17-bit factor, shifted. Little-endian 64-bit limbs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct U256([u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub fn from_u128(x: u128) -> U256 {
        U256([x as u64, (x >> 64) as u64, 0, 0])
    }

    /// The value, if it fits in 128 bits.
    pub fn to_u128(self) -> Option<u128> {
        (self.0[2] == 0 && self.0[3] == 0).then(|| (self.0[1] as u128) << 64 | self.0[0] as u128)
    }

    /// The lowest 64 bits.
    pub fn low_u64(self) -> u64 {
        self.0[0]
    }

    pub fn is_zero(self) -> bool {
        self == U256::ZERO
    }

    /// The number of significant bits (0 for zero).
    pub fn bits(self) -> u32 {
        bits_of(&self.0)
    }

    /// `self · m`, or `None` if it doesn't fit in 256 bits.
    pub fn checked_mul_u64(self, m: u64) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry: u128 = 0;
        for (i, limb) in self.0.iter().enumerate() {
            let p = *limb as u128 * m as u128 + carry;
            out[i] = p as u64;
            carry = p >> 64;
        }
        (carry == 0).then_some(U256(out))
    }

    /// `self · 2^n`, or `None` if any set bit would be shifted out.
    pub fn checked_shl(self, n: u32) -> Option<U256> {
        if self.is_zero() {
            return Some(self);
        }
        if n >= 256 || self.bits() + n > 256 {
            return None;
        }
        Some(U256(shift_left(self.0, n)))
    }

    /// `floor(self / 2^n)`; zero for `n >= 256`.
    pub fn shifted_right(self, n: u32) -> U256 {
        U256(shift_right(self.0, n))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &U256) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &U256) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The ASERT target for the block after a tip at `height` with timestamp
/// `time`, from an anchor block at `anchor_height` whose parent's
/// timestamp was `anchor_parent_time` and whose own target was
/// `anchor_target`. Never 0, never above `pow_limit`. Panics unless
/// `half_life > 0`.
#[allow(clippy::too_many_arguments)]
pub fn next_target_wide(
    anchor_target: U256,
    pow_limit: U256,
    anchor_height: i128,
    anchor_parent_time: i128,
    height: i128,
    time: i128,
    spacing: i128,
    half_life: i128,
) -> U256 {
    assert!(half_life > 0, "asert: half_life must be positive");
    let time_delta = time - anchor_parent_time;
    let height_delta = height - anchor_height;
    // In 1/65536ths of a half-life; `/` on signed integers truncates toward
    // zero, as the specification's does.
    let exponent = (time_delta - spacing * (height_delta + 1)) * 65536 / half_life;
    let shifts = exponent >> 16; // floor
    let frac = (exponent - shifts * 65536) as u128; // 0 ..= 65535
    let poly = 195_766_423_245_049 * frac
        + 971_821_376 * frac * frac
        + 5_127 * frac * frac * frac
        + (1 << 47);
    let factor = 65_536 + (poly >> 48) as u64;
    // anchor · factor in 320 bits (it needs at most 273), so a carry above
    // 256 bits survives the final right shift: an anchor near 2^256 on
    // schedule comes back unchanged, as in the specification's unbounded
    // arithmetic.
    let mut wide = [0u64; 5];
    let mut carry: u128 = 0;
    for (i, limb) in anchor_target.0.iter().enumerate() {
        let p = *limb as u128 * factor as u128 + carry;
        wide[i] = p as u64;
        carry = p >> 64;
    }
    wide[4] = carry as u64;
    let shifts = shifts - 16;
    let wide = if shifts >= 0 {
        // Anything shifted past 320 bits is far above any limit.
        match u32::try_from(shifts)
            .ok()
            .filter(|&n| n <= 320 - bits_of(&wide))
        {
            Some(n) => shift_left(wide, n),
            None => return pow_limit,
        }
    } else {
        shift_right(wide, u32::try_from(-shifts).unwrap_or(u32::MAX))
    };
    if wide[4] != 0 {
        return pow_limit;
    }
    let target = U256([wide[0], wide[1], wide[2], wide[3]]);
    if target.is_zero() {
        U256::from_u128(1)
    } else {
        target.min(pow_limit)
    }
}

/// [`next_target_wide`] on BQPCoin's 128-bit targets: timestamps and
/// heights as the chain stores them, `pow_limit` the network's floor.
#[allow(clippy::too_many_arguments)]
pub fn next_target(
    anchor_target: Target,
    pow_limit: Target,
    anchor_height: u32,
    anchor_parent_time: u64,
    height: u32,
    time: u64,
    spacing: u64,
    half_life: u64,
) -> Target {
    next_target_wide(
        U256::from_u128(anchor_target),
        U256::from_u128(pow_limit),
        anchor_height as i128,
        anchor_parent_time as i128,
        height as i128,
        time as i128,
        spacing as i128,
        half_life as i128,
    )
    .to_u128()
    .expect("asert: at most pow_limit, a 128-bit target")
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: Target = u128::MAX >> 12;
    const HL: u64 = 12 * 3600;

    fn at(height: u32, time: u64) -> Target {
        next_target(G, u128::MAX, 1, 0, height, time, 600, HL)
    }

    #[test]
    fn on_schedule_the_target_stays() {
        // Tip at height h with time 600·(h − 1 + 1) is exactly on schedule
        // (anchor 1, its parent at time 0).
        for h in [1u32, 2, 10, 1000, 100_000] {
            assert_eq!(at(h, 600 * h as u64), G, "height {h}");
        }
    }

    #[test]
    fn a_half_life_doubles_or_halves_it_exactly() {
        let h = 1000u32;
        let on = 600 * h as u64;
        // A whole number of half-lives is a pure shift: no rounding.
        assert_eq!(at(h, on + HL), G * 2, "one behind");
        assert_eq!(at(h, on - HL), G / 2, "one ahead");
        assert_eq!(at(h, on + 3 * HL), G * 8, "three behind");
        assert_eq!(at(h, on - 3 * HL), G / 8, "three ahead");
    }

    #[test]
    fn later_tips_never_get_harder() {
        let mut last = 0;
        for dt in (-200_000i64..200_000).step_by(97) {
            let t = at(500, (500 * 600 + dt) as u64);
            assert!(t >= last, "{dt}");
            last = t;
        }
    }

    #[test]
    fn the_floor_and_the_minimum_hold() {
        let floor = u128::MAX >> 8;
        assert_eq!(
            next_target(G, floor, 1, 0, 1, 10u64.pow(12), 600, HL),
            floor
        );
        assert_eq!(
            next_target(G, u128::MAX, 1, 0, 1, u64::MAX >> 1, 600, HL),
            u128::MAX
        );
        assert_eq!(
            next_target(G, u128::MAX, 1, 1 << 62, 1_000_000, 0, 600, HL),
            1
        );
        assert_eq!(next_target(0, u128::MAX, 1, 0, 1, 600, 600, HL), 1);
        // A shift of exactly u32::MAX after the 16-bit adjustment: the
        // bound is checked without an addition that could overflow.
        let time = 600 + (u64::from(u32::MAX) + 16) * HL;
        assert_eq!(next_target(G, floor, 1, 0, 1, time, 600, HL), floor);
        assert_eq!(
            next_target(G, u128::MAX, 1, 0, 1, time - HL, 600, HL),
            u128::MAX
        );
        assert_eq!(
            next_target(u128::MAX, u128::MAX, 1, 0, u32::MAX, 0, 600, 1),
            1
        );
    }

    #[test]
    fn a_carry_above_256_bits_survives_the_shift() {
        // On schedule the factor is exactly 65,536: anchor · 2^16 · 2^-16.
        // For an anchor of 2^240 the product is 2^256, past 256 bits.
        let big = U256::from_u128(1).checked_shl(240).unwrap();
        let on = |anchor| next_target_wide(anchor, U256::MAX, 1, 0, 100, 600 * 100, 600, 43_200);
        assert_eq!(on(big), big);
        assert_eq!(on(U256::MAX), U256::MAX);
        // Half a half-life ahead: still exact at the top of the range.
        let half = next_target_wide(
            U256::MAX,
            U256::MAX,
            1,
            0,
            100,
            600 * 100 - 43_200,
            600,
            43_200,
        );
        assert_eq!(half, U256::MAX.shifted_right(1));
        // Behind schedule, the limit (and nothing wraps).
        let behind = next_target_wide(
            big,
            U256::MAX,
            1,
            0,
            100,
            600 * 100 + 20 * 43_200,
            600,
            43_200,
        );
        assert_eq!(behind, U256::MAX);
    }

    #[test]
    fn u256_shifts_and_products() {
        let x = U256::from_u128(0x1234_5678_9abc_def0_0fed_cba9_8765_4321);
        for n in [0u32, 1, 63, 64, 65, 127, 128] {
            assert_eq!(x.checked_shl(n).unwrap().shifted_right(n), x, "{n}");
        }
        assert_eq!(x.bits(), 125);
        assert!(x.checked_shl(131).is_some());
        assert_eq!(x.checked_shl(132), None);
        assert_eq!(x.checked_shl(128).unwrap().bits(), x.bits() + 128);
        assert_eq!(U256::MAX.checked_mul_u64(2), None);
        assert_eq!(
            U256::from_u128(u128::MAX)
                .checked_mul_u64(1 << 17)
                .unwrap()
                .shifted_right(17),
            U256::from_u128(u128::MAX)
        );
        assert_eq!(U256::MAX.shifted_right(256), U256::ZERO);
        assert!(U256::from_u128(5) < U256::from_u128(1).checked_shl(200).unwrap());
    }
}
