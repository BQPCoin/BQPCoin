//! Choosing the transactions a block takes from the pool: local policy,
//! never consensus (any choice within a block's limits is valid).
//!
//! A block has room for so many bytes and so many signatures, and either
//! can run out first. One-time signatures are short, so blocks of them run
//! out of signatures with most of the bytes unused; stateless ones are
//! long, so blocks of them run out of bytes. No order by a single rate
//! serves both, so [`choose`] makes three choices and keeps the one that
//! pays most:
//!
//! * by fee per byte, the only rule before this module. A tie goes to it,
//!   so no block pays less than that rule's would have;
//! * by fee per virtual byte, the rate that relay and eviction go by;
//! * paired: the best payments that are short of signatures beside the best
//!   that are short of bytes, sharing the block in the way that pays most.
//!
//! The pool takes only spends of confirmed outputs, and none that conflict,
//! so its transactions don't depend on each other: any of them can be
//! chosen or left out.

use crate::hash::Hash512;
use crate::params::Params;
use crate::tx::Amount;

/// What a block template has room for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub bytes: usize,
    pub signatures: usize,
}

impl Room {
    /// A template's room under `params`: its byte budget
    /// ([`crate::miner::template_budget`]) and the signature budget.
    pub fn of(params: &Params) -> Self {
        Room {
            bytes: crate::miner::template_budget(params),
            signatures: params.max_block_signatures,
        }
    }

    /// The size a transaction is priced at: its bytes, or the same share of
    /// the byte budget as its signatures take of theirs, whichever is more.
    /// `None` if it has more signatures than a block can hold; without any,
    /// it is priced by its bytes alone.
    pub fn virtual_bytes(&self, bytes: usize, signatures: usize) -> Option<usize> {
        if signatures == 0 {
            return Some(bytes);
        }
        if signatures > self.signatures {
            return None;
        }
        let share = (signatures as u128 * self.bytes as u128).div_ceil(self.signatures as u128);
        // At most the byte budget, so it fits.
        Some(bytes.max(share as usize))
    }

    /// Signatures are what this transaction uses the larger share of.
    fn short_of_signatures(&self, e: &SelectionEntry) -> bool {
        e.signatures as u128 * self.bytes as u128 > e.bytes as u128 * self.signatures as u128
    }
}

/// A pooled transaction, as far as choosing goes: no witness, so copying
/// every entry of a full pool is quick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionEntry {
    pub txid: Hash512,
    /// The pool entry's sequence number: a transaction can leave the pool
    /// and come back under the same txid with a witness of another size.
    pub seq: u64,
    pub fee: Amount,
    pub bytes: usize,
    pub signatures: usize,
}

/// How a choice was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    FeePerByte,
    FeePerVirtualByte,
    Paired,
}

/// A choice: what it takes, in the block's order, what that pays, and what
/// it uses of the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub strategy: Strategy,
    pub picked: Vec<SelectionEntry>,
    pub fees: u128,
    pub bytes: usize,
    pub signatures: usize,
}

/// What some transactions pay and use together.
#[derive(Clone, Copy, Default)]
struct Total {
    fees: u128,
    bytes: usize,
    signatures: usize,
}

impl Total {
    fn plus(self, o: Total) -> Total {
        Total {
            fees: self.fees + o.fees,
            bytes: self.bytes.saturating_add(o.bytes),
            signatures: self.signatures.saturating_add(o.signatures),
        }
    }

    fn fits(&self, room: Room) -> bool {
        self.bytes <= room.bytes && self.signatures <= room.signatures
    }
}

impl From<&SelectionEntry> for Total {
    fn from(e: &SelectionEntry) -> Total {
        Total {
            fees: e.fee as u128,
            bytes: e.bytes,
            signatures: e.signatures,
        }
    }
}

/// The highest-paying of [`candidates`]' choices; the first of equals.
pub fn choose(entries: &[SelectionEntry], room: Room) -> Selection {
    let [first, second, third] = candidates(entries, room);
    [second, third]
        .into_iter()
        .fold(first, |best, s| if s.fees > best.fees { s } else { best })
}

/// Every strategy's choice from `entries`, in [`Strategy`]'s order. Each
/// depends only on the entries, not on their order.
pub fn candidates(entries: &[SelectionEntry], room: Room) -> [Selection; 3] {
    let virtual_rate = by_rate(entries, |e| {
        room.virtual_bytes(e.bytes, e.signatures)
            .unwrap_or(usize::MAX)
    });
    [
        fill(
            Strategy::FeePerByte,
            by_rate(entries, |e| e.bytes).into_iter(),
            room,
        ),
        fill(
            Strategy::FeePerVirtualByte,
            virtual_rate.iter().copied(),
            room,
        ),
        paired(&virtual_rate, room),
    ]
}

/// `entries` from the highest fee for its size to the lowest; equal rates
/// in txid order.
fn by_rate(
    entries: &[SelectionEntry],
    size: impl Fn(&SelectionEntry) -> usize,
) -> Vec<&SelectionEntry> {
    let mut v: Vec<(&SelectionEntry, u128)> =
        entries.iter().map(|e| (e, size(e) as u128)).collect();
    v.sort_unstable_by(|(a, a_size), (b, b_size)| {
        // a.fee / a_size against b.fee / b_size, exactly.
        (b.fee as u128 * a_size)
            .cmp(&(a.fee as u128 * b_size))
            .then_with(|| a.txid.cmp(&b.txid))
    });
    v.into_iter().map(|(e, _)| e).collect()
}

/// Take each transaction in turn that still fits.
fn fill<'a>(
    strategy: Strategy,
    from: impl Iterator<Item = &'a SelectionEntry>,
    room: Room,
) -> Selection {
    let mut used = Total::default();
    let mut picked = vec![];
    for e in from {
        let with = used.plus(e.into());
        if with.fits(room) {
            used = with;
            picked.push(*e);
        }
    }
    Selection {
        strategy,
        picked,
        fees: used.fees,
        bytes: used.bytes,
        signatures: used.signatures,
    }
}

/// The payments short of signatures and those short of bytes, each from the
/// best rate down: the first i of one with the first j of the other, for
/// the i and j that pay most; then whatever else fits.
fn paired(virtual_rate: &[&SelectionEntry], room: Room) -> Selection {
    // Each half keeps the virtual rate's order, which is fee per signature
    // for the one and fee per byte for the other.
    let (signing, long): (Vec<&SelectionEntry>, Vec<&SelectionEntry>) = virtual_rate
        .iter()
        .copied()
        .partition(|e| room.short_of_signatures(e));
    // What the first k pay and use, for every k from 0.
    let running = |v: &[&SelectionEntry]| {
        let mut sums = vec![Total::default()];
        for &e in v {
            sums.push(sums[sums.len() - 1].plus(e.into()));
        }
        sums
    };
    let (s, l) = (running(&signing), running(&long));
    let mut best = (0, 0, 0);
    let mut j = l.len() - 1;
    for (i, first) in s.iter().enumerate() {
        // The more of one, the fewer of the other fit beside them.
        while j > 0 && !first.plus(l[j]).fits(room) {
            j -= 1;
        }
        let both = first.plus(l[j]);
        if !both.fits(room) {
            break;
        }
        if both.fees > best.0 {
            best = (both.fees, i, j);
        }
    }
    let (_, i, j) = best;
    // The rest, still in the virtual rate's order: past the first i of one
    // and the first j of the other.
    let mut seen = [0, 0];
    let rest = virtual_rate.iter().copied().filter(|e| {
        let half = room.short_of_signatures(e) as usize;
        seen[half] += 1;
        seen[half] > [j, i][half]
    });
    fill(
        Strategy::Paired,
        signing[..i].iter().chain(&long[..j]).copied().chain(rest),
        room,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: u64, bytes: usize, signatures: usize, fee: Amount) -> SelectionEntry {
        SelectionEntry {
            txid: crate::hash::tagged_hash("BQPCOIN/test-selection/v1", &[&n.to_le_bytes()]),
            seq: n,
            fee,
            bytes,
            signatures,
        }
    }

    /// `k` entries of one kind, numbered from `from`.
    fn many(from: u64, k: u64, bytes: usize, fee: Amount) -> impl Iterator<Item = SelectionEntry> {
        (from..from + k).map(move |n| entry(n, bytes, 1, fee))
    }

    /// Within the room, no entry twice, and the totals are the entries'.
    fn check(s: &Selection, entries: &[SelectionEntry], room: Room) {
        let mut ids: Vec<Hash512> = s.picked.iter().map(|e| e.txid).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), s.picked.len(), "{:?}: one twice", s.strategy);
        assert!(s.picked.iter().all(|e| entries.contains(e)));
        assert!(s.bytes <= room.bytes && s.signatures <= room.signatures);
        let sum = |f: &dyn Fn(&SelectionEntry) -> u128| s.picked.iter().map(f).sum::<u128>();
        assert_eq!(s.fees, sum(&|e| e.fee as u128));
        assert_eq!(s.bytes as u128, sum(&|e| e.bytes as u128));
        assert_eq!(s.signatures as u128, sum(&|e| e.signatures as u128));
    }

    fn mainnet() -> Room {
        Room::of(&Params::mainnet())
    }

    /// 2,048 short payments of fee 1 and 1,200 long ones of fee 8, sizes as
    /// a one-time and a 192s signature give. Fee per byte fills the block
    /// with short ones alone; fee per virtual byte takes nearly only long
    /// ones; paired is the most any choice could pay.
    #[test]
    fn mixed_payments_pay_most_side_by_side() {
        let pool: Vec<_> = many(0, 2_048, 1_224, 1)
            .chain(many(10_000, 1_200, 16_500, 8))
            .collect();
        let all = candidates(&pool, mainnet());
        for s in &all {
            check(s, &pool, mainnet());
        }
        assert_eq!(all.each_ref().map(|s| s.fees), [2_048, 8_135, 8_584]);
        let best = choose(&pool, mainnet());
        assert_eq!(best, all[2]);
        let long = best.picked.iter().filter(|e| e.bytes == 16_500).count();
        assert_eq!((long, best.picked.len() - long), (934, 1_112));
        // The most possible: every pair of counts that fits, tried.
        let most = (0..=1_200u128)
            .map(|l| {
                let left = (16_773_120u128).checked_sub(l * 16_500);
                left.map_or(0, |b| 8 * l + (b / 1_224).min(2_048 - l))
            })
            .max();
        assert_eq!(best.fees, most.unwrap());
    }

    /// The roadmap's second fixture: signatures aren't scarce, and the
    /// choice pays at least what filling around every short payment does.
    #[test]
    fn plentiful_signatures_still_fill_the_block() {
        let pool: Vec<_> = many(0, 1_024, 1_224, 1)
            .chain(many(10_000, 1_200, 16_500, 3))
            .collect();
        let best = choose(&pool, mainnet());
        check(&best, &pool, mainnet());
        assert!(best.fees >= 3_844, "{}", best.fees);
    }

    /// A choice depends on what is in the pool, not on the order it is
    /// listed in, equal rates included.
    #[test]
    fn a_choice_doesnt_depend_on_the_order_of_entries() {
        let mut pool: Vec<_> = many(0, 300, 1_224, 5)
            .chain(many(1_000, 300, 1_224, 5))
            .chain(many(2_000, 300, 16_500, 40))
            .collect();
        let room = Room {
            bytes: 1_000_000,
            signatures: 200,
        };
        let first = candidates(&pool, room);
        pool.reverse();
        assert_eq!(candidates(&pool, room), first);
        pool.rotate_left(217);
        assert_eq!(candidates(&pool, room), first);
    }

    /// On a tie the old rule's choice stands.
    #[test]
    fn a_tie_goes_to_fee_per_byte() {
        let pool: Vec<_> = many(0, 5, 1_000, 10).collect();
        let best = choose(&pool, mainnet());
        assert_eq!((best.strategy, best.fees), (Strategy::FeePerByte, 50));
        let none = choose(&[], mainnet());
        assert_eq!((none.picked.len(), none.fees), (0, 0));
        // Of equal payments, the lowest IDs go in, whenever they arrived.
        let mut ids: Vec<Hash512> = pool.iter().map(|e| e.txid).collect();
        ids.sort();
        assert_ne!(ids[0], pool[0].txid);
        let room = Room {
            bytes: 2_000,
            ..mainnet()
        };
        let picked = choose(&pool, room).picked;
        assert!(picked.iter().map(|e| e.txid).eq(ids[..2].iter().copied()));
    }

    /// Every pool of up to 11 random transactions against the best of all
    /// its subsets: each choice is valid, none pays more than the best,
    /// and the one kept never pays less than the old rule's.
    #[test]
    fn small_pools_against_every_subset() {
        // A fixed sequence, so a failure repeats.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let (mut kept, mut old, mut possible) = (0u128, 0u128, 0u128);
        for round in 0..3_000u64 {
            let n = 1 + next(11);
            let pool: Vec<_> = (0..n)
                .map(|i| {
                    // Short and long payments, a few of several inputs and
                    // one kind without signatures (a claim).
                    let inputs = 1 + next(3) as usize;
                    let (bytes, sigs) = match next(8) {
                        0..=3 => (150 + 1_074 * inputs, inputs),
                        4..=6 => (150 + 16_398 * inputs, inputs),
                        _ => (3_000 + next(20_000) as usize, 0),
                    };
                    entry(round * 100 + i, bytes, sigs, next(20_000))
                })
                .collect();
            let room = Room {
                bytes: 2_000 + next(90_000) as usize,
                signatures: 1 + next(8) as usize,
            };
            let best = (0..1u32 << n)
                .map(|set| {
                    pool.iter()
                        .enumerate()
                        .filter(|(i, _)| set >> i & 1 == 1)
                        .fold(Total::default(), |t, (_, e)| t.plus(e.into()))
                })
                .filter(|t| t.fits(room))
                .map(|t| t.fees)
                .max()
                .unwrap();
            let all = candidates(&pool, room);
            for s in &all {
                check(s, &pool, room);
                assert!(s.fees <= best);
            }
            let choice = choose(&pool, room);
            assert_eq!(choice.fees, all.iter().map(|s| s.fees).max().unwrap());
            assert!(choice.fees >= all[0].fees);
            kept += choice.fees;
            old += all[0].fees;
            possible += best;
        }
        // Over all of them: nearly everything there was to earn, and more
        // than the old rule.
        println!("kept {kept}, old rule {old}, possible {possible}");
        assert!(kept > old);
        assert!(kept * 100 >= possible * 95, "{kept} of {possible}");
    }

    /// Prices: the larger of the two shares, rounded up; no signatures,
    /// bytes alone; more signatures than a block holds, no price.
    #[test]
    fn virtual_bytes_take_the_larger_share() {
        let r = mainnet();
        assert_eq!((r.bytes, r.signatures), (16_773_120, 2_048));
        assert_eq!(r.virtual_bytes(1_224, 1), Some(8_190));
        assert_eq!(r.virtual_bytes(16_500, 1), Some(16_500));
        assert_eq!(r.virtual_bytes(500, 0), Some(500));
        assert_eq!(r.virtual_bytes(1, 2_048), Some(r.bytes));
        assert_eq!(r.virtual_bytes(1, 2_049), None);
        let odd = Room {
            bytes: 10,
            signatures: 3,
        };
        assert_eq!(odd.virtual_bytes(1, 2), Some(7), "rounded up");
        // The widest limits there are don't wrap.
        let wide = Room {
            bytes: usize::MAX,
            signatures: usize::MAX,
        };
        assert_eq!(wide.virtual_bytes(1, usize::MAX), Some(usize::MAX));
    }
}
