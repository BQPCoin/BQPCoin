#!/usr/bin/env python3
"""An independent reference for BQPCoin's ASERT difficulty arithmetic.

Standard library only, written from the aserti3-2d specification (Bitcoin
Cash, November 2020), not from the Rust code. Python integers are
unbounded, so nothing here can overflow; the Rust implementation
(src/asert.rs) must agree with it exactly.

  asert_reference.py bch DIR
      Checks every row of Bitcoin Cash's published aserti3-2d test vectors
      (tests/data/aserti3-2d/run01..run12) with this implementation, at
      their parameters: 600 s blocks, a 2-day half-life, 256-bit targets in
      compact form, and their proof-of-work limit.

  asert_reference.py vectors
      Prints BQPCoin's vectors: 128-bit targets, mainnet's spacing and
      genesis target, several half-lives and floors.

  asert_reference.py --check tests/asert.rs
      Fails unless the vectors pinned in tests/asert.rs are exactly these.

The rule: for the block after a tip at height `height` with timestamp
`time`, given an anchor block at `anchor_height` whose parent's timestamp
was `anchor_parent_time` and whose target was `anchor_target`,

    exponent = ((time - anchor_parent_time) - spacing * (height - anchor_height + 1))
               * 65536 / half_life                     (truncated toward zero)
    shifts   = exponent >> 16                          (floor)
    frac     = exponent - shifts * 65536               (0 .. 65535)
    factor   = 65536 + ((195766423245049 * frac + 971821376 * frac^2
                         + 5127 * frac^3 + 2^47) >> 48)
    target   = (anchor_target * factor * 2^shifts) >> 16, floored,
               then 1 if 0, and pow_limit if above it.

So the target doubles for every half-life the chain falls behind its ideal
schedule (one block per spacing since the anchor's parent) and halves for
every half-life ahead; 2^frac is approximated by a cubic to within 0.013%.
"""

import os
import re
import sys

# Bitcoin Cash's parameters for its test vectors.
BCH_SPACING = 600
BCH_HALF_LIFE = 2 * 24 * 3600

# BQPCoin mainnet (src/params.rs): 600 s blocks, genesis target 2^128 >> 12
# (u128::MAX >> 12), floor u128::MAX >> 8.
U128_MAX = (1 << 128) - 1
MAIN_SPACING = 600
MAIN_GENESIS = U128_MAX >> 12
MAIN_FLOOR = U128_MAX >> 8


def trunc_div(a, b):
    """Integer division rounding toward zero, as C and Rust do."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def next_target(anchor_target, pow_limit, anchor_height, anchor_parent_time, height, time, spacing, half_life):
    time_delta = time - anchor_parent_time
    height_delta = height - anchor_height
    exponent = trunc_div((time_delta - spacing * (height_delta + 1)) * 65536, half_life)
    shifts = exponent >> 16  # Python's >> floors, like an arithmetic shift
    frac = exponent - shifts * 65536
    assert 0 <= frac < 65536
    factor = 65536 + ((195766423245049 * frac + 971821376 * frac**2 + 5127 * frac**3 + (1 << 47)) >> 48)
    product = anchor_target * factor
    shifts -= 16
    target = product << shifts if shifts >= 0 else product >> -shifts
    if target == 0:
        return 1
    return min(target, pow_limit)


# Bitcoin's compact target encoding, as the BCH vectors use it.
def from_compact(bits):
    size, word = bits >> 24, bits & 0x007FFFFF
    if size <= 3:
        return word >> (8 * (3 - size))
    return word << (8 * (size - 3))


def to_compact(target):
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = target << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | (size << 24)


BCH_POW_LIMIT = from_compact(0x1D00FFFF)


def check_bch(directory):
    """(runs, rows) checked; raises on the first mismatch."""
    runs = rows = 0
    for name in sorted(os.listdir(directory)):
        if not re.fullmatch(r"run\d\d", name):
            continue
        header, data = {}, []
        with open(os.path.join(directory, name)) as f:
            for line in f:
                m = re.match(r"##\s+(anchor height|anchor parent time|anchor nBits|start height|start time|iterations):\s*(\S+)", line)
                if m:
                    header[m.group(1)] = int(m.group(2), 0)
                elif line.strip() and not line.startswith("#"):
                    data.append([int(x, 0) for x in line.split()])
        anchor_target = from_compact(header["anchor nBits"])
        assert len(data) == header["iterations"], name
        for _, height, time, bits in data:
            got = next_target(anchor_target, BCH_POW_LIMIT, header["anchor height"], header["anchor parent time"],
                              height, time, BCH_SPACING, BCH_HALF_LIFE)
            if to_compact(got) != bits:
                raise AssertionError(f"{name}: height {height}, time {time}: {to_compact(got):#010x} != {bits:#010x}")
            rows += 1
        runs += 1
    return runs, rows


def bqpcoin_vectors():
    """(name, anchor_target, pow_limit, anchor_height, anchor_parent_time,
    height, time, half_life, target): BQPCoin's 128-bit cases."""
    out = []
    hour = 3600
    for half_life in (6 * hour, 12 * hour, 24 * hour, 48 * hour):
        hl = half_life // hour
        for label, height, time in [
            ("on schedule", 100, 100 * MAIN_SPACING),
            ("one half-life behind", 100, 100 * MAIN_SPACING + half_life),
            ("one half-life ahead", 100, 100 * MAIN_SPACING - half_life),
            ("a quarter half-life behind", 100, 100 * MAIN_SPACING + half_life // 4),
            ("one second behind", 100, 100 * MAIN_SPACING + 1),
            ("one second ahead", 100, 100 * MAIN_SPACING - 1),
            ("a thousand blocks in one second", 1000, 1),
            ("a year without blocks", 5, 365 * 24 * hour),
        ]:
            for floor_name, floor in (("mainnet floor", MAIN_FLOOR), ("no floor", U128_MAX)):
                # Anchor: block 1 at time 600, its parent's time taken as one
                # spacing earlier (0), so a tip at height h is on schedule
                # at time 600·h.
                t = next_target(MAIN_GENESIS, floor, 1, 0, height, time, MAIN_SPACING, half_life)
                out.append((f"{hl}h, {label}, {floor_name}", MAIN_GENESIS, floor, 1, 0, height, time, half_life, t))
    # Extremes: the largest and smallest anchors.
    for name, anchor in (("anchor at the 128-bit limit", U128_MAX), ("anchor of 1", 1)):
        for label, time in (("behind", 10**9), ("ahead", -(10**9)), ("on schedule", 2 * MAIN_SPACING)):
            t = next_target(anchor, U128_MAX, 1, 0, 1, time, MAIN_SPACING, 12 * hour)
            out.append((f"{name}, far {label}", anchor, U128_MAX, 1, 0, 1, time, 12 * hour, t))
    return out


def render(vectors):
    lines = []
    for name, anchor, floor, ah, apt, h, t, hl, target in vectors:
        lines.append(f'        ("{name}", 0x{anchor:032x}, 0x{floor:032x}, {ah}, {apt}, {h}, {t}, {hl}, 0x{target:032x}),')
    return "\n".join(lines)


def check_pinned(path):
    text = open(path).read()
    m = re.search(r"// BEGIN asert_reference\.py vectors\n(.*?)\n\s*// END asert_reference\.py vectors", text, re.S)
    if not m:
        print(f"asert_reference: no vector block in {path}", file=sys.stderr)
        return 1
    want = render(bqpcoin_vectors())
    pinned = [ln.strip() for ln in m.group(1).splitlines() if ln.strip()]
    wanted = [ln.strip() for ln in want.splitlines()]
    if pinned != wanted:
        print("asert_reference: tests/asert.rs vectors differ from the reference; regenerate with `vectors`", file=sys.stderr)
        for a, b in zip(pinned + [""], wanted + [""]):
            if a != b:
                print(f"  pinned: {a.strip()}\n  wanted: {b.strip()}", file=sys.stderr)
                break
        return 1
    print(f"asert_reference: {len(bqpcoin_vectors())} vectors match")
    return 0


def main(argv):
    if len(argv) == 3 and argv[1] == "bch":
        runs, rows = check_bch(argv[2])
        if runs != 12:
            print(f"asert_reference: expected 12 runs, found {runs}", file=sys.stderr)
            return 1
        print(f"asert_reference: {rows} rows of {runs} Bitcoin Cash aserti3-2d runs match")
        return 0
    if len(argv) == 2 and argv[1] == "vectors":
        print(render(bqpcoin_vectors()))
        return 0
    if len(argv) == 3 and argv[1] == "--check":
        return check_pinned(argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
