# aserti3-2d test vectors

Bitcoin Cash's published test vectors for the aserti3-2d difficulty
algorithm, copied unmodified from the Bitcoin Cash Node `qa-assets`
repository (MIT licence, `LICENSE` here):

* source: https://gitlab.com/bitcoin-cash-node/bchn-sw/qa-assets,
  `test_vectors/aserti3-2d/run01` to `run12`
* commit: `1e153d75cdaaa21ca3988977e946a538c74751a2` (2020-08-13)

Each run names an anchor (height, parent timestamp, compact target) and
lists, per iteration, a tip's height and timestamp and the compact target
of the block after it. Parameters: 600 s blocks, a 172,800 s (2-day)
half-life, proof-of-work limit `0x1d00ffff`.

`tests/asert.rs` checks every row against `src/asert.rs`, and
`scripts/asert_reference.py bch tests/data/aserti3-2d` against an
independent Python implementation. BQPCoin uses the same arithmetic on
128-bit targets.
