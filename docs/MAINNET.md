# Mainnet: decision record and parameter freeze

Roadmap PR #43. This records what mainnet is, why, and what is still left
for launch day. The parameters below are **frozen**: `tests/mainnet.rs`
writes every one out as a literal and pins the exact issuance, and
`tests/vectors.rs` pins the consensus digests and network IDs they produce
(computed independently by `scripts/reference_vectors.py`). Changing one is
a consensus change, made deliberately in this file, the test and the
vectors together.

**Status: not launched.** Mainnet's genesis time and message are the only
values left open (see "Genesis"). Releases are testnet releases (0.x)
until then; release qualification refuses a mainnet release (1.0.0 or
later) while the genesis is provisional.

## Frozen parameters (consensus rules version 10)

| Parameter | Value | Why |
|---|---|---|
| Network name | `bqpcoin-main` | Part of the chain ID, so of every signature's domain |
| Spendable schemes | SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-256s, the LMS/SLH-DSA-192s hybrid | Hash-based only (consensus rests on SHAKE256 alone). See "Signature schemes" |
| Initial subsidy | 50 BQP | Bitcoin's schedule, so issuance is familiar and fixed |
| Halving interval | 210,000 blocks | As above |
| Issuance ceiling | 20,999,949.9769 BQP (2,099,994,997,690,000 base units) | Bitcoin's 20,999,999.9769 less the genesis block's 50: its only output is worth zero. The subsidy reaches zero in era 33 (height 6,930,000) |
| Target block interval | 600 s | |
| Difficulty | ASERT, 12-hour half-life, anchored at block 1 | Recovers from a 99% loss of miners in about 4 days (ARCHITECTURE §4) |
| Launch difficulty | 4,096 PoW evaluations a block (`genesis_target = 2^128 >> 12`) | About 12 minutes on one core at ~176 ms an evaluation |
| Difficulty floor | 16 evaluations a block (`pow_limit = 2^128 >> 4`) | 2^8 below launch, so a network that loses most of its miners can still produce blocks |
| PoW | SeqMem-SHAKE: 8 MiB scratchpad, 2^17 sequential rounds (~176 ms an evaluation) | Memory-hard and sequential against parallel (and Grover) speedups (ARCHITECTURE §4, `pow-quantum`) |
| Coinbase maturity | 100 blocks | |
| Median-time-past span | 11 blocks | |
| Maximum block size | 16 MiB | Sized for ~16–30 KB SLH-DSA signatures: about 1,000 192s or 560 256s inputs a block |
| Maximum signatures a block | 2,048 | Bounds full-block verification (see "Block capacity"). New in rules version 10 |
| BTC claims | Disabled (no snapshot root) | The one accepted use of SHA-2, for Bitcoin's own address and key formats (ARCHITECTURE §1). What a real snapshot still needs is in §6 there |
| Claim proof profile and limit | `proven-128`, 1.5 MiB | Only relevant once claims are enabled (rules version 9) |
| P2P identity scheme | SLH-DSA-SHAKE-192s | Not consensus, but part of the network's parameters |
| Handshake puzzle | 18 bits | Not consensus |
| Default port | 9333 | Not consensus |

Not frozen, because they aren't consensus: the default seeds (set when
launch nodes exist), the P2P protocol (FrodoKEM-976 alone since protocol 6),
mempool and relay policy, and wallet defaults (new wallets use 256s). The
default relay fee, 250 base units per 1,000 virtual bytes, is the private
testnet trial's: settle it again before launch (docs/ROADMAP.md).

## Signature schemes

* **SLH-DSA-SHAKE-192s** (FIPS 205, NIST security category 3): 16,224-byte
  signatures, 48-byte public keys.
* **SLH-DSA-SHAKE-256s** (FIPS 205, category 5): 29,792-byte signatures,
  64-byte public keys. The default for new wallets: value held on chain is
  permanent, so consensus spends are sized for category 5 by default.
* **The LMS/SLH-DSA-192s hybrid** (`0x05`). Its address commits to both an
  LMS key (SP 800-208, LMS_SHAKE_N24_H10 with LM-OTS_SHAKE_N24_W8: n = 24,
  1,024 one-time keys) and an SLH-DSA-192s key. A spend is signed either
  by one unused one-time key (901 bytes) or by the stateless 192s fallback
  (16,225 bytes).
  * *Security assumptions.* The one-time path rests on SHAKE256's
    second-preimage and related properties at 192 bits (n = 24), the same
    family consensus already assumes; the fallback is 192s. Neither path
    adds a structured (lattice, code or curve) assumption.
  * *State management is the user's risk, and consensus narrows it.* A
    one-time key that signs two different messages leaks enough for others
    to forge with it. Consensus refuses a leaf already used on chain (the
    used-leaf set, with reorg undo) and two uses within one transaction,
    but not two different pending transactions. The wallet records each
    leaf in its signing state before signing, under a file lock; a leaf
    reserved for a payment stays consumed even if the payment then fails
    (one refused before signing reserves none); and it falls back
    to the stateless path whenever it can't establish that its state is
    current (a restored backup, a second device). The signing state file
    must never be replaced by an older copy (docs/OPERATING.md).
  * *Throughput.* One-time signatures are about 18 times smaller, so more
    payments fit a block, but they verify about as slowly as SLH-DSA ones:
    that is what the signature budget bounds.
* **SLH-DSA-SHAKE-128s and 128f stay disabled.** They are category 1. The
  hybrid's one-time path already gives a much smaller signature, with a
  category-3 stateless fallback.

## Block capacity

`tests/block_capacity.rs` (run on the hardware being qualified, in release
mode, with `--ignored --nocapture --test-threads=1`) is a **signature-cost
projection**.
* **What it measures.** For each way to spend: its exact bytes per input
  in a two-output payment, how many inputs a block holds, and the median
  time to verify one signature.
* **What it projects.** Full-block verification on one core and on all
  cores (a block's signatures are verified in parallel chunks, one per
  core). It searches every pair of spend paths for the worst block that
  fits both limits with whole input counts, and computes an upper bound
  over any mix of paths, with fractional counts allowed. The projected
  bound it asserts is the larger. Each figure includes the block's PoW
  check (~176 ms, an estimate).
* **What it leaves out.** It times one signature repeatedly; transaction
  hashing, UTXO work and a cold signature cache aren't in it. The launch
  gate below is an end-to-end run.

Results on this project's 4-core build container (two runs; the machine is
shared, so times vary by about 1.7×):

| Spend path | Bytes per input | Inputs per block | Verify one | Full block, 1 core | Full block, 4 cores |
|---|---|---|---|---|---|
| SLH-DSA-256s | 29,929 | 560 | 1.9–3.4 ms | 1.2–2.1 s | 0.4–0.7 s |
| SLH-DSA-192s | 16,345 | 1,026 | 1.3–2.3 ms | 1.5–2.5 s | 0.5–0.8 s |
| Hybrid, fallback | 16,394 | 1,023 | 1.3–2.3 ms | 1.5–2.5 s | 0.5–0.8 s |
| Hybrid, one-time | 1,070 | **2,048** (15,675 without the budget) | 1.9–2.9 ms | **4.0–6.1 s** (29.5–46 s without) | 1.1–1.7 s |
| Worst pairwise mix: 505 × 256s + 1,543 × one-time | — | 2,048 | — | **3.9–6.4 s** | 1.1–1.8 s |

The upper bound over any mix matched the worst pairwise mix to within 0.1 s
in each run.

**The signature budget.** Without it, a block filled with one-time spends
held 15,675 signatures: 30–46 s to verify on one core, 7–12 s on four, paid
by every node before it relays the block. Rules version 10 caps a block at
2,048 signatures (`Params::max_block_signatures`).
* Every signature counts: one per key spend, and each one a policy spend's
  clause carries.
* The count is taken from the witnesses before anything is read or
  verified, so an over-budget block costs almost nothing to refuse.
* SLH-DSA spends never reach 2,048 (at most 1,026 fit a block), so the
  budget only binds on blocks dense in one-time spends. Mixed blocks still
  fit more payments than SLH-DSA alone.
* The mempool refuses a transaction over the budget, and the miner fills
  templates within both bytes and signatures. Relay prices a transaction
  by whichever of the two it uses the larger share of (ARCHITECTURE.md
  §5a, "Relay fees").
* The wallet refuses, before signing anything or reserving a one-time
  leaf:
  * a payment with more inputs than the budget;
  * a policy spend whose key conditions' thresholds add up to more,
    whether it starts the spend or receives a partial already signed by
    others (`tests/signature_budget.rs`, `tests/wallet_policy.rs`).

**Relay and storage of full blocks**, whatever fills them:
* 16 MiB a block, 144 a day: 2.25 GiB a day, about 821 GiB a year at
  sustained full blocks (the worst case, not a forecast).
* One hop takes 13.4 s at 10 Mbit/s, 1.3 s at 100 Mbit/s and 0.13 s at
  1 Gbit/s, plus verification at each hop.
* Measured growth under realistic mixed loads is in ARCHITECTURE §5a
  ("A mixed history", `tests/scale_mixed.rs`): about 13 GiB a year.

**The launch gate: `bqpcoin qualify-block`.** On the reference hardware
for launch nodes, every full block must validate within a tenth of the
block interval (60 s) on one core. The command (`src/qualify.rs`) measures
that end to end with the release binary itself:
* **Real blocks.** Each spend path's full block (as many inputs as fit
  16 MiB and the 2,048-signature budget) and the worst mix of two paths,
  chosen from verification times measured on the machine. Every input is
  a distinct, valid output, signed for the chain; 64 inputs a transaction.
* **Mainnet's rules**, with three setup values changed that validation
  doesn't depend on: the easiest PoW target (one evaluation mines a
  block), one-block coinbase maturity, and a throwaway genesis a day in
  the past, so timestamps follow the schedule and ASERT keeps the target.
  The PoW check itself is mainnet's SeqMem-SHAKE.
* **Cold, from bytes to a committed tip.** Each block is written out, the
  database closed, and a fresh process opens it, decodes the block and
  submits it; the time is decode plus `submit_block` (PoW, structure,
  UTXO reads, every signature, the commit). It must report one PoW check
  and exactly one signature check per input: nothing cached. The
  operating system's file cache isn't dropped (that needs root:
  `echo 3 > /proc/sys/vm/drop_caches` between runs, if wanted).
* **All cores and one.** Each block is validated twice, on two copies of
  the same database: once with every core, once in a process pinned to
  one CPU (`sched_setaffinity`, Linux; elsewhere there is no verdict).
* **The verdict.** `PASS` (exit 0) only if every full block was measured
  on one core and none took over 60 s; `FAIL` (exit 1) if one did; no
  verdict (exit 3) for `--scenario` or `--max-inputs` runs. `--json FILE`
  keeps the figures as evidence (docs/LAUNCH.md).

Results on this project's 4-core build container (one run, about 34
minutes, almost all of it signing the 6,705 inputs):

| Block | Inputs | Bytes | Validate, 4 cores | Validate, 1 core | of which PoW |
|---|---|---|---|---|---|
| SLH-DSA-256s | 560 | 16,761,873 | 0.75 s | 1.67 s | 284 ms |
| SLH-DSA-192s | 1,026 | 16,772,835 | 0.96 s | 2.26 s | 223 ms |
| Hybrid, fallback | 1,023 | 16,773,773 | 0.80 s | 1.83 s | 229 ms |
| Hybrid, one-time | 2,048 | 2,196,535 | 1.23 s | 3.30 s | 232 ms |
| Worst mix: 505 × 256s + 1,543 × one-time | 2,048 | 16,770,484 | 2.01 s | **4.54 s** | 336 ms |

`PASS`: the worst block took 4.54 s on one core, under a thirteenth of the
gate, and inside the projection's 3.9–6.4 s for the same mix. The tool
chose that mix from its own measurements. The build container isn't the
launch hardware: the gate is the same run on the reference machine
(docs/LAUNCH.md).

## Genesis: the launch-day values

Mainnet's genesis time (`MAINNET_GENESIS_TIME`) and message
(`MAINNET_GENESIS_MESSAGE`) are placeholders until launch;
`MAINNET_GENESIS_FINAL` says which (all in `src/params.rs`). While it is
`false`:
* `bqpcoin params` shows mainnet's genesis as provisional;
* a mainnet node warns at start that its chain isn't the launched mainnet;
* release qualification refuses a release of version 1.0.0 or later.

At launch, in one change (the *launch commit*). `scripts/launch_commit.py
--time T --message M --seed …` makes steps 1–5's edits and sets the
version to 1.0.0 (Cargo.toml and Cargo.lock: the `v1.0.0` tag must match
it), refusing a time that isn't in the future, a message that isn't
printable ASCII, a malformed seed, any other version or a genesis already
final; it changes the working tree and never commits.
The tool formats its Rust edits with rustfmt, so the launch commit passes
CI's `cargo fmt --check` however long the message. `scripts/launch_commit.py
check-diff C L` checks the launch commit is the candidate plus exactly
those edits: it remakes them from C with L's inputs and compares all six
files byte for byte. `scripts/launch_dry_run.sh --full`
rehearses the whole procedure in a scratch worktree, including the tag
check, a locked build and the release suite on the launch commit; CI's
`launch` job runs it on every commit. The order of work
around it is docs/LAUNCH.md.
1. Set `MAINNET_GENESIS_TIME` to the announced start. Release
   qualification refuses a final genesis time that isn't after the release
   commit's own time (`source_date_epoch`, recorded in every binary's
   `.buildinfo`): a deterministic check, whenever the report runs.
2. Set `MAINNET_GENESIS_MESSAGE` to a new dated message, unpredictable
   before its date (a headline of the day, say).
3. Set `MAINNET_GENESIS_FINAL` to `true`, and pin the same time and
   message in `LAUNCHED_GENESIS` in `tests/mainnet.rs`. That test compares
   them with no clock, so the frozen values keep passing every test run
   after launch.
4. Update mainnet's genesis inputs in `scripts/reference_vectors.py`
   (`MAINNET_GENESIS_TIME`, `MAINNET_GENESIS_MESSAGE`) and the four
   mainnet values in `tests/vectors.rs` it computes. The genesis
   hash, chain ID, consensus digest and network ID all change, and so does
   the signing domain.
5. Add the launch nodes to `default_seeds`.
6. Tag 1.0.0 once the pre-tag gates below are done. The tag push builds
   the release, qualifies it and opens a draft; the publication sign-offs
   follow on that draft (see "Launch gates").

Later mainnet releases (1.0.1, 1.1.0, …) keep the launched genesis: they
need it final and pinned, and qualification doesn't compare it with their
commit time (only the launch release, 1.0.0 and its candidates, must be
committed before its genesis).

### What the launch does and doesn't guarantee

* **The public disclosure interval.** The genesis becomes publicly
  knowable when the launch commit is pushed: before the release is built,
  qualified and tagged, since the release workflow runs from it. From then
  on anyone can compute the genesis hash and mine on it.
* **Earlier access is a trust assumption.** Whoever chooses the final time
  and message can know them before the push, and a Git commit's timestamp
  doesn't attest when anyone first saw them. To keep that window short,
  take the message from a public event as close to the push as practical
  (a headline of the day, a beacon value). Those who choose it are trusted
  not to mine before disclosing it.
* **What the dated message guarantees.** Only an earliest time: no work on
  this genesis can predate the message's date.
* **What the genesis time doesn't guarantee.** An equal start, or even a
  start at that time.
  * Nodes accept a header up to 2 hours ahead of their clock
    (`MAX_FUTURE_BLOCK_TIME`). So block 1 can be accepted up to 2 hours
    before the announced start: at T − 1 h, a block timestamped T + 1 s
    passes both time checks for a genesis at T.
  * A miner can also mine a private chain during the disclosure interval,
    with timestamps from the genesis time on, and publish it then. Each
    block's timestamp only has to exceed the median of the last eleven,
    and templates use `max(now, next allowed time)`.
  * ASERT, anchored at block 1, makes blocks that get ahead of the
    schedule harder (the target halves for every 12 hours ahead). That
    raises the cost of a long private chain but doesn't prevent a head
    start.
* **The guarantee, then.**
  * For everyone who learns the inputs at disclosure: a head start bounded
    by the public disclosure interval plus the 2-hour tolerance, and the
    work the miners present had during it.
  * For whoever chose the inputs: only what the trust assumption above
    says.
  * The release pipeline sets the interval's floor: CI, the reproducible
    builds and qualification take about 1–2 hours.
* **Two separate announcements.** When the inputs became public (the
  launch commit's push, with the commit), and when the binaries are
  published. Keep the interval as short as the gates allow.
* **Not built: an equal start at one instant.** That would need a genesis
  input that is unknowable until the start and that every node obtains
  independently. Two possible sources:
  * a public randomness beacon value for an announced round;
  * a Bitcoin block hash at an announced height.

  Either would be supplied at startup and checked, rather than compiled
  into the release. That is a code change with its own review, not part of
  this freeze.

## Launch gates

docs/LAUNCH.md lists every gate with its evidence, who provides it and
where it stands, and the order of work. In short, the release workflow
qualifies a release only from a pushed tag, so the gates come in two
groups.

**Before tagging `v1.0.0`**, on a *candidate commit* published as a
testnet release (release qualification treats `1.0.0` and its candidates
as the launch release, which needs the final genesis):
* `bqpcoin qualify-block` on the launch reference hardware, ending `PASS`
  (see "Block capacity").
* Independent review of the cryptography (docs/REVIEW.md), including
  constant-time testing of the KEM, and of consensus.
* The hosted testnet rehearsal (ARCHITECTURE §5c) on the candidate's
  draft binaries, on the public testnet, its commands from
  `scripts/hosted_plan.py`, with the strict `scripts/evidence.py report
  --hosted … --expect-commit CANDIDATE` passing; then the candidate's own
  sign-offs and publication.
* The launch commit: the candidate plus `scripts/launch_commit.py`'s
  edits (genesis, seeds, the values computed from them, and the version
  1.0.0), nothing else: `scripts/launch_commit.py check-diff` passing.
  Pushed and announced, which starts the public disclosure interval.

**After the tag push, before publishing the draft:**
* The draft's qualification report passes. That covers both binaries,
  reproducible, from the tag's commit; CI green; and mainnet's genesis
  final and after the commit's time.
* An independent rebuild of the release binaries matches.
* The report's manual sign-offs, then publication, announced with its
  time.
