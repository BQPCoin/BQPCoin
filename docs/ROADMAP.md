# Permanent testnet and miner policy roadmap

Registered 2026-12-28 against `28e5f4f`. This is a work plan. Check the
linked pull request and release notes before relying on a feature. The
numbers below describe the intended order. GitHub assigns the actual numbers:
its #59 is a fix that 0.1.0-rc.2 needed, not the measurements below.

## Boundaries

Keep consensus rules v10, SeqMem-SHAKE, fork choice, issuance, chain IDs,
wire formats, and the existing block and signature limits unchanged.
A valid block can include a zero-fee payment. No compute receipt contributes
chain work, changes block validity or receives a subsidy. Defer STARK
compression and requester-funded computation until there is measured demand,
a cost model, and a separate review of verification and settlement.

## Private trial

1. Release `v0.1.0-rc.2`, which includes #53–#59 ([RELEASE.md](RELEASE.md)),
   and move the testnet installer's pin to it. The installer is pinned to
   `v0.1.0-rc.1`, which has neither `--seeds-only` nor the relay fee, and
   no pause for a miner without peers.

   This candidate is published without the hosted rehearsal. Its release
   notes say so at the top and leave that box unticked. It is for this
   trial only: nobody outside is invited yet, and the trial runs the build
   on real servers for longer than the rehearsal does. The next release
   needs the rehearsal again, before any seed address is published.
2. Set up three permanent seeds by the testnet repository's steps for
   [the private trial](https://github.com/BQPCoin/testnet#the-private-trial).
   Start from those, not from the steps for adding a node, which end by
   publishing its address and node ID. Until a later release has passed the
   hosted rehearsal, the seeds' addresses and node IDs go only to those who
   take part, in private: into no public repository, pull request, log or
   issue. The health check runs in private too. Verify identities and
   reachability before connecting a miner with `--seeds-only` and
   `--pause-mining-if-isolated 600`.
3. Run privately for two weeks. Record the build, uptime, tip agreement,
   restarts and recovery from a disconnected miner. Confirm that mining
   carries on while none of the connected peers mine.
4. Exercise the relay policy below before publishing seed addresses.
   Compare upgraded nodes and a permissive node. Require agreement on
   blocks despite different pool contents. Keep the testnet announcement
   separate from mainnet qualification in [LAUNCH.md](LAUNCH.md).
5. Settle the public relay rate before publishing seed addresses, from
   what the trial measures and from what it would cost to fill the chain
   on purpose. The trial's rate is too low for that: a full block pays
   0.042 BQP, so 25 GB of blocks, about 10 days of full ones, cost about
   63 BQP. (No relay fee keeps miners from filling their own blocks.)

## 57 · Relay fees, eviction and block templates

Use the same policy quote at admission, eviction and wallet preflight.
Let B be the template byte budget after the header and coinbase reserve,
S the block signature budget, b the serialized transaction length and
s its structural signature count. Derive both budgets from active parameters.

    virtual_bytes = max(b, ceil(s * B / S))
    minimum_fee   = ceil(rate * virtual_bytes / 1,000)

Start the trial at 250 base units per 1,000 virtual bytes. Make the rate
local and configurable, including zero for regtest. Today's B is 16,773,120
and S is 2,048, or 8,190 bytes per signature. Price the whole transaction
once, including change. A transaction without signatures pays for its
bytes. Only a claim has none, since every policy clause needs a key.

* Reject below-floor payments before signature and proof verification.
  Report the required fee locally. Do not penalize the sending peer.
  Apply the same gate on reload, deferred retry and reorg readmission.
* Keep the 300 MiB pool cap in physical bytes. Evict only strictly lower
  fee per virtual byte entries and only after the new payment is valid
  and enough space can be freed. Resolve ties deterministically.
* For automatic fees use at least the existing wallet default. Recompute
  inputs, change and fees until funded or infeasible. Never increase an
  explicit fee silently. Check the actual hybrid leaf plan under the signing
  lock before reserving leaves, even when every fallback fits the block.
  Include policy sweeps and partial transaction preflight. Preserve offline
  signing and keep file locks outside the chain lock.
* Compare physical-byte greedy, virtual-byte greedy and complementary
  prefixes over the same candidate set. Choose the highest total fee.
  Enforce both real budgets independently. The confirmed-input rule makes
  these sets independent. Revisit this before admitting unconfirmed chains.
* Snapshot tip and lightweight entries after reconciliation. Sort outside
  the state lock. Recheck the tip and winning (txid, sequence) pairs
  before copying transactions. Bound retries under churn and preserve the
  coinbase-only fallback when reconciliation fails.
* Deferred: remembering refusals. A node downloads a refused payment again
  from each peer that announces it, but a record by txid could suppress the
  same payment with a smaller, valid witness until the next block.

### Evidence before enabling the trial default

* Test rounding, changed budgets, exact floor and one below, zero signatures,
  zero rate, arithmetic limits, mixed and exhausted leaves, and no reservation
  on refusal. Show that a zero-fee payment rejected locally can confirm.
* Exercise full-pool eviction, equal rates, persistence, peer relay and a
  child spending an unconfirmed parent. Check that unrelated arrivals do
  not invalidate a snapshot, and stale tips and replaced witnesses do.
* Compare selection against exhaustive small pools and deterministic
  synthetic mixes. For 2,048 one-signature payments of 1,224 bytes paying
  1 each and 1,200 of 16,500 bytes paying 8 each, target 8,584 in fees
  (934 large and 1,112 small). For 1,024 small and 1,200 large paying
  1 and 3 respectively retain at least 3,844. These are selector fixtures
  with the relay floor disabled. Record latency, lock hold time and peak
  memory at full pool size.
* Run formatting, lint, debug and release tests and consensus vectors.
  Enable the default only when wallet and relay behavior agree.

What came of it is in [ARCHITECTURE.md](ARCHITECTURE.md) §5a, "Relay fees"
and "Local mining".

## 58 · Optional isolation pause and local telemetry

Default off. In the private trial, use a 600-second continuous absence
of established peers on a monotonic clock. Block silence alone never
pauses mining. After an isolation pause, resume when a peer reconnects
and synchronization completes. Preserve operator pause, shutdown and the
remaining requested block count. Test brief drops, reconnect while behind,
manual pause during isolation and connected peers that don't mine.

Keep counters local. Track evaluations, active and isolated time, template
refreshes, abandoned work, blocks found and accepted, fees, and both budget
utilizations. Measure joules per evaluation with a meter or a documented
hardware energy counter, recording the measurement boundary and idle power.
Leave energy unknown if no measurement is available.

What came of it is in [ARCHITECTURE.md](ARCHITECTURE.md) §5a, "Local
mining", and for operators in [OPERATING.md](OPERATING.md).

## 59 · Public testnet measurements

After the private trial and operational review, publish aggregate results
for propagation, stale work, utilization, fee yield by strategy, admission
and eviction, initial sync, and measured energy. Record build, machine,
sample count and observation period. Exclude peer addresses, wallet
identifiers and transaction histories. Use these data to revisit the trial
rate and choose the next optimization.
