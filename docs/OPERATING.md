# Running a BQPCoin testnet node

For operators of the public testnet (`--network test`, `bqpcoin-testnet-1`).
Mainnet is not launched: its launch difficulty is an open decision
(ARCHITECTURE §4), and BTC claims are disabled on both networks. Both use
ASERT difficulty with a 12-hour half-life (consensus rules version 8). Testnet coins have no value, and
a testnet reset starts a new chain whose signatures are not valid on the old
one (ARCHITECTURE §5c).

## Install

Release binaries are built for Linux on x86-64 and ARM64
(`bqpcoin-VERSION-x86_64-linux`, `bqpcoin-VERSION-aarch64-linux`). They
need glibc 2.39 or later (Ubuntu 24.04, Debian 13, RHEL 10 and newer; the
release's qualification report gives the exact version per binary). On an
older system, build from source: `cargo build --locked --release`, with
Rust 1.93 or later.

1. Download the binary for your architecture, `SHA256SUMS` and
   `QUALIFICATION.md` from the release page.
2. Check the checksum:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```

3. Check the build provenance: that the release workflow built this file
   from the release's tag and commit (needs the GitHub CLI; the release's
   `QUALIFICATION.md` gives this command filled in). Checking the
   repository alone isn't enough: the same workflow also attests dry runs
   from branches.

   ```bash
   gh attestation verify bqpcoin-VERSION-x86_64-linux --repo BQPCoin/BQPCoin \
     --signer-workflow BQPCoin/BQPCoin/.github/workflows/release.yml \
     --source-digest COMMIT --source-ref refs/tags/vVERSION
   ```

4. Install it (downloads lose the executable bit):

   ```bash
   sudo install -m 0755 bqpcoin-VERSION-x86_64-linux /usr/local/bin/bqpcoin
   ```

**Rebuilding instead of trusting the download.** Each release binary is
reproducible: the same commit, Rust toolchain (the report names it) and
architecture give the same bytes. On Ubuntu 24.04 with that toolchain:

```bash
git clone https://github.com/BQPCoin/BQPCoin && cd BQPCoin && git checkout COMMIT
```

```bash
scripts/reproducible_build.sh --check
```

The script builds from the committed files only, twice in different
directories, refuses a checkout with uncommitted changes, and prints the
SHA-256 to compare with `SHA256SUMS`. Its `.buildinfo` file records the
toolchain, linker, C compiler and flags. A mismatch with the same
toolchain is worth reporting: it means the build isn't reproducible or
the binary isn't what the commit builds.

## What a node needs

* **CPU.** Checking a block's proof-of-work is one SeqMem-SHAKE evaluation,
  about 176 ms on one x86 core, so syncing a long chain is CPU-bound. Mining
  is optional (`--mine-to`); at launch difficulty one core finds a block
  about every 12 minutes.
* **Memory.** Bounded, not growing with the chain: 8 MiB per PoW
  evaluation, the UTXO cache (`--utxo-cache MIB`, default 190 MiB; the
  UTXO set itself is on disk), the database's page cache (1 GiB at most by
  default), the block index (about 100 bytes a block), and the wallet's
  own outputs (about 300 bytes each, kept in memory for its queries,
  outside the cache's budget). About 1.5 GiB covers a node with ten
  million UTXOs at the defaults; a smaller `--utxo-cache` trades memory for
  more reads of the disk. ARCHITECTURE §5a gives measurements at scale.
* **Disk.** The chain database grows with the chain; a busy year of mixed
  payments measured about 13 GiB (ARCHITECTURE §5a, "A mixed history"),
  and the database holds free pages after large writes, which later
  writes reuse.
* **A file system with inode generations** (ext4, XFS or Btrfs on Linux)
  if the wallet uses the stateful LMS hybrid scheme; without it the wallet
  signs with the stateless fallback. Never run stateful keys from a VM
  snapshot, disk image or file-system snapshot that may be rolled back
  (ARCHITECTURE §2, "The stateful hybrid").
* **Network.** TCP 19333 inbound if the node should accept peers. The RPC
  (19334 by default) listens on loopback only and must stay there.

## Run

```bash
bqpcoin node --network test --datadir /var/lib/bqpcoin --listen 0.0.0.0:19333
```

* `--datadir` keeps the chain, identity, address book and wallet across
  restarts. Without it everything is in memory.
* `--listen` defaults to loopback, where no peer can connect, so the node
  announces no address; `0.0.0.0:19333` accepts peers.
* **Seeds.** The release's qualification report says how many default
  testnet seeds the build has. While there are none, give at least one
  peer: `--seed NODEID@HOST:PORT` (repeatable). `NODEID` is the peer's
  `bqp1…` identity, which its log prints on start (`node id`); with it the
  peer must prove that identity. A node that has run before dials its last
  peers and address book first.
* **Minimum chain work.** A release can set one: `min_chain_work` in
  `bqpcoin rpc getinfo`, next to the node's own `chain_work` (0: none). A
  new node then downloads no blocks until a peer's headers prove at least
  that much work. If it stays at height 0 and warns that "a peer's whole
  chain has work … below this release's minimum", its peers are still
  syncing, or are on another chain: add a `--seed` you trust. After a
  testnet reset, use the release made for it. `--min-chain-work N`
  overrides the value and 0 turns it off.
* **Relay fee.** The node takes, passes on and mines only transactions
  that pay at least `min_relay_rate` (in `bqpcoin rpc getinfo`): 250 base
  units per 1,000 bytes, unless `--min-relay-rate N` says otherwise (0:
  whatever they pay). Each signature counts as at least 8,190 bytes, its
  share of a block (ARCHITECTURE.md §5a, "Relay fees"). `bqpcoin send` pays
  10,000 base units, or more if its node asks for more; a `--fee` below
  that is refused, and the error says what the least is. The rate is each
  operator's own choice: nodes with different ones agree on every block,
  but a payment only spreads through nodes that ask for no more than it
  pays.
* **Do payments get out?** `relay_peers` in `bqpcoin rpc getinfo` counts the
  outbound peers that take the node's transactions. While it is 0, payments
  wait in the node, unless a peer that connected to it passes them on. After
  a restart that can last for a minute or so.
* **Mining**: `--mine-to ADDRESS` (an address from `bqpcoin wallet create`
  or `wallet address`); `--mine-paused` starts paused, and
  `bqpcoin rpc setmining true N` mines N blocks. `bqpcoin rpc
  getmininginfo` says what the miner has done since the node started: its
  PoW evaluations and how many a second, how long it mined, the blocks it
  found, and what those collected in fees and how full they were. No peer is
  told any of it.
* **A miner without peers.** What a node mines while it has none is lost if
  the others mined more meanwhile. With `--pause-mining-if-isolated SECS`
  its miner waits once there has been no peer for that long (600, say), and
  goes on when one is back and the node has caught up. While it waits,
  `mining_isolated` is true in `bqpcoin rpc getinfo`.
  * Peers that send no blocks don't make it wait, so the only miner of a
    network goes on mining. Without peers it waits like any other. The chain
    then stands still, although nothing it mined would have been lost.
  * A dead link counts as a peer until the node notices, which can take 5
    minutes.
  * `setmining true` doesn't end the wait. To mine without peers after all,
    restart the node without the option.
* **What mining takes.** `scripts/mining_energy.py` measures the energy per
  PoW evaluation while a node mines, from the processor's own counters:

  ```bash
  sudo scripts/mining_energy.py measure --bin "$(command -v bqpcoin)" \
    --network test --datadir /var/lib/bqpcoin
  ```

  Virtual machines rarely show those counters. Without them, or to measure
  the whole computer, use a power meter at the wall and pass what it shows
  while the node mines as `--meter-watts W`. The node then has to mine all
  the time: the script doesn't guess what a pause took, and gives no figure.
  Nor does it without counters or a meter. The top of the script says how to
  tell what mining adds from what the computer takes anyway.
* **Seeds only.** Peers pass on the IP address of a node that accepts
  connections, and any node also connects to addresses it hears of, which
  shows them its own. A node that should do neither, such as one that only
  mines, takes `--seeds-only` in place of `--listen`:

  ```bash
  bqpcoin node --network test --datadir /var/lib/bqpcoin --seeds-only \
    --seed NODEID@HOST:PORT --seed NODEID@HOST:PORT --seed NODEID@HOST:PORT
  ```

  It accepts no connections and connects only to those seeds. Give several:
  while none of them answers it has no peers, and a miner then extends a
  chain nobody else sees (or waits: "A miner without peers", above). The
  seeds still see its address, and so does any
  `--connect` peer; a VPN hides it from them too. If the network changes
  while the node runs (a VPN comes up, say), restart it: it can take 5
  minutes to notice that its links are dead.

  While DNS is down the node keeps the links it has, but can't reconnect to
  a seed given by name. It doesn't try the seed's last address, as an
  ordinary node would: the seed may have moved, and whoever has that
  address now would see the node's.

  An address announced earlier stays in other nodes' address books for up
  to 30 days, next to the node's identity. So before moving such a node
  behind a VPN, give it a new identity (the wallet and chain stay):
  1. Stop it, and note the `node id` it printed on start.
  2. Delete `identity.key` from its data directory. If it is started with
     `--identity-seed`, which wins over that file, also remove the option
     or change its text.
  3. Start it behind the VPN, and check that it prints another `node id`.
* **Moving a seed.** Nodes that know it by name dial the address DNS gives.
  Once the old server is given up, its address may become someone else's,
  who would see the address of any `--seeds-only` node that still dials it.
  (Other nodes show theirs to strangers anyway.) So:
  1. Stop the old node, and copy its `identity.key` to the new server: the
     two must not run at once (ARCHITECTURE.md §5b, "One link per
     identity").
  2. Start the new node, and point the name at it.
  3. Keep the old server, with its node stopped, for the record's TTL and 3
     more days before you give it up. The TTL alone isn't enough: a DNS
     cache that can't reach the name's own servers may hand out the old
     address for days longer (RFC 8767 suggests 1 to 3). No wait is a
     guarantee, though. A cache can be set to keep it for longer, and an
     ordinary node tries it for as long as its own lookups fail.

  A node that was given the address itself needs its `--seed` changed
  before the old server is given up.
* **Stopping**: `bqpcoin rpc stop` or SIGTERM. Both save the mempool and
  close the database cleanly.

The client commands talk to a running node's RPC; pass the node's
`--datadir` (where its cookie and RPC address are) and `--network test`:

```bash
bqpcoin rpc getinfo --datadir /var/lib/bqpcoin --network test
```

**When output can't be written.** The node ignores a closed output (a
pipe whose reader exited) and keeps running. A one-shot command that can't
write its output never panics, and never exits 0 for output it didn't
deliver:

* Informational commands (`params`, `demo`, `pow-bench`, `pow-quantum`,
  `difficulty-sim`) stop quietly with exit 0 when their reader closes, so
  `bqpcoin params | head -3` succeeds under `set -o pipefail`.
* Output that must arrive whole fails, with a message on standard error:
  `keygen`'s seed, every client command (`wallet`, `send`, `descriptor`,
  `partial`, `claim`, `rpc`) and `import-chain` exit 1; `qualify-block`
  exits 3, no verdict.
* Any other write error, such as a full disk, is reported and exits 1, or
  the command's own failure code.

A pipe stores some output before its reader takes any: when everything
fits, as with `keygen | head -1`, every write succeeds and the command
can't tell that the reader dropped the rest. Write a seed, key or evidence
to a file, not into a pipeline.

### As a service

A systemd unit, running as its own user:

```ini
[Unit]
Description=BQPCoin testnet node
After=network-online.target
Wants=network-online.target

[Service]
User=bqpcoin
ExecStart=/usr/local/bin/bqpcoin node --network test --datadir /var/lib/bqpcoin --listen 0.0.0.0:19333
KillSignal=SIGTERM
TimeoutStopSec=120
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Add `--seed NODEID@HOST:PORT` to `ExecStart` while the build has no default
seeds.

## The data directory

| File | What it is | Back up? |
|---|---|---|
| `wallet.dat` | The wallet, encrypted under its passphrase | The **seed** is what matters (below); this file is convenient to keep too |
| `wallet.signing-state`, `.lock` | One-time-signature state of a stateful (LMS hybrid) wallet | **Never back up or restore** |
| `identity.key` | The node's P2P identity seed (secret, owner-readable only) | Yes, if peers or a seed list pin your node's identity |
| `chain.redb` | Blocks, index, UTXO set, undo data | No: it can be downloaded again |
| `peers.dat`, `anchors.dat` | Address book, last outbound peers | No |
| `mempool.dat` | Unconfirmed transactions saved at shutdown | No |
| `rpc.cookie`, `rpc.addr` | RPC credentials and address, rewritten at each start | No |

**What to back up:**
* **The wallet seed.** `bqpcoin wallet seed` shows it once the wallet is
  unlocked. With the seed, `wallet restore` rebuilds every key, including
  policy keys named by descriptors you also keep.
* **Hashlock preimages** you hold (`bqpcoin descriptor preimages`): the
  seed doesn't derive them, and a policy branch that needs one is
  unspendable without it.
* **Descriptors** of policies you track (`bqpcoin descriptor list`).
* **The passphrase**, somewhere other than the seed.

Do not back up `wallet.signing-state`. Restoring an older copy would let
the wallet sign twice with one-time keys, which lets anyone who sees both
signatures forge. The wallet refuses state that doesn't match its file, and
falls back to stateless signatures without state; a restored wallet resumes
one-time signing only on fresh keys.

## Recovery

* **Lost or damaged data directory, seed kept.** Start the node with an
  empty `--datadir` and restore the wallet:

  ```bash
  bqpcoin wallet restore --seed-file SEEDFILE --datadir DIR --network test
  ```

  The passphrase for the restored wallet comes from standard input or
  `BQPCOIN_PASSPHRASE`. Give `restore` the same `--scheme` the wallet was
  created with, if not the default: a seed derives different keys under
  each scheme (`--scheme` is for `restore` only). The restored wallet is
  locked. Once the node has synced, unlock it and rescan, then lock it
  again:

  ```bash
  bqpcoin wallet unlock 600 --datadir DIR --network test
  ```

  ```bash
  bqpcoin wallet rescan --datadir DIR --network test
  ```

  ```bash
  bqpcoin wallet lock --datadir DIR --network test
  ```

  The rescan finds addresses funded in blocks that arrived after the
  restore, deriving further keys as it goes, which needs the wallet
  unlocked (a locked rescan works only if every key it needs is already
  derived). `--keys N`, on `restore` or `rescan`, widens the search if the
  wallet handed out many addresses. Re-import descriptors and preimages
  from their backups.
* **Damaged chain database only.** Stop the node, move `chain.redb` aside
  and start again: it downloads the chain anew, and the wallet (a separate
  file) is kept.
* **Lost `identity.key`.** The node starts with a new identity. Peers that
  pinned the old one refuse it until they update `--seed`/`--connect`.
* **A database from another network** is refused at start. Each network,
  and each testnet reset, needs its own data directory.

## Upgrading

Stop the node (`bqpcoin rpc stop`), replace the binary after verifying it
as above, and start it with the same options. That is all a release with
the same consensus rules needs. A release that changes them says so in
its notes, and is a coordinated switch instead (below).

**0.1.0-rc.1 to 0.1.0-rc.2.** The rules are the same. Both versions run on
one network, and each opens a data directory the other has used, wallet and
one-time signing state included. What to know first:

* **Upgrade the nodes that pay.** Payments of a 0.1.0-rc.1 node can get
  stuck in two ways, and nothing tells the payer:
  * Its `send` pays 10,000 base units however large the payment is, unless
    `--fee` says otherwise. At its default rate, a 0.1.0-rc.2 node passes
    that on for up to 40,000 virtual bytes: the payment's size, or 8,190 for
    each of its signatures if that comes to more. With both defaults, an
    ordinary payment gets through if it carries at most four one-time
    signatures, two SLH-DSA-192s ones or one SLH-DSA-256s one. For one with
    both kinds, compare its virtual bytes. A higher `--fee` pays for more.
  * After a restart the node first goes back to two of its last peers, over
    links that carry blocks only. Its payments stay with it until it finds
    another peer. A 0.1.0-rc.2 node waits 30 seconds for one and then uses
    one of those two.
* **Let cheap payments confirm before upgrading.** A pending payment that
  pays less than the fee is dropped when the node starts again, and its
  coins count as spendable. Another node may still hold it and confirm it
  later, so paying again from other coins can pay twice.

### Consensus upgrades

A node's chain database is bound to the consensus rules it was created
under (the consensus digest), so a binary with other rules refuses it at
start ("chain database was created under different consensus rules"). And
nodes on different rules don't connect: the handshake binds the network
ID, which commits to the rules. So an upgrade such as consensus rules
version 8 to 9 is a switch every operator makes together.

A database written in an older storage format is refused the same way
("unsupported database format"), and moving it aside and resyncing is the
whole procedure: format 5 keeps the UTXO set on disk and indexes it by
address, which earlier versions didn't. A format change alone doesn't
change the rules, so it needs no coordination: each operator can resync
when they upgrade.

For a consensus upgrade:

1. Agree a time, and seeds (`--seed NODEID@HOST:PORT`) that will run the
   new release.
2. Stop the node and move the old database aside, keeping it for a
   rollback:

   ```bash
   mv /var/lib/bqpcoin/chain.redb /var/lib/bqpcoin/chain.redb.v8
   ```

3. Install the new binary and start it with the same options and the
   new seeds. It starts a fresh database and syncs the chain from them:
   for an upgrade that keeps the chain, the old history comes from a seed
   that imported it (below).

Everything else in the data directory stays and still works: the wallet
(`wallet.dat`), its one-time signing state (`wallet.signing-state` and its
`.lock`, which must never be replaced by an older copy), the node identity
(`identity.key`), the address book and anchors. The saved mempool is
checked again on load, transaction by transaction, so payments spending
the old chain's outputs drop out.

**Whether the old chain carries over depends on the change.**

*Version 9 to 10* adds a block signature budget (at most 2,048
signatures a block, docs/MAINNET.md). Blocks within it are valid under
both, so the chain carries over through the same import as below; an
import from a version 9 database refuses, by height, any block over the
budget.

*Version 8 to 9: the chain carries over, through an import.* Version 9
changes only how BTC claim proofs are verified (the `proven-128` profile
and a 1.5 MiB proof limit). Claims are disabled on mainnet and the
testnet, so every block valid under version 8 is valid under version 9.
But the old database is refused (it records the version 8 rules), and
version 8 and 9 nodes don't connect, so a version 9 node that only
resyncs has nobody to get the old blocks from. At least one operator
therefore imports the chain before the others resync:

1. On the importing node, stop it and move the database aside (it is the
   import's source, and the rollback):

   ```bash
   mv /var/lib/bqpcoin/chain.redb /var/lib/bqpcoin/chain.redb.v8
   ```

2. Install the version 9 binary and rebuild the database:

   ```bash
   bqpcoin import-chain --network test --from /var/lib/bqpcoin/chain.redb.v8 --datadir /var/lib/bqpcoin
   ```

   It submits every block of the old active chain, fully validated under
   version 9's rules, and stops at the first block they refuse. At the end
   it checks that the new tip, height, UTXO set (digest and count) and
   nullifier set equal the old database's, and prints the tip and UTXO
   digest.
   * The old database is only read: the import copies it into the data
     directory and opens only the copy, so a read-only file (or a backup)
     works, and its bytes don't change. The data directory needs room for
     the copy and the new database.
   * `chain.redb` appears only when everything succeeded: the new
     database is built in a hidden file and published at the end, never
     over an existing one. A refused block, a mismatch or an interruption
     leaves no `chain.redb`, so a node can't start on a partial chain,
     and the import can simply be run again. (A crash can leave hidden
     `.chain.redb.import-*` files; nothing reads them, and they can be
     deleted.)
   * Expect about the PoW check's time per block (some 0.2 s each on
     mainnet's and the testnet's parameters), plus signatures.
3. Compare the printed tip and UTXO digest with `bqpcoin rpc
   gettxoutsetinfo` from before the upgrade (or another importer's), then
   start the node with its usual options: it is the first version 9 seed.
4. Every other operator follows the general steps above, with the
   importing node among their seeds, and syncs the old history from it.
   Wallets keep their balances; `bqpcoin wallet balances` shows them once
   the node has caught up.

`tests/import.rs` runs this procedure: it imports an old-rules database
with `bqpcoin import-chain`, then has a fresh node sync from the imported
one and checks the balances. Rollback is as below, with `chain.redb.v8`.

*Version 7 to 8: a new chain.* Blocks mined under the window rule don't
have ASERT's targets, so version 8 started a new chain from the same
genesis, and
balances on the old chain don't exist on the new one (wallet keys do).
Because the network name and genesis are unchanged, so is the signing
domain: a payment signed on the old chain could be replayed on the new
one where the same outputs exist (the same coinbase address at the same
height, for instance). No network has run version 7 publicly, so version
8 needed no more than this; a network that has should pair a
chain-restarting upgrade with a reset (a new name and genesis,
ARCHITECTURE §5c), which also changes the signing domain.

**Rollback:** stop the node, move the new `chain.redb` aside, put the old
database (`chain.redb.v8`, for instance) back as `chain.redb`, and start
the old binary (with peers still on the old rules).

## Hosted testnet rehearsal

Operators taking part in the hosted rehearsal follow the runbook in
ARCHITECTURE §5c and collect evidence with `scripts/evidence.py`. Its
report is one of the release's sign-off gates (docs/RELEASE.md).
`scripts/hosted_plan.py ROSTER.json` writes each host's exact commands,
in order, from a roster of the five hosts (`--example` prints one): node
starts with the right listen address, data directory and pinned seed,
wallet steps, mining budgets, and the checkpoint each step records.
