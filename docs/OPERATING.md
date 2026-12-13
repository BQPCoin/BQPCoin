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
need glibc 2.34 or later (Ubuntu 22.04, Debian 12, RHEL 9 and newer); the
release's qualification report gives the exact version per binary.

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
   gh attestation verify bqpcoin-VERSION-x86_64-linux --repo davidmdrpi/BQPCoin \
     --signer-workflow davidmdrpi/BQPCoin/.github/workflows/release.yml \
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
git clone https://github.com/davidmdrpi/BQPCoin && cd BQPCoin && git checkout COMMIT
```

```bash
scripts/reproducible_build.sh --check
```

The script builds from the committed files only, twice in different
directories, refuses a checkout with uncommitted changes, and prints the
SHA-256 to compare with `SHA256SUMS`. Its `.buildinfo` file records the
toolchain, linker and flags. A mismatch with the same toolchain is worth
reporting: it means the build isn't reproducible or the binary isn't what
the commit builds.

## What a node needs

* **CPU.** Checking a block's proof-of-work is one SeqMem-SHAKE evaluation,
  about 176 ms on one x86 core, so syncing a long chain is CPU-bound. Mining
  is optional (`--mine-to`); at launch difficulty one core finds a block
  about every 12 minutes.
* **Memory.** 8 MiB per PoW evaluation, plus the UTXO set and block index,
  which are held in memory (about 255 B per UTXO), plus the database's page
  cache (bounded, 1 GiB at most by default). A young testnet needs well
  under 1 GiB. ARCHITECTURE §5a gives measurements at scale.
* **Disk.** The chain database grows with the chain; a busy year of mixed
  payments measured about 10 GiB (ARCHITECTURE §5a, "A mixed history").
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
* `--listen` defaults to loopback; `0.0.0.0:19333` accepts peers.
* **Seeds.** The release's qualification report says how many default
  testnet seeds the build has. While there are none, give at least one
  peer: `--seed NODEID@HOST:PORT` (repeatable). `NODEID` is the peer's
  `bqp1…` identity, which its log prints on start (`node id`); with it the
  peer must prove that identity. A node that has run before dials its last
  peers and address book first.
* **Mining**: `--mine-to ADDRESS` (an address from `bqpcoin wallet create`
  or `wallet address`); `--mine-paused` starts paused, and
  `bqpcoin rpc setmining true N` mines N blocks.
* **Stopping**: `bqpcoin rpc stop` or SIGTERM. Both save the mempool and
  close the database cleanly.

The client commands talk to a running node's RPC; pass the node's
`--datadir` (where its cookie and RPC address are) and `--network test`:

```bash
bqpcoin rpc getinfo --datadir /var/lib/bqpcoin --network test
```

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
as above, and start it with the same options. A release that changes
consensus rules says so in its notes; a testnet reset (a new network name)
needs a new data directory and new wallets, since nothing signed on the old
testnet is valid on the new one.

## Hosted testnet rehearsal

Operators taking part in the hosted rehearsal follow the runbook in
ARCHITECTURE §5c and collect evidence with `scripts/evidence.py`. Its
report is one of the release's sign-off gates (docs/RELEASE.md).
