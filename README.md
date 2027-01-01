# BQPCoin

**A post-quantum blockchain built on cryptographic minimalism: hash
functions only in consensus, designed under the assumption that P = BQP.**

If P = BQP, Shor's algorithm has a classical polynomial-time equivalent.
That breaks ECDSA, Schnorr, EdDSA, BLS, pairings, KZG, Pedersen commitments,
pairing-based SNARKs and RSA *today*, on ordinary computers. Every major
blockchain's authorisation layer goes with them.

P = BQP does not imply P = NP, so one-way functions, and therefore hash
functions, can survive. BQPCoin models two adversaries separately: a
*classical* P = BQP attacker (who gets Shor but no search speed-up), and a
*physical quantum computer* (who also gets Grover). Its consensus layer uses
nothing but SHAKE256:

| Layer | Construction |
|---|---|
| Hashing | SHAKE256 only, no SHA-2: domain-separated, 512-bit digests (Grover/BHT budgeted) |
| Signatures | SLH-DSA (FIPS 205 / SPHINCS+), SHAKE parameter sets, stateless; and an opt-in hybrid: LMS (SP 800-208, SHAKE256/192, 901-byte one-time signatures) with an SLH-DSA-192s fallback key, consensus refusing any one-time leaf used before |
| Addresses | `SHAKE256(scheme ‖ public key)`, 512-bit, `bqp1…` encoding |
| Ledger | UTXO, segregated witnesses, non-malleable txids. **Transparent: amounts and addresses are public** |
| Proof-of-work | SeqMem-SHAKE: 8 MiB data-dependent scratchpad, 2^18 chained hashes per evaluation, to limit Grover miners |
| Consensus | Most-cumulative-work fork choice, ASERT difficulty (12-hour half-life; regtest: a window), undo-based reorgs, at most 2,048 signatures a block; mainnet's parameters frozen (docs/MAINNET.md) |
| P2P transport | FrodoKEM-976 ephemeral KEM (P2P protocol 6; HQC-192 dropped), SLH-DSA node identities, ChaCha20-Poly1305 records, header-first sync |
| Peer discovery | Identity-pinned address gossip, keyed new/tried address book (eclipse-resistant), one outbound per network group (IPv4 /16, IPv6 /32), persisted anchors, block-relay-only and feeler connections, diversity-based inbound eviction; `--seeds-only` keeps a node's address out of the gossip |
| Commitments | Domain-separated Merkle trees (no CVE-2012-2459 duplication) |
| Claim proofs | Zero-knowledge STARKs (Plonky3, hiding FRI) over hash-only commitments (Keccak-f, SHAKE256 transcript). 128 bits by Plonky3's proven estimate (the `proven-128` profile, consensus rules v9; the previous `conjectured-128` profile had 128 bits only by the conjectured estimate). SHA-256, RIPEMD-160, HASH160 and secp256k1 gadgets built; claims for every never-exposed format: compressed-key P2PKH / P2WPKH (HASH160(compress(k·G)) = h), P2SH-P2WPKH (a nested HASH160 of the redeem script) and uncompressed-key P2PKH (two chained SHA-256 blocks); enforced by consensus as claim transactions against a snapshot root |

**Signature-scheme agility.** An address commits to `(scheme ‖ public key)`,
and the scheme byte is only revealed when the output is spent. The scheme
IDs are:
* `0x01` (SLH-DSA-SHAKE-128f)
* `0x02` (SLH-DSA-SHAKE-192s)
* `0x03` (SLH-DSA-SHAKE-256s)
* `0x04` (SLH-DSA-SHAKE-128s)
* `0x05` (the hybrid: LMS-SHAKE-192 one-time signatures of 901 B, with an
  SLH-DSA-SHAKE-192s fallback key; ARCHITECTURE §2)

An address can instead commit to a **spending policy** (ARCHITECTURE §2b):
a SHAKE256 Merkle tree of alternative clauses, each a flat conjunction of
k-of-n keys (any allowed scheme), timelocks and hashlocks. A policy spend's
witness starts with `0xFF` where a key spend has its scheme byte. Wallets
share policies as checksummed **descriptors**, track their outputs (what
each clause still needs), and co-sign through **partial transactions**.

Mainnet consensus currently accepts `0x02` (192s), `0x05` (the hybrid,
category 3 on both paths) and `0x03` (256s). This is a validity rule
(`Params::allowed_schemes`), not mempool policy. `0x01` (128f) and `0x04`
(128s) are enabled on regtest only, where the tests use 128f because it
signs fastest. A hybrid key signs with a one-time leaf only through its
wallet's own live signing state (`SigningState`, created with the wallet);
after a seed-only restore, from a restored backup, or with any doubt, it
uses the fallback.

New schemes can be added as new IDs without touching existing outputs, and
an output can never be reinterpreted under a different parameter set.

**Security levels by layer, deliberately different.**
* **Consensus** protects permanent value, so it is sized for NIST
  category 5: 512-bit SHAKE256 digests and SLH-DSA-256s by default (192s,
  category 3, also accepted).
* **P2P transport** protects ephemeral session privacy, and a break costs
  privacy, never coins. It uses a category-3 KEM (FrodoKEM-976, plain
  LWE) and ChaCha20-Poly1305, whose 256-bit keys leave 128-bit security against
  Grover. Category-5 KEMs would add ~25 KB to every handshake for a
  property consensus doesn't depend on.

**Payments are public.** Like Bitcoin, BQPCoin shows every amount, address
and link between them to anyone. The encrypted transport hides traffic from
eavesdroppers, not payments from the chain
([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) §5).

**One hash.** Everything on chain that protects a coin uses SHAKE256 (FIPS
202, the SHA-3 family), including the signatures: only the SHAKE parameter
sets of FIPS 205 and SP 800-208 are allowed. SHA-2 is left out by design.
The one accepted exception is the code for BTC claims, which are
disabled: Bitcoin's addresses are made with SHA-256, so a claim can't avoid
it ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §1).

* **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)**: the two adversaries,
  which primitives fall or survive against each, and what isn't hidden.
* **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**: the design (consensus
  signatures, PoW and its Grover cost model, P2P transport, BTC migration
  by key-possession proof), v0.1 parameters, open decisions and research problems.
* **[docs/ROADMAP.md](docs/ROADMAP.md)** lays out the private testnet
  trial, relay fee policy, miner controls and measurements.
* **[docs/OPERATING.md](docs/OPERATING.md)**: running a testnet node:
  verifying and installing a release, the data directory, backups,
  recovery and upgrades.
* **[docs/RELEASE.md](docs/RELEASE.md)**: how a testnet release is built
  (reproducibly, on x86-64 and ARM64, with build provenance), qualified and
  signed off.
* **[docs/REVIEW.md](docs/REVIEW.md)**: the package for an independent
  review of the cryptography: every primitive and its implementation, what
  each is checked against, findings, and what hasn't been checked.
* **[docs/MAINNET.md](docs/MAINNET.md)**: mainnet's decision record. Every
  consensus parameter, frozen, with its reason, plus the signature
  schemes, block capacity, BTC claims (disabled at launch), the transport,
  and the genesis values left for launch day.
* **[docs/LAUNCH.md](docs/LAUNCH.md)**: the launch runbook. Every gate
  between the frozen parameters and a published v1.0.0, with its
  evidence, who provides it and where it stands; the candidate and launch
  commits; announcement templates.

## Quick start

```bash
cargo test
```

It needs Rust 1.93 or newer (`rust-version` in `Cargo.toml`; the pinned
Plonky3 release uses a library feature stabilised in 1.93). Multi-threaded
STARK proving is opt-in (`--features parallel`). Serial and parallel
provers use the same proof format and verification rules: a proof made by
either build verifies in the other (`scripts/cross_build_proofs.sh`).
Proofs are randomised, so no two are byte for byte equal. CI runs the
suite on stable in debug and release, on 1.93 with the committed lock
file, with `--features parallel`, and on aarch64, checks the consensus
reference vectors against an independent Python computation
(`scripts/reference_vectors.py`), and exchanges proofs between the serial
and parallel builds.

```bash
cargo run --release -- params
```

```bash
cargo run --release -- demo --scheme 256s
```

```bash
cargo run --release -- keygen
```

```bash
cargo run --release -- pow-bench
```

```bash
cargo run --release -- pow-quantum
```

```bash
cargo run --release -- difficulty-sim --cores 1000,10@720
```

```bash
cargo run --release -- difficulty-sim --rule window --cores 1000,10@720
```

Run a small local network: two nodes, a payment between their wallets,
and a restart. [`scripts/quickstart.sh`](scripts/quickstart.sh) runs
exactly these steps from empty data directories, and CI runs it. Build
first (`cargo build --release`), then use the binary directly. The
passphrase comes from `BQPCOIN_PASSPHRASE` here; leave it unset to be
asked on standard input.

```bash
export BQPCOIN_PASSPHRASE='choose a passphrase'
```

Start node A. It prints its `node id`, and serves its RPC on the P2P port
+ 1 (19445), recording the address in its data directory, where the
wallet commands find it:

```bash
target/release/bqpcoin node --listen 127.0.0.1:19444 --datadir ./node-a
```

In another terminal, give A a wallet and mine 5 blocks to it (regtest
coinbases mature after 2 blocks):

```bash
target/release/bqpcoin wallet create --datadir ./node-a
```

```bash
target/release/bqpcoin wallet unlock 600 --datadir ./node-a
```

```bash
target/release/bqpcoin wallet address --datadir ./node-a
```

```bash
target/release/bqpcoin rpc generatetoaddress 5 <A's address> --datadir ./node-a
```

Start node B on its own ports (P2P 19446, RPC 19447), with A as its seed,
pinned to A's identity:

```bash
target/release/bqpcoin node --listen 127.0.0.1:19446 --datadir ./node-b --seed <A's node id>@127.0.0.1:19444
```

Give B a wallet and an address:

```bash
target/release/bqpcoin wallet create --datadir ./node-b
```

```bash
target/release/bqpcoin wallet unlock 60 --datadir ./node-b
```

```bash
target/release/bqpcoin wallet address --datadir ./node-b
```

A pays B 1.5 BQP, and a block confirms it (amounts say their unit: `1.5`
or `1.5bqp` for coins, `2000base` for base units; a bare `2` is refused as
ambiguous):

```bash
target/release/bqpcoin send <B's address> 1.5 --datadir ./node-a
```

```bash
target/release/bqpcoin rpc generatetoaddress 1 <A's address> --datadir ./node-a
```

B's balance, in base units (1 BQP = 10^8), is then 150000000:

```bash
target/release/bqpcoin wallet balance --datadir ./node-b
```

Stop both nodes (`rpc stop`, Ctrl-C or SIGTERM) and start them again with
the same commands: the chain, wallets, node identities, address book and
mempool survive, and B's balance is still 150000000. Further nodes
started like B discover each other automatically. A long-running node
can mine on its own with `--mine-to <address> --mine-every SECS`.

`descriptor` and `partial` do policies and co-signing, `claim` proves
claims of BTC snapshot outputs from a WIF key, and `rpc METHOD` reaches
any method (`rpc help` lists them). Secrets are never arguments: a seed to
restore (`wallet restore`), a Bitcoin key to claim with, or a hashlock
preimage is read from standard input or a `--…-file` option, raw `rpc`
reads `-` parameters from standard input, and passphrases come from
`BQPCOIN_PASSPHRASE` or standard input. After restoring on a node that
was still syncing, `wallet rescan` finds the rest.

Example `demo` output (SLH-DSA-SHAKE-256s, release build):

```
alice -> bob 12.3456789 BQP: 1 input(s), 30083 B, signed in 1.08s
mempool accepted 18dd2647d0caa1bd… (verified in 2.0ms)
  block   6 7699abc4ca9d7512…  2 tx   30330 B  ...  validate 230.6µs (signature cache hit)
```

## Layout

| Path | Contents |
|---|---|
| `src/hash.rs` | `Hash512`, tagged SHAKE256 |
| `src/encoding.rs` | Canonical binary encoding (minimal varints, no trailing bytes) |
| `src/crypto.rs` | `SigScheme`, `KeyPair`, `PublicKey`, `Address` (SLH-DSA, and the LMS hybrid with its one-time leaf nullifiers) |
| `src/lms.rs` | LMS / LM-OTS (RFC 8554) with SP 800-208's SHAKE256/192 parameters: key derivation, one-time signing, verification |
| `src/tx.rs` | Transactions, txid/wtxid, sighash |
| `src/block.rs` | Headers, target/work, Merkle roots and proofs |
| `src/pow.rs` | SeqMem-SHAKE sequential-memory proof-of-work |
| `src/params.rs` | Mainnet / testnet / regtest consensus parameters, subsidy, retarget |
| `src/chain.rs` | Block index, full validation, the UTXO cache and wallet index, reorgs, atomic commits |
| `src/store.rs` | Storage: `MemStore`, and `DiskStore` (redb, ACID) for bodies, index, undo, and the UTXO set with its address index |
| `src/mempool.rs` | Transaction pool: what a transaction must pay by its bytes and signatures, eviction by the same rate, the saved file |
| `src/selection.rs` | Which pooled transactions a block takes: the best-paying of three choices within its bytes and signatures |
| `src/miner.rs` | Block templates and nonce search |
| `src/pow_quantum.rs` | Grover mining cost model and block race (`bqpcoin pow-quantum`; not consensus) |
| `src/qualify.rs` | The launch-hardware gate (`bqpcoin qualify-block`): full blocks of real, distinct inputs under mainnet's rules, each validated cold in a fresh process on all cores and on one; not consensus |
| `src/difficulty.rs` | Retarget simulation under a changing network: ASERT (the network's rule) and the window rules (`bqpcoin difficulty-sim`, `--compare`; not consensus) |
| `src/asert.rs` | ASERT (aserti3-2d) target arithmetic in integers, 128- and 256-bit; checked against Bitcoin Cash's vectors; mainnet's and the testnet's retarget rule since consensus rules version 8 |
| `src/wallet.rs` | Deterministic single-seed wallet, coin selection, signing; hybrid keys sign with a leaf only through durable signing state, else with their fallback; tracks imported policies (per-clause status, balance by spendability), spends them alone or co-signs |
| `src/rpc.rs` | The node's JSON-RPC: HTTP on loopback with a cookie, the wallet (lock/unlock with a timeout), policies, co-signing, raw transactions; and its client |
| `src/wallet_file.rs` | The wallet file: public data in the clear, seed and preimages sealed with ChaCha20-Poly1305 under an Argon2id passphrase key |
| `src/claim_tool.rs` | Claiming BTC snapshot outputs: WIF/hex keys, snapshot files, a key's entries in every format, claim transactions |
| `src/descriptor.rs` | Policy descriptors: the canonical, checksummed text form of a policy, with key origins for restoring from the seed |
| `src/partial.rs` | Partially signed policy spends: carry what co-signers need, check every signature and preimage on the way in, finalize at the threshold |
| `src/policy.rs` | Spending policies: a SHAKE256 MAST of flat clauses (k-of-n keys, height/time/relative timelocks, hashlocks), witnesses and their checks |
| `src/signing_state.rs` | One-time leaf reservations (NIST SP 800-208 §9.1): durable, locked, checksummed, bound to one wallet and to its live copy, so a restored backup or another wallet's state is refused |
| `src/net/kem.rs` | FrodoKEM-976-SHAKE KEM (the session secret bound to the ciphertext and public key) |
| `src/net/handshake.rs` | Mutually authenticated, forward-secret handshake (SLH-DSA identities) |
| `src/net/download.rs` | Sharing sync work between peers: which one fetches a block while the others stand by, and one proof-of-work check per header |
| `src/net/inbound.rs` | Inbound handshake slots: total deadlines, eviction from the most crowded network group, a bound on concurrent signatures |
| `src/net/transport.rs` | ChaCha20-Poly1305 record layer |
| `src/net/message.rs` | Wire protocol |
| `src/net/mining.rs` | The node's own miner: when it waits because the node has no peers, and what it has done |
| `src/net/node.rs` | Node: peers, header-first sync, relay, banning, connection manager |
| `src/net/addrman.rs` | Address book: keyed new/tried buckets, network groups, persistence |
| `src/stark/config.rs` | The claim proof configuration: Goldilocks⁵, Keccak-f commitments, SHAKE256 transcript, hiding FRI |
| `src/stark/sha256.rs` | SHA-256 AIR gadget (one block) and the preimage-knowledge statement |
| `src/stark/ripemd160.rs` | RIPEMD-160 AIR gadget (one block, both lines) |
| `src/stark/secp256k1.rs` | secp256k1 fixed-base k·G gadget: non-native mod-p arithmetic (base-16 digit range checks, limb identities with carries), doubling-free additions, canonical compressed encoding; constant-time witness generation on `crypto-bigint` |
| `src/stark/claim.rs` | The compressed-key P2PKH / P2WPKH claim: HASH160 composed with k·G |
| `src/snapshot.rs` | BTC snapshot: outputs parsed from raw scripts, eligibility (a revealed public key, SEC1 or x-only, exposes its outputs in every format and both parities), entries keyed by BTC outpoint, the snapshot tree and its nullifiers |
| `src/claims.rs` | Claim transactions: proof dispatch by claim variant, verification, and building a claim transaction |
| `src/stark/p2pkh_uncompressed.rs` | The uncompressed-key P2PKH claim: two chained SHA-256 blocks, RIPEMD-160 and k·G |
| `src/stark/p2sh_p2wpkh.rs` | The P2SH-P2WPKH claim: the key-hash claim, a constant link, and HASH160 of the redeem script |
| `src/sigagg/` | Signature-aggregation feasibility prototype (not consensus): a reference SLH-DSA-SHAKE verifier that records every hash call, WOTS+ chains on Plonky3's Keccak-f AIR, a non-hiding proof configuration |
| `src/stark/hash160.rs` | HASH160 = RIPEMD-160(SHA-256) of a 33-byte input: the composed AIR, and knowledge of a 33-byte HASH160 preimage (key validity not checked) |
| `tests/policy.rs` | Policies: tree paths, malformed policies, encodings, multisig, clause-bound signatures, clauses outside the tree, height/time/relative timelocks, HTLCs, LMS keys in policies, schemes, reorg eviction, keys sharing a signing key, path depth at validation and decoding, relative locks inside a block |
| `tests/known_answers.rs` | Every primitive against published vectors (`tests/data/kat/`, extracted from upstream files pinned by commit and SHA-256 by `scripts/extract_kats.py`, with their licenses and a manifest, `SOURCES.md`): SLH-DSA (NIST ACVP keyGen, sigGen, sigVer, through BQPCoin's key types), SHAKE256 (NIST ACVP), ChaCha20-Poly1305 (Wycheproof), Argon2id (RFC 9106 and the reference KATs, plus the wallet's own derivation at its default parameters against the reference C implementation), FrodoKEM-976-SHAKE (the FrodoKEM team's KAT) |
| `tests/lms.rs` | LMS: RFC 8554 Test Case 2 byte for byte, NIST ACVP SHAKE256/192 vectors, chain counts, SHAKE256/192 signatures against `hbs-lms` both ways, tampering |
| `tests/wallet_index.rs` | The chain's wallet index and the store's address index against a pass over the set, an address built to share another's fingerprint told apart, through payments, an output spent in its own block, a reorg and a restart; discovery deciding each gap against one view of a changing chain, never issuing a funded key it already derived, and asking about each key once on a still chain |
| `tests/wallet_policy.rs` | Wallet policies: descriptor round trips and malformed descriptors, restoring keys from origins, per-clause status through timelocks, preimages and maturity, 2-of-3 co-signing serially and in parallel, partial-transaction checks (repeated inputs and checked amounts among them), preimages released only explicitly and backed up separately, one-time leaves in policies (and an abandoned partial's) |
| `tests/wallet_file.rs` | The wallet file: round trip, locked wallets, passphrases, nothing secret in the clear, tampering, sections bound to their wallet, saving, unlock checks |
| `tests/mempool.rs` | The mempool file and budget: round trip in order, transactions invalid since saving skipped, bad files refused whole, eviction by fee per virtual byte; the relay fee, checked before signatures and never on a block |
| `tests/relay_fee.rs` | What a wallet pays when its node asks for a fee: an automatic fee following the inputs, change and one-time leaves, a given one kept or refused before anything is signed or reserved, policy spends |
| `tests/block_template.rs` | A block's transactions chosen without the node's lock: when the choice still holds, and what is used of one that doesn't |
| `tests/scale_relay.rs` | Refusing a payment with 2,048 inputs hashes it once; measurements of admission by inputs and of choosing from a full pool (ignored) |
| `tests/node_mempool.rs` | A restarted node reloading its pool and announcing it to a reconnecting peer; a damaged file ignored; peers that are behind, far behind or short of maturity still getting payments; more announced than remembered recovered with `GetPool`; a reorganisation returning only what pays the relay fee |
| `tests/sizing.rs` | Payments sized to a block: mainnet's 560/561 (256s) and 1,026/1,027 (192s) input boundaries, the mempool admitting exactly the template budget, the wallet refusing before signing (no one-time leaf used), hybrid payments planned onto one-time leaves when only those fit (fresh, one leaf left with the other input at its fallback, at 17,617 and 17,618 bytes, exhausted, restored without state; mainnet's 1,024 inputs with one leaf), counted sizes matching serialization at the length-prefix boundaries, an oversized saved transaction left out on reload, and balances by maturity, pending spends, restart and reorg |
| `tests/caches.rs` | Bounded verification and UTXO caches: a mempool signature a hit in its block; tiny and disabled budgets verifying (and reading) again with the same tips, reorgs and UTXO set |
| `tests/testnet.rs` | The testnet: mainnet's rules under its own name, IDs and ports; a payment signed before a reset refused after it; no cross-network signatures; the rehearsal network the testnet but for its PoW; ASERT at every block, and block 144's target pinned with `scripts/evidence.py`; regtest's window retarget at block 10 |
| `tests/node_mining.rs` | Mining stopped by shutdown or a stop request during an unfinished search, and moved onto a new tip that arrives mid-search; a miner that waits while its node is cut off (`--pause-mining-if-isolated`), and until it has caught up |
| `tests/node_lifecycle.rs` | The binary: `stop` and SIGTERM saving the pool for the next start; a node with its output closed keeps running; the seed choice (defaults, `--seed`, `--no-default-seeds`) reported; `--seeds-only` starting without a listener, and the options it refuses; `--pause-mining-if-isolated` |
| `tests/rpc.rs` | The RPC: the cookie, errors, loopback only (server and client), refusals that reach a client still sending, the wallet's lock cycle (renewal needs the passphrase) and restart, payments in a row, the mainnet default scheme, restoring later addresses, rescanning after sync, a restored wallet's next address inside the next restore's gap, retrying a failed stateful creation, three nodes co-signing, a pending sweep reserving its policy output through confirmation and a reorg, wallet methods never missing the wallet index (a wallet loaded at start, new addresses, a rescan), each new address looked up once; what `getmininginfo` reports |
| `tests/claim_tool.rs` | The claim tool: WIF vectors, snapshot files, a key's entries in every format, claims accepted |
| `tests/cli.rs` | The binary end to end: node, RPC, wallet, send and claim subcommands, secrets on standard input, resuming a claim batch, a second node restoring the wallet |
| `tests/stateful.rs` | The hybrid: both signing paths and contexts, a one-time spend recorded, a leaf used on the active chain refused, one leaf twice in a transaction or block, pending conflicts, reorg and restart; the wallet's signing state (fallback without it, abandoned payments, restarts, reorgs, restored backups (one on a reused inode, one taken between a reservation's writes), a crash or hard-link restore before the rename (the pending leaf kept consumed), file systems without inode generations, another wallet's state, shared instances, exhaustion, a crash between writes, broken state); payment sizes; mainnet policy |
| `tests/mainnet.rs` | Mainnet's parameters, frozen: every value as a literal, the exact issuance (20,999,949.9769 BQP), and the genesis as the only launch-day value |
| `tests/signature_budget.rs` | The block signature budget: counted from witnesses, refused in blocks before inputs are read and in loose transactions, kept by the template and by the wallet before signing, for payments and policy spends |
| `tests/block_capacity.rs` | A signature-cost projection of full mainnet blocks by spend path: bytes and inputs per block, verification time on one core and all cores, relay and storage (ignored by default; the end-to-end gate is `bqpcoin qualify-block`) |
| `tests/qualify.rs` | `bqpcoin qualify-block`: each spend path's full block and the worst mix at both limits, the verdict (pass only with every full block measured on one core), and a small run of the command (every signature checked cold, one PoW check, the one-core run pinned) |
| `tests/vectors.rs` | Consensus reference vectors computed independently in Python (`scripts/reference_vectors.py`, which CI also runs with `--check`): each network's genesis hash, chain ID, consensus digest and network ID, and the SeqMem-SHAKE digest of a fixed header at regtest's and mainnet's sizes |
| `tests/signing_lock.rs` | Signing without the chain lock: `send`, `partialsign` and `sweeppolicy` paused at their first signature while the lock is free, a block is mined and `getblockcount` answers; a payment whose input is spent meanwhile refused on submission, and a hybrid one keeping its reserved leaf consumed; a busy signing state never holding up the chain; a measurement of lock waits (ignored) |
| `tests/asert.rs` | ASERT arithmetic: all 14,000 rows of Bitcoin Cash's aserti3-2d test vectors (`tests/data/aserti3-2d`), and 70 128-bit vectors from an independent Python implementation (`scripts/asert_reference.py`, which CI also runs against the Bitcoin Cash vectors and with `--check`) |
| `tests/difficulty.rs` | The difficulty simulator against the chain: twenty simulated regtest histories under the window rule (clamped and unclamped retargets both ways, the floor, bunched timestamps) and ten rehearsal-network histories under ASERT, mined as real blocks, each needing the simulated target at every height; the command line reporting ASERT runs by their first target change and refusing short or fractional `--compare` horizons |
| `tests/header_gate.rs` | Unmined headers with exact ASERT targets claiming more work than the node's chain: one batch of PoW evaluations, then a ban |
| `tests/scale.rs` | The streaming UTXO digest equal to the buffered one; measurements with the set on disk of building, restart, cold reads, the digest, the funded-address set and a new block at 100,000 to 10,000,000 UTXOs (ignored) |
| `tests/scale_mixed.rs` | A mixed history's coin plan checked for 100,000 blocks; measurements of signed payments with policy outputs, wallet queries, restarts and a checked three-block reorg at increasing sizes (ignored) |
| `tests/utxo_cache.rs` | The UTXO set on disk behind a bounded cache: the same chain whatever the cache's budget (0, 3, the default) through payments, a reorg and a restart; a restart loading no outputs; a failed read during a block a storage error, never an invalid block; the cache within budget as refused transactions are checked |
| `tests/scale_wallet.rs` | The wallet index at 100,000 to 10,000,000 UTXOs: queries from the store's address index against the wallet index, watching, discovery, restart and a reorg (ignored) |
| `tests/proof_exchange.rs` | A claim-style proof made by one build verified by another (serial and parallel provers), run by `scripts/cross_build_proofs.sh`; ignored in ordinary runs |
| `tests/chain.rs` | Tests: payments, double-spends, forgeries, replay, reorgs, invalid branches, bad PoW, retargeting, sync helpers |
| `tests/storage.rs` | Persistence: restart, reorg after restart, invalid status, failure injection, network binding |
| `tests/stark.rs` | Claim proofs: SHA-256 against `sha2`, AIR soundness under tampering, statement and profile binding, security estimates, hiding budget, proof height and encoding, timings |
| `tests/hash160.rs` | RIPEMD-160 and HASH160: references against `ripemd`/`sha2`, tampering, the SHA-256 to RIPEMD-160 link and its digit range checks, statement binding, security estimates |
| `tests/p2pkh_uncompressed.rs` | Uncompressed-key P2PKH: the key-1 vector, references, chaining value and message link isolated, digit range checks isolated, statement binding, security estimates |
| `tests/p2sh_p2wpkh.rs` | P2SH-P2WPKH: the BIP143 vector, references, the key-hash link isolated at both ends, digit range checks isolated, tampering, statement binding, security estimates |
| `tests/claims.rs` | Claims in consensus: accept, mine, double claims, twin outputs, front-running (outputs, fee, network, snapshot), malformed and ineligible claims, the wrong P2PKH encoding, early rejection of undecodable proofs, bounded verification workers, rollback after a failed proof, a `MAX_MONEY` claim through the miner, reorg un-claim, restart, all four output shapes |
| `tests/sigagg.rs` | Signature aggregation: the reference verifier against the `slh-dsa` crate on every parameter set, exact permutation counts, the chain AIR's constraints each isolated, the whole statement bound into the transcript, the profiles' security estimates, prove and verify; ignored benchmarks (proving, counts across signatures) |
| `tests/snapshot.rs` | Snapshot: outputs parsed from raw scripts, per-format output hashes, one spent output exposing the key's untouched outputs, x-only keys and both parities, entries keyed by outpoint (duplicates rejected, twins kept, order-independent root) |
| `tests/claim.rs` | secp256k1 and the claim: references against `k256`, tampering, a correct-but-forbidden doubling, encoding link, statement binding, security estimates |
| `tests/import.rs` | Upgrading across consensus rules that still accept the old chain: `bqpcoin import-chain` rebuilds an old-rules database block by block under the current rules (tip, UTXO set and nullifiers checked equal), a fresh node syncs the old history and balances from the imported one, and a block the current rules refuse stops the import at its height; the source (read-only) keeps its bytes, and a failed import publishes nothing and can be retried |
| `tests/secp256k1_ct.rs` | The prover's constant-time secp256k1 arithmetic against the variable-time reference and `k256` (edge cases, 200 random keys, the three exceptional keys, the range check), and a dudect-style timing test (raw and pooled-cropped Welch's t) with a positive control (ignored by default) |
| `tests/fetch_once.rs` | Several peers offering the same chain cost one download and one proof-of-work check per header; a silent peer delays a block once; one that disconnects or lacks the blocks frees them at once |
| `tests/min_chain_work.rs` | Below the minimum chain work: no block is downloaded until a peer's headers prove it, forged headers are banned as they arrive, and honest chains of any length, announcements and reorganisations still sync |
| `tests/handshake_slots.rs` | Peers stalling in the handshake (idle, trickling bytes, or silent after solving the puzzle) don't lock out an honest one; a burst of honest peers all connects; a trickling responder is given up on |
| `tests/p2p.rs` | Networking tests over localhost: sync, batched headers, tx/block relay, multi-hop, cross-node reorg, identity pinning, one link per identity (a node that comes back replaces its dead one), banning, discovery, seeds (used at once by a new node, only after a delay by one that knows peers; those given by name looked up each on its own, and again before they are dialled again), the port a node announces, seeds-only nodes, anchors, address flooding, block-relay-only links (one is traded for a full-relay link if a node has no other, once no dial in progress may bring one), feelers, inbound eviction, false-claim correction, invalid-claim bans, snapshot mismatch at the handshake, byte-bounded relay |

## Status

This is a working prototype, **not audited and not for real value**.
What exists: consensus rules, validation, reorgs, wallet, mempool, miner,
crash-safe persistent storage, and an encrypted, authenticated P2P network
with header-first sync and peer discovery, and a wallet with an
encrypted wallet file, a JSON-RPC interface and command-line clients.

The current testnet release candidate is **0.1.0-rc.2**, for the permanent
testnet's private trial only ([docs/ROADMAP.md](docs/ROADMAP.md), "Private
trial"). The hosted rehearsal that [docs/RELEASE.md](docs/RELEASE.md) asks
for was skipped, and no seed address is published before a later release
has passed it.

There are Linux binaries for x86-64 and ARM64. The release covers running a
node, its wallet and its miner. BTC claims are disabled, and mainnet is not
launched. It has no default seeds: those who take part in the trial join by
[its own steps](https://github.com/BQPCoin/testnet#the-private-trial), with
`--seeds-only` and the three nodes they were given in private.
The consensus rules, version 10, are those of 0.1.0-rc.1, so the two run on
one network. New since then:

* a minimum relay fee, and block templates that take the best-paying of
  three selections;
* `--seeds-only`, for a node whose address other nodes shouldn't pass on,
  and safer handling of seeds given by DNS name;
* a node that comes back replaces its dead link at once, and its payments
  can get out even if it finds only the last peers it had;
* `--pause-mining-if-isolated`, and counters of what the miner does.

[docs/OPERATING.md](docs/OPERATING.md), "Upgrading", says what to know
before replacing 0.1.0-rc.1.

The seed plumbing exists (identity-pinned default seeds, used only as a
fallback), but the lists are empty: mainnet's until launch nodes exist, the
testnet's until it has nodes that stay up. A public testnet
(`--network test`) runs mainnet's rules under its own name, genesis and
signing domain, with BTC claims disabled on both. Two multi-node
rehearsals run in CI: `scripts/rehearsal.sh` on regtest, and
`scripts/testnet_rehearsal.sh` under the testnet's rules (100-block
maturity, ASERT difficulty) with a cheap PoW
(`--network test-rehearsal`), as the hosted runbook runs them, recording
and checking its evidence with `scripts/evidence.py`, the hosted run's
tool. The hosted run's commands come from `scripts/hosted_plan.py`. The
mainnet launch is scripted (`scripts/launch_commit.py`) and rehearsed in
CI in a scratch worktree (`scripts/launch_dry_run.sh`); the gates still
open are in [docs/LAUNCH.md](docs/LAUNCH.md).

The P2P KEM crate (`frodo-kem-rs`, FrodoKEM-976-SHAKE, the transport's
only KEM) is pure Rust and unaudited. Its Fujisaki–Okamoto re-encryption
check uses constant-time comparison and selection at the source level;
constant-time behaviour of the compiled code is not yet verified.

Separately, `.cargo/config.toml` works around an LLVM miscompilation that
rustc 1.97 produced in release builds of *our own* SLH-DSA wrapper
(`PublicKey::verify_with_context`), not in the KEM crate. CI runs the full
suite in release mode for this reason. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §5.

## Roadmap

Details and status are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

1. Zero-knowledge FRI-STARK claims of BTC snapshot balances without ECDSA:
   a proof of **private-key possession** for outputs whose key was never
   revealed. For P2PKH and P2WPKH the output's hash is HASH160 of `k·G`'s
   encoding; for P2SH-P2WPKH it is the nested redeem-script hash,
   HASH160(`0x0014` ‖ HASH160(compress(k·G))). Built: the proof system,
   the hash and secp256k1 gadgets, claims for all four never-exposed
   formats (compressed- and
   uncompressed-key P2PKH, native P2WPKH, P2SH-P2WPKH), and the exposure
   rule (`snapshot::classify`). Consensus enforces them: claim
   transactions against a snapshot root, a claimed set with reorg undo,
   and proofs bound to the snapshot, outputs and fee. Since consensus
   rules v9 the proofs reach 128 bits by the proven estimate
   (`proven-128`, about 1.12-1.43 MB each), and the prover's secp256k1
   arithmetic is constant-time. Outputs
   whose key *was* revealed have no claim path: that would need a
   seed-possession proof through a hardened BIP-32 step, which is
   deferred.
2. A block-wide STARK aggregating SLH-DSA signatures, for throughput.
   Measured with a prototype (`src/sigagg/`): a verification is about
   2,100–2,300 (128s) to 6,100–6,400 (128f) Keccak-f permutations, and
   even a complete circuit would only beat the signatures it replaces at
   about 1.6 MB of them, which needs hundreds of GB of prover memory. Not
   viable as designed, and a leaner proof that uses only SHAKE256 is
   untested (ARCHITECTURE §3). Throughput via signature size instead: built
   as an opt-in hybrid, LMS (SP 800-208) one-time signatures of 901 bytes
   with an SLH-DSA-192s fallback key in the same address. A 1-in/2-out
   payment is 1,224 bytes instead of 16,499, and a block holds about twice
   as many, up to the budget of 2,048 signatures.
3. Hash-based multisig and timelock scripts. Built as spending policies
   (ARCHITECTURE §2b): a SHAKE256 MAST of flat clauses combining k-of-n
   keys, absolute and relative timelocks and hashlocks; no script
   interpreter. Covers multisig, vaults, escrow and HTLC swaps.
4. Re-tuning PoW parameters from concrete quantum resource estimates.
   Estimated (`bqpcoin pow-quantum`, ARCHITECTURE §4): from published
   reversible Keccak-f costs and the cost of addressing a quantum
   scratchpad, a Grover miner for mainnet's PoW needs about 1.3×10^8
   logical qubits. In one fixed 600 s window at launch difficulty, measuring
   once, optimistic hardware finds a block with probability 0.145 against
   one CPU core's 0.565, and projected hardware completes zero iterations
   in 600 s. In a block race (competing blocks every 600 s on average,
   restarting after failed measurements, the best integer stopping point),
   optimistic hardware wins 9.11% against one core's 45.42%, projected
   hardware 0.000086%. M = R = 2^17 is kept provisionally.

## License

BQPCoin is licensed under either of

* the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
* the MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option.

Release binaries also contain third-party code, all under permissive
licenses: [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt) has its
notices and license texts, and every release includes it.

Third-party test data under `tests/data/` keeps its own licenses, listed in
[tests/data/kat/SOURCES.md](tests/data/kat/SOURCES.md) and
[tests/data/aserti3-2d/LICENSE](tests/data/aserti3-2d/LICENSE).

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
