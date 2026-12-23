# Review package: cryptographic implementation

For an independent reviewer of BQPCoin's cryptography. It lists every
primitive the node, wallet and transport use, the exact implementation and
version of each, what has been checked and how, what has not, and how to
reproduce every check from a clean checkout. ARCHITECTURE.md explains the
design; this document is about the implementations.

**Status: no independent review has been done.** Everything here was checked
by the project itself. Nothing in this document should be read as an audit.

## 1. Where cryptography matters, and what each layer can lose

| Layer | What breaks if its cryptography fails | Primitives |
|---|---|---|
| **Consensus** | Funds: forged spends, a forged chain | SLH-DSA, LMS (hybrid), SHAKE256 (hashes, Merkle roots, addresses, PoW) |
| **BTC claims** (disabled on mainnet and testnet) | Funds: claims of BTC outputs by someone else | STARKs (Plonky3) over SHA-256 / RIPEMD-160 / secp256k1 circuits |
| **Wallet** | One wallet's funds: a stolen wallet file opened, a one-time key reused | Argon2id, ChaCha20-Poly1305 (file encryption), LMS signing state |
| **P2P transport** | Privacy and eclipse resistance, never funds: blocks and transactions are validated whoever relays them | FrodoKEM-976-SHAKE (HQC-192 dropped, §3.1), SLH-DSA identities, ChaCha20-Poly1305 records |

The adversaries (a classical P = BQP adversary, and physical quantum
computers) and what falls against each are in THREAT_MODEL.md. The design
keeps one assumption per layer (ARCHITECTURE §1): consensus rests
on SHAKE256 alone (SLH-DSA and LMS are hash-based); the transport adds
lattice and code assumptions only where a failure costs privacy.

## 2. Inventory

Versions and checksums are `Cargo.lock`'s. "Ours" means code written in this
repository.

| Primitive | Implementation | Version | Used for | Checked against |
|---|---|---|---|---|
| SLH-DSA-SHAKE-128f/128s/192s/256s (FIPS 205) | `slh-dsa` (RustCrypto) | 0.2.0 | Every consensus signature; node identities | NIST ACVP keyGen (40), sigGen (56: deterministic and hedged, pure, with context), sigVer (20: valid and modified R, FORS, hypertree, message), through BQPCoin's own key types — `tests/known_answers.rs` |
| SHAKE256 (FIPS 202) | `shake` (RustCrypto) | 0.1.0 | Every consensus hash, PoW, key derivation, the KEM combiner | NIST ACVP SHAKE-256: the 41 cases whose input and output are whole bytes — `tests/known_answers.rs` |
| LMS / LM-OTS SHAKE256/192 (SP 800-208) | **Ours** (`src/lms.rs`) | — | The hybrid's one-time signatures (`0x05`) | RFC 8554 test cases (SHA-256), NIST ACVP SHAKE256/192 vectors, and an independent implementation (`hbs-lms`) — `tests/lms.rs` |
| The hybrid (`0x05`) | **Ours** (`src/crypto.rs`) | — | Opt-in smaller signatures | Construction and context separation reviewed in ARCHITECTURE §2; no external vectors exist |
| SeqMem-SHAKE PoW | **Ours** (`src/pow.rs`) | — | Proof-of-work | Pinned digests (`tests/vectors.rs`) against an independent Python implementation (`scripts/reference_vectors.py`) |
| ChaCha20-Poly1305 (RFC 8439) | `chacha20poly1305` (RustCrypto) | 0.11.0 | Transport records; the wallet file | Every Wycheproof case (96-bit nonce) — `tests/known_answers.rs` |
| Argon2id v0x13 (RFC 9106) | `argon2` (RustCrypto) | 0.5.3 | The wallet file's passphrase key | The primitive: RFC 9106's vector (secret and associated data) and the reference implementation's eight test.c hashes, none at the wallet's parameters. The wallet's own derivation (`wallet_file::derive_key`, `KdfParams::DEFAULT`: 64 MiB, 3 passes, 1 lane): one fixed input against the reference C implementation — `tests/known_answers.rs` |
| FrodoKEM-976-SHAKE (salted) | `frodo-kem-rs` | 0.10.0 | Transport key exchange | All 100 cases of the FrodoKEM team's KAT, with NIST's AES-CTR DRBG — `tests/known_answers.rs` |
| KEM combiner, handshake, record layer | **Ours** (`src/net/`) | — | Transport | Unit and integration tests (`tests/p2p.rs`); no formal analysis |
| Constant-time big integers | `crypto-bigint` (RustCrypto) | 0.7.12 | The claim prover's secp256k1 arithmetic on private keys | Against the variable-time reference and `k256` (200 keys and edge cases), and a dudect-style timing test — `tests/secp256k1_ct.rs` |
| STARK prover and verifier | Plonky3 (`p3-*`) | 0.9.0-rc.2, pinned exactly, profile `proven-128` | BTC claim proofs (disabled) | Own circuits tested against `sha2`, `ripemd`, `k256` (`tests/stark.rs`, `tests/hash160.rs`, `tests/claim*.rs`); proofs exchanged between serial and parallel builds (`tests/proof_exchange.rs`) |
| Randomness | `getrandom` | 0.3.4 | Keys, nonces, handshake | OS entropy; not tested beyond use |

The vectors are vendored in `tests/data/kat/`, extracted by
`scripts/extract_kats.py` from upstream commits it pins; each file records
its source URL and the SHA-256 of the file read. Outputs (keys,
ciphertexts, signatures) are stored as SHA-256 digests of NIST's or the
designers' bytes, inputs whole.

## 3. Findings

### 3.1 HQC-192 was unverified against any published HQC (transport) **[resolved: dropped]**

**Resolution (PR #43, docs/MAINNET.md):** the transport now uses FrodoKEM-976-SHAKE alone (P2P protocol 6), and `hqc-kem` is no longer a dependency; its KATs and test were removed with it. The finding is kept below as it was made.

`hqc-kem 0.1.0-rc.0` was run through one KAT harness (`HqcKatRng` in
`tests/known_answers.rs`: SHAKE256 of the seed and a `0x00` byte, read as
one stream for key generation and then encapsulation) and compared with
three KATs:

* **The crate's own KAT** (shipped in its package, attributed to reference
  commit `161cd4f`, 2026-02-10, which isn't in the published repository):
  every output of all 100 cases matches.
* **The HQC team's release v5.0.0** (gitlab.com/pqc-hqc/hqc, commit
  `f46e542`), same seeds: every output of every case differs.
* **Release v5.1.0** (`06567cc`): every output of every case differs.

What this establishes is a byte mismatch under this harness, nothing more:

* **Not that the algorithm differs.** A reference KAT generator that
  expands or consumes its seed differently would change every output just
  as well. The per-release randomness mapping hasn't been documented, and
  the vendored fixtures keep only digests of keys and ciphertexts, so
  partial agreement (a shared prefix, say) can't be checked from them.
* **Nothing about interoperability.** No key or ciphertext has been
  exchanged with a reference implementation. Today both ends of every
  connection run the same crate, so the network works either way.
* **Security:** unknown, as for any implementation not shown to match its
  specification. The transport is a hybrid: its session key is secure
  while either FrodoKEM or HQC is, and FrodoKEM matches its team's KAT. A
  transport failure costs privacy, never funds.

**Recommendation (as made, now carried out by its last option):** before
mainnet, either establish that the crate is a published HQC (document each release's KAT randomness mapping and match
its KAT, or exchange serialized keys and ciphertexts with the reference
implementation), or move to an implementation that is shown to match one
(v5.1.0 or the eventual FIPS 207), or drop HQC and rely on FrodoKEM alone.

ARCHITECTURE §5 previously described the HQC sizes as "from HQC v5 (the
FIPS 207 draft)": the sizes are v5.0.0's; whether the algorithm is, is the
open question above.

### 3.2 What the vectors don't cover

* **SHAKE256 at bit lengths:** BQPCoin only hashes whole bytes, so only
  NIST's byte-aligned cases (41 of 237) are run.
* **SLH-DSA's other interfaces** (pre-hash, internal without context) aren't
  used, so aren't run. The parameter sets BQPCoin doesn't allow (the 192f
  and 256f sets) aren't either.
* **Our own code has no external vectors:** the hybrid construction, the
  KEM combiner, the handshake transcript and the record layer's nonce
  scheme. The PoW's vectors are independent but ours.
* **The claim circuits** are checked against reference hash and curve
  implementations, not against an external STARK verifier; the proof
  system's soundness at the chosen profile is argued in ARCHITECTURE §6,
  not proven.

### 3.3 What hasn't been checked at all

* **Constant-time behaviour of compiled code.** The KEMs' decapsulation
  (Fujisaki–Okamoto implicit rejection) is written to be constant-time in
  both crates; whether optimised builds keep it needs dudect-style testing.
  SLH-DSA signing and the wallet's key derivation have the same question.
* **The claim prover's remaining side channels.** Its secp256k1
  arithmetic is constant-time since PR #42 (`crypto-bigint`; a
  dudect-style test with a positive control finds no timing difference,
  ARCHITECTURE §6). Still open: the STARK prover's field arithmetic
  (Plonky3's Goldilocks) branches on rare carries over the secret trace,
  and the claim tool's key parsing (WIF, hex) is variable-time.
* **Fuzzing** of the decoders (blocks, transactions, P2P messages, partial
  transactions, descriptors, wallet and mempool files).
* **A toolchain issue:** an optimised build has miscompiled
  `PublicKey::verify_with_context` once (ARCHITECTURE §5, "Toolchain note");
  the workaround disables LLVM shrink-wrapping for the whole build, and CI
  runs the whole suite optimised.

## 4. Suggested review priorities

1. **Consensus signature verification** (`PublicKey::verify_with_context`,
   the hybrid, `src/lms.rs`): a flaw forges spends.
2. **Consensus hashing and encoding** (`src/hash.rs`, `src/tx.rs`
   sighashes, Merkle roots, address derivation): malleability or collision
   handling.
3. **The LMS signing state** (`src/signing_state.rs`): a reused one-time key
   leaks the signing key.
4. **The wallet file** (`src/wallet_file.rs`): Argon2id parameters, nonce
   handling, what's left in memory.
5. **The transport** (`src/net/handshake.rs`, `src/net/kem.rs`,
   `src/net/transport.rs`): FrodoKEM alone since protocol 6 (§3.1).
6. **The claim prover and circuits** (`src/stark/`, `src/claims.rs`), before
   claims are enabled: above all the constant-time witness generation in
   `src/stark/secp256k1.rs`.

## 5. Supply chain

CI's `supply-chain` job runs `cargo audit --deny warnings` (RustSec
advisories, yanked crates) and `cargo deny --locked check` (advisories,
licenses, duplicate crates, sources) on every push, with a fresh advisory
database, so a new advisory against a dependency fails CI, and so a
release (docs/RELEASE.md requires the job). The lockfile pins every
version; `deny.toml` refuses registries other than crates.io, git sources
and wildcard versions. The same job checks that the inventory below still
matches `Cargo.lock` (`scripts/lockfile_inventory.py --check`):

<!-- lockfile-inventory: generated by scripts/lockfile_inventory.py -->
* **Packages in `Cargo.lock`:** 135: BQPCoin itself, 134 from crates.io. Every target and feature counts (dev-dependencies, the `parallel` feature, build scripts and proc-macros), not only what the node binary links.
* **Crates at more than one version (16):** `block-buffer` 0.10.4 / 0.12.1, `cipher` 0.4.4 / 0.5.2, `const-oid` 0.9.6 / 0.10.3, `cpufeatures` 0.2.17 / 0.3.1, `crypto-bigint` 0.5.5 / 0.7.12, `crypto-common` 0.1.7 / 0.2.2, `der` 0.7.10 / 0.8.3, `digest` 0.10.7 / 0.11.3, `embedded-io` 0.4.0 / 0.6.1, `inout` 0.1.4 / 0.2.6, `keccak` 0.1.6 / 0.2.2, `num-bigint` 0.4.8 / 0.5.1, `rand_core` 0.6.4 / 0.10.1, `sha2` 0.10.9 / 0.11.0, `signature` 1.6.4 / 3.0.0, `syn` 2.0.119 / 3.0.10.
<!-- /lockfile-inventory -->

Triage when this check was added:

| Finding | Reaches the binary? | Resolution |
|---|---|---|
| RUSTSEC-2026-0385, `ctutils` 0.4.2: masks and `u128` comparisons not constant-time | **Yes**: `ctutils` is the constant-time layer under `digest` 0.11 (SLH-DSA, SHAKE256; then HQC's SHA-3), and is used directly by FrodoKEM and Poly1305 (and was by HQC) | Updated to 0.4.9 (fixed). Whether compiled code is constant-time is still unchecked (§3.3) |
| `serde` 1.0.229 yanked | Yes (RPC, wallet file) | Updated to 1.0.230 |
| RUSTSEC-2026-0387, `crypto-bigint` 0.5.5: timing variability | No: only via `k256` 0.13, a dev-dependency that cross-checks the claim circuits' secp256k1 arithmetic in tests | Exception (`k256` 0.13 requires `crypto-bigint` 0.5) |
| RUSTSEC-2024-0436, `paste` unmaintained | No code at run time: a proc-macro used by Plonky3's `p3-field` at build time | Exception (no maintained release; Plonky3 would have to drop it) |

The exceptions are in `.cargo/audit.toml` and `deny.toml`, each with its
reason; adding one needs the same justification here.

* **Licenses:** permissive only (MIT, Apache-2.0, Apache-2.0 WITH
  LLVM-exception, BSD-2/3-Clause, CC0, Unicode-3.0, Unlicense). BQPCoin
  itself is MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`) and is
  `publish = false`. `THIRD-PARTY-LICENSES.txt`, attached to every release,
  has the notices for the code in the binaries, Rust's standard library
  included; CI checks that it is up to date
  (`scripts/third_party_licenses.py --check`).
* **Duplicate versions** (listed above) are reported, not refused. Most
  are RustCrypto's generation change (`digest` 0.10 → 0.11 and the crates
  around it: SLH-DSA, SHAKE and the KEMs are on the new one, Argon2's
  BLAKE2, Plonky3 and the test-only `k256`/`sha2` on the old). None puts
  two implementations of one primitive in a consensus path: consensus
  hashing is SHAKE256 from `shake` 0.1 only.
* **SHA-2.** BQPCoin uses none (ARCHITECTURE.md §1), except in the disabled
  BTC claims, whose SHA-256 is our own (`src/stark/sha256.rs`). `slh-dsa`
  0.2 depends on `sha2` 0.11 and `hmac` for FIPS 205's SHA-2 parameter
  sets, which BQPCoin never selects. An x86-64 release build links no
  symbol from either crate, and only the claim code refers to SHA-256's
  constants. `sha2` 0.10 is a dev-dependency.
* **Not covered:** whether a crate's published source matches its
  repository, and review of the dependencies' code itself (e.g. with
  cargo-vet or cargo-crev). The cryptographic crates (§2) are the ones to
  start with; the KAT results in §3 are what has been checked of them.

## 6. Reproducing everything

From a clean checkout, with Rust at least the `rust-version` in Cargo.toml
(1.93). Fetch the locked dependencies once; the known-answer tests then run
offline (the vectors are vendored):

```bash
cargo fetch --locked
```

```bash
cargo test --locked --offline --release --test known_answers
```

The whole suite:

```bash
cargo test --locked --release
```

Re-extracting the vectors from their pinned sources and comparing them
with the vendored ones. This downloads about 70 MB from GitHub. Every source
is checked against its pinned SHA-256, and the output is deterministic, so
the `diff` is empty unless a vendored file differs from what its sources
give:

```bash
python3 scripts/extract_kats.py --cache /tmp/kat-sources --out /tmp/kat-check
```

```bash
diff -r /tmp/kat-check tests/data/kat
```

The extraction's own checks (cache keyed by URL, digests enforced; no
network):

```bash
python3 scripts/extract_kats.py selftest
```

The supply-chain checks, with the tool versions CI uses:

```bash
cargo install --locked cargo-audit --version 0.23.0
```

```bash
cargo install --locked cargo-deny --version 0.22.3
```

```bash
cargo audit --deny warnings
```

```bash
cargo deny --locked check
```

```bash
python3 scripts/lockfile_inventory.py --check docs/REVIEW.md
```

The consensus reference values:

```bash
python3 scripts/reference_vectors.py --check tests/vectors.rs
```
