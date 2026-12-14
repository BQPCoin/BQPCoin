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
| **P2P transport** | Privacy and eclipse resistance, never funds: blocks and transactions are validated whoever relays them | FrodoKEM-976-SHAKE ⊕ HQC-192, SLH-DSA identities, ChaCha20-Poly1305 records |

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
| Argon2id v0x13 (RFC 9106) | `argon2` (RustCrypto) | 0.5.3 | The wallet file's passphrase key | RFC 9106's vector (secret and associated data) and the reference implementation's eight test.c hashes — `tests/known_answers.rs` |
| FrodoKEM-976-SHAKE (salted) | `frodo-kem-rs` | 0.10.0 | Transport key exchange | All 100 cases of the FrodoKEM team's KAT, with NIST's AES-CTR DRBG — `tests/known_answers.rs` |
| HQC-192 | `hqc-kem` | **0.1.0-rc.0** | Transport key exchange | **Matches no published HQC release** (§3.1) — `tests/known_answers.rs` |
| KEM combiner, handshake, record layer | **Ours** (`src/net/`) | — | Transport | Unit and integration tests (`tests/p2p.rs`); no formal analysis |
| STARK prover and verifier | Plonky3 (`p3-*`) | 0.9.0-rc.2, pinned exactly | BTC claim proofs (disabled) | Own circuits tested against `sha2`, `ripemd`, `k256` (`tests/stark.rs`, `tests/hash160.rs`, `tests/claim*.rs`); proofs exchanged between serial and parallel builds (`tests/proof_exchange.rs`) |
| Randomness | `getrandom` | 0.3.4 | Keys, nonces, handshake | OS entropy; not tested beyond use |

The vectors are vendored in `tests/data/kat/`, extracted by
`scripts/extract_kats.py` from upstream commits it pins; each file records
its source URL and the SHA-256 of the file read. Outputs (keys,
ciphertexts, signatures) are stored as SHA-256 digests of NIST's or the
designers' bytes, inputs whole.

## 3. Findings

### 3.1 HQC-192 matches no published HQC (transport)

`hqc-kem 0.1.0-rc.0` was checked against the HQC team's reference KATs
(gitlab.com/pqc-hqc/hqc): release v5.0.0 (commit `f46e542`) and release
v5.1.0 (`06567cc`). From the same seeds:

* **v5.0.0:** no output matches in any of the 100 cases (public keys share
  only their leading 32-byte seed; secret keys, ciphertexts and shared
  secrets all differ).
* **v5.1.0:** changes parameters, sampling and encodings; nothing matches.
* **The crate's own KAT** (shipped in its package) matches the crate
  exactly. It says it comes from reference commit `161cd4f` (2026-02-10),
  which isn't in the published repository.

So the transport's HQC is an intermediate, unpublished HQC. Consequences:

* **Interoperability:** none outside BQPCoin, where both ends use the same
  crate.
* **Security:** unknown. The transport is a hybrid: its session key is
  secure while either FrodoKEM or HQC is, and FrodoKEM matches its team's
  KAT. A transport failure costs privacy, never funds.
* **Recommendation:** before mainnet, move HQC to an implementation that
  matches a published release (v5.1.0 or the eventual FIPS 207), or drop it
  and rely on FrodoKEM alone. `tests/known_answers.rs` pins the current
  state, so a crate update that changes it fails a test and is noticed.

ARCHITECTURE §5 previously described the HQC sizes as "from HQC v5 (the
FIPS 207 draft)": the sizes are v5.0.0's, the algorithm isn't.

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
* **The claim prover's side channels.** Its secp256k1 arithmetic uses
  variable-time big integers and branches on secret scalar bits
  (ARCHITECTURE §6). It must be made constant-time before claims are
  enabled.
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
   `src/net/transport.rs`), with §3.1 in mind.
6. **The claim prover and circuits** (`src/stark/`, `src/claims.rs`), before
   claims are enabled.

## 5. Supply chain

CI's `supply-chain` job runs `cargo audit --deny warnings` (RustSec
advisories, yanked crates) and `cargo deny --locked check` (advisories,
licenses, duplicate crates, sources) on every push, with a fresh advisory
database, so a new advisory against a dependency fails CI, and so a
release (docs/RELEASE.md requires the job). The lockfile pins every
version; all 140 dependencies come from crates.io (`deny.toml` refuses
other registries and git sources), and none is a wildcard version.

Triage when this check was added:

| Finding | Reaches the binary? | Resolution |
|---|---|---|
| RUSTSEC-2026-0385, `ctutils` 0.4.2: masks and `u128` comparisons not constant-time | **Yes**: `ctutils` is the constant-time layer under `digest` 0.11 (SLH-DSA, SHAKE256, HQC's SHA-3), and is used directly by FrodoKEM, HQC and Poly1305 | Updated to 0.4.9 (fixed). Whether compiled code is constant-time is still unchecked (§3.3) |
| `serde` 1.0.229 yanked | Yes (RPC, wallet file) | Updated to 1.0.230 |
| RUSTSEC-2026-0387, `crypto-bigint` 0.5.5: timing variability | No: only via `k256` 0.13, a dev-dependency that cross-checks the claim circuits' secp256k1 arithmetic in tests | Exception (`k256` 0.13 requires `crypto-bigint` 0.5) |
| RUSTSEC-2024-0436, `paste` unmaintained | No code at run time: a proc-macro used by Plonky3's `p3-field` at build time | Exception (no maintained release; Plonky3 would have to drop it) |

The exceptions are in `.cargo/audit.toml` and `deny.toml`, each with its
reason; adding one needs the same justification here.

* **Licenses:** permissive only (MIT, Apache-2.0, Apache-2.0 WITH
  LLVM-exception, BSD-2/3-Clause, CC0, Unicode-3.0, Unlicense). BQPCoin
  itself has no license chosen yet and is `publish = false`.
* **Duplicate versions** are reported, not refused: `digest`,
  `block-buffer`, `crypto-common` and `cpufeatures` (RustCrypto's 0.10 →
  0.11 generation change: SLH-DSA, SHAKE and the KEMs use 0.11, Argon2's
  BLAKE2 0.10), `rand_core` 0.6/0.10, `num-bigint` 0.4/0.5 and `syn` 2/3.
  None puts two implementations of one primitive in a consensus path:
  consensus hashing is SHAKE256 from `shake` 0.1 only.
* **Not covered:** whether a crate's published source matches its
  repository, and review of the dependencies' code itself (e.g. with
  cargo-vet or cargo-crev). The cryptographic crates (§2) are the ones to
  start with; the KAT results in §3 are what has been checked of them.

## 6. Reproducing everything

From a clean checkout, with Rust at least the `rust-version` in Cargo.toml
(1.93):

```bash
cargo test --release --test known_answers
```

```bash
python3 scripts/extract_kats.py --out /tmp/kat-check && diff -r /tmp/kat-check tests/data/kat
```

```bash
cargo test --release
```

The supply-chain checks need the two tools (CI pins cargo-audit 0.23.0 and
cargo-deny 0.22.3):

```bash
cargo install --locked cargo-audit cargo-deny
```

```bash
cargo audit --deny warnings
```

```bash
cargo deny --locked check
```

```bash
python3 scripts/reference_vectors.py --check tests/vectors.rs
```

The extraction downloads about 70 MB from GitHub and GitLab and reads the
HQC crate's own KAT from the local cargo registry (`cargo fetch` first). Its
output is deterministic, so the `diff` is empty unless a vendored vector
differs from its source.
