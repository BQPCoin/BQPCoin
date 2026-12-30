# BQPCoin architecture: cryptographic minimalism and complexity separation

Status key: **[built]** is implemented in this repository, **[planned]**
is designed but not implemented, **[decision]** needs a choice from the
project owner, **[open]** is an unsolved research problem.

The adversaries referred to below (A: classical P = BQP; B: physical
quantum computer) are defined in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Principle: one assumption per layer, never mixed

| Layer | What it protects | Allowed assumptions | Why |
|---|---|---|---|
| **Consensus**: signatures, hashes, PoW, Merkle trees, migration proofs | Ownership of coins and the ledger's history | **One-way functions only** (SHAKE256) | A break here is irreversible: stolen coins stay stolen. Use the weakest assumption that can work. |
| **Transport**: P2P encryption and peer authentication | Privacy of who relays what; resistance to eclipse attacks | Unstructured, long-studied problems: plain LWE (FrodoKEM, §5) | Impagliazzo–Rudich rule out key agreement from a one-way function used as a black box, and no practical way around that is known, so some extra assumption is needed. A break here costs privacy, not coins. |

"Zero algebraic trapdoors in consensus" is enforced by the code: every
scheme ID accepted by `Params::allowed_schemes` is SLH-DSA over SHAKE256,
or LMS over SHAKE256 with an SLH-DSA fallback key (`0x05`), and every
consensus digest is `tagged_hash` (SHAKE256-512). The one 256-bit hash is a
policy's hashlock, which needs only preimage resistance (§2b).

Payments themselves are public: BQPCoin has no on-chain privacy, by design
([THREAT_MODEL.md](THREAT_MODEL.md) §5).

### One hash: SHAKE256, and no SHA-2

BQPCoin standardises on **SHAKE256** (FIPS 202: the sponge on the full
24-round Keccak-f[1600], the SHA-3 family) for signatures, addresses,
Merkle trees, transaction and block IDs, proof-of-work, key derivation and
proof transcripts. Signatures use only SHAKE parameter sets: on mainnet and
the testnet, FIPS 205's SLH-DSA-SHAKE-192s and -256s, and SP 800-208's
SHAKE256/192 for LMS.

SHA-2 isn't known to be broken by either adversary. Leaving it out is a
design decision: one hash family to trust and audit, not two. SLH-DSA is
also simpler without it. An [attack on SPHINCS+][2022/1061] took about 40
bits off the classical security of the category 5 sets that used SHA-256,
and FIPS 205's SHA-2 sets above category 1 use SHA-512 as well. The SHAKE
sets use SHAKE256 alone.

The same rule leaves out:
* the SHA-2 parameter sets of FIPS 205 and SP 800-208;
* BLAKE3, which the original proposal mentioned. Besides being a second
  hash, its 256-bit digest gives only about 85-bit collision resistance
  against adversary B's BHT attack, below the 512-bit policy used
  everywhere else. It is out inside provers too (§3, §6);
* reduced-round Keccak, such as TurboSHAKE's 12 rounds, which isn't
  SHAKE256;
* algebraic hashes such as Poseidon (§6).

**Where another cryptographic hash still appears.** No consensus rule in
force on the testnet, or in mainnet's frozen parameters, uses any of these:

| Where | Hash | Why it is there | What rests on it |
|---|---|---|---|
| BTC claims: circuits, claim tool and snapshot builder (§6) | SHA-256, RIPEMD-160 | Bitcoin's own address and key formats. A claim proves a HASH160 preimage, so its circuit must compute HASH160. The proof around it uses only SHAKE256 and Keccak-f[1600] | Nothing while claims are disabled, as on mainnet and the testnet (`snapshot_root: None`). Once enabled, the snapshot's unclaimed entries |
| The wallet file's passphrase (§2c) | BLAKE2b, inside Argon2id | Argon2's definition (RFC 9106) | The encryption of a stolen wallet file |
| P2P transport (§5) | SHAKE128, inside FrodoKEM-976-SHAKE | FrodoKEM's definition: it expands a public matrix. The same permutation as SHAKE256 | A connection's privacy, never coins |
| Release checksums and provenance (docs/RELEASE.md) | SHA-256 | `sha256sum`, GitHub's attestations, `Cargo.lock` | Checking what is downloaded, not the running node |
| Tests and vendored vectors | SHA-256 | Cross-checks of the claim circuits, RFC 8554's published LMS test case, digests of the fixtures | Nothing at run time |

The claim code is therefore the only SHA-2 in the node. The `slh-dsa` crate
depends on `sha2` for the parameter sets left out above, but none of it is
linked into the release binary (docs/REVIEW.md §5).

**BTC claims are the one accepted exception.** A Bitcoin address is HASH160,
the RIPEMD-160 of a SHA-256, so a claim has to compute it. The claim code
stays, because its exposure is narrow:
* claims are disabled, on mainnet and the testnet;
* if they are enabled later, SHA-256 only does Bitcoin's own jobs: its
  address hashes, always nested with RIPEMD-160, and the checksum of a
  Bitcoin private key given to the claim tool. BQPCoin's own block hashes,
  signatures and proof-of-work never use it;
* only the snapshot's unclaimed entries would rest on it. Anyone who could
  find HASH160 preimages could claim entries that aren't theirs, but not
  spend coins that already exist.

[2022/1061]: https://eprint.iacr.org/2022/1061

## 2. Consensus signatures: SLH-DSA (FIPS 205), and an LMS hybrid **[built]**

| Scheme ID | Parameter set | Public key | Signature | NIST category | Mainnet |
|---|---|---|---|---|---|
| `0x01` | SLH-DSA-SHAKE-128f | 32 B | 17,088 B | 1 | No (regtest only) |
| `0x04` | SLH-DSA-SHAKE-128s | 32 B | 7,856 B | 1 | No (regtest only) |
| `0x02` | SLH-DSA-SHAKE-192s | 48 B | 16,224 B | 3 | Yes |
| `0x03` | SLH-DSA-SHAKE-256s | 64 B | 29,792 B | 5 | Yes (wallet default) |
| `0x05` | LMS-SHAKE-192 (SP 800-208) + SLH-DSA-SHAKE-192s fallback | 96 B | 901 B one-time, 16,225 B fallback | 3 | Yes (opt-in) |

**128s and 128f are regtest only.** The parameter freeze settled this
(docs/MAINNET.md, "Signature schemes"; `tests/mainnet.rs` pins the
spendable schemes). The case for 128s was its 7.8 KB signature: a block
would hold about 3.7× as many payments as with 256s. NIST defines category
1 as "as hard as AES-128 key search", Grover included, so 128s is within
the standard's post-quantum claims. Two things weighed against it:
* the two-adversary model gives adversary B Grover against the 128-bit
  preimage problems inside SLH-DSA, while the rest of the chain is sized at
  ≥ 170 bits;
* the hybrid's one-time path (below) fits as many one-input payments in a
  block, with a 901-byte signature and a category-3 fallback.

Enabling 128s on mainnet would now take a consensus upgrade. Outputs locked
to other schemes wouldn't change, because an address commits to its scheme.

### The stateful hybrid (`0x05`) **[built]**

Stateful hash-based keys give much smaller signatures, but they are
broken by state reuse: a restored backup, a cloned VM or a second device
signing with the same one-time key. So the stateful path is an *opt-in*
scheme ID whose address also commits to a **stateless SLH-DSA fallback
key**, and a signature says which it uses.

* **The stateful key** is LMS (RFC 8554) with NIST SP 800-208's
  SHAKE256/192 parameter set `LMS_SHAKE_M24_H10` / `LMOTS_SHAKE_N24_W8`
  (typecodes 0x15 / 0x10): 1,024 one-time keys (leaves) of 26 Winternitz
  chains each, and a 900-byte signature. Its 192-bit SHAKE256 outputs
  match the fallback's n, so both paths are category 3, the mainnet
  policy. LMS was chosen over SHRINCS-style constructions (smaller,
  ~0.3 KB, but unstandardised and specified at category 1) and over XMSS
  (standardised too, no smaller, more complex).
* **The fallback** is SLH-DSA-SHAKE-192s, stateless.
* **Public key** (96 B): the LMS key (`u32 type ‖ u32 OTS type ‖ I ‖
  root`), then the fallback's. **Signature**: a tag byte (0 one-time, 1
  fallback) and that signature: 901 or 16,225 bytes. LMS has no context
  parameter, so the one-time path signs FIPS 205's pure-mode
  `0 ‖ |ctx| ‖ ctx ‖ msg`, keeping transaction and P2P contexts apart
  as for SLH-DSA. A stateful scheme can't be a P2P identity scheme.
* **Keys** come from the wallet seed by two domain-separated expansions:
  the LMS identifier and seed (private keys derived as in RFC 8554
  Appendix A), and the fallback's seeds. Generating the LMS tree is
  about 6.8 million SHAKE256 calls (a few seconds on every core). Signing
  is deterministic, the randomizer `C` derived from the seed as in the
  reference implementation.
* **Consensus refuses a leaf recorded on the active chain.** A one-time
  signature's leaf
  nullifier, a tagged hash of the LMS public key and the leaf number,
  joins the chain's nullifier set (shared with claimed snapshot entries;
  different tags, so no collision). A leaf already recorded is refused
  (`LeafReused`), and so is one leaf twice in a transaction or a block
  (`DuplicateLeaf`), all before any signature is verified. Two pending
  transactions with one leaf conflict in the pool, first seen. The set is
  persisted (`nullifiers` table, format 4). Rules version 5.
* **What that does and doesn't protect.** While the spend that used a
  leaf is on the active chain, no other signature from that leaf can be
  mined, so a forgery from reused signatures is refused. But consensus
  sees only confirmed spends: a reorg that drops the spend frees the leaf
  again, and two *pending* signatures from one leaf are public before
  either confirms, so a forger could race them. Consensus is a backstop;
  **never signing twice with a leaf is the wallet's job**.
* **The wallet's signing state** (`signing_state`, after NIST SP 800-208
  §9.1). The chain can't tell a wallet which leaves it released: a
  payment it signed and abandoned, or one a reorg removed, still
  released its leaf. So a wallet signs with a leaf only when it can
  establish that its state is the current, live record of its own
  history:
  * **bound to one wallet:** the state records the wallet's ID (a tagged
    hash of its seed) and is created only together with a new wallet,
    from a fresh random seed (`Wallet::generate_with_signing_state`), so
    a key it doesn't list has never signed. A wallet refuses another
    wallet's state;
  * **reserved before signing:** each leaf is written to disk before its
    signature exists (a temporary file, flushed, renamed over the state,
    the directory flushed): a crash can waste a reserved leaf, never hand
    it out twice;
  * **one writer at a time:** reservations run under an exclusive file
    lock and reread both files, so wallet instances (threads or
    processes) sharing one state never get the same leaf;
  * **bound to its live copy:** the lock file records a random token, the
    number of reservations, and the identity of the state file: its
    device, inode and the inode's generation number. File systems reuse a
    freed inode number at once, so the number alone can't tell a restored
    copy from the generation it was taken from; ext4, XFS and Btrfs give a
    reused inode a new generation. (The previous lock recorded only the
    inode, and a backup restored to a new place could be accepted;
    `a_restored_backup_on_a_reused_inode_is_refused` reproduced it on the
    first try.) Each reservation writes a new state file, records its
    identity in the lock file (with the identity of the file it
    replaces), and only then renames it into place. A copy restored from
    a backup no longer matches: in a new place the identities differ, and
    over the live files the lock's record or the count is older;
  * **recovery by identity, keeping the leaf consumed:** a crash
    between recording a reservation and the rename leaves the previous
    file in place, one reservation behind, exactly where the lock says it
    was. So does a hard-link backup (`cp -al`, rsnapshot) of that file put
    back after a reservation that returned and may have signed, and the
    two can't be told apart. That is the only mismatch accepted, and the
    lock records the pending reservation (key and leaf), so recovery
    completes it: the leaf stays consumed, never offered again. A count
    alone is never
    evidence: the previous design accepted a state one reservation
    *ahead* of its lock as a crash, so a backup taken between its two
    writes could roll reservations back (`a_backup_taken_between_the_two_writes_is_refused`).
    Both files are checksummed;
  * **Linux file systems with generations only:** reading the generation
    (`FS_IOC_GETVERSION`) is the code base's one `unsafe` call. The kernel
    writes a 32-bit `int`, read from the start of a `long`-sized buffer in
    native byte order (right on big-endian machines too). On tmpfs, NFS,
    FUSE and vfat the ioctl fails, and on other systems there is none:
    there, signing state can't be created or opened, and stateful keys
    sign with their fallback;
  * **otherwise, the fallback:** without state (any seed-only restore),
    with another wallet's, a restored, moved, missing, corrupt or
    unwritable one, or once all 1,024 leaves are reserved, stateful keys
    sign statelessly. One-time signing resumes only on fresh trees, in a
    new wallet: sweep to it with the fallback.

  What this can't detect is a rollback of a whole file system with its
  inodes, which restores the same identities: a VM snapshot, a disk
  image, or a Btrfs or ZFS snapshot rolled back. Stateful keys must not
  run from snapshots or clones (SP 800-208 §9.1), and should be avoided
  where that can't be ruled out. (Consensus still refuses a leaf already
  on the active chain, but two signatures from one leaf, both seen
  before either confirms, are enough to forge with it.) Back up the
  seed, never the state.

  Tests cover a restart after an abandoned payment and before any
  broadcast, a reorg followed by a restart (consensus frees the leaf,
  the wallet doesn't), a valid older backup restored to a new place,
  over the live files and as the state file alone, another wallet's
  valid state, creation only fresh, four instances reserving at once
  (100 distinct leaves), exhaustion after leaf 1,023, a crash between
  the two writes, and missing, corrupt and unwritable state. Each
  guarantee's test fails without it.
* **Throughput.** A one-input, two-output payment is 16,499 bytes with
  192s, **1,224 bytes** with the hybrid's one-time path and 16,548 with
  its fallback (a test measures them): **13.5× smaller**. A block doesn't
  hold 13.5× the payments, though. Since consensus rules v10 the signature
  budget (§3) limits it to 2,048 of them, about 3.4 payments/s, which is
  twice what fits with 192s.
* **Implementation** (`src/lms.rs`) is generic over the hash. Tests check
  RFC 8554's Test Case 2 byte for byte (SHA-256: both trees' public keys
  and the leaf-level signature); NIST's ACVP verification vectors for
  SHAKE256/192 (`LMS_SHAKE_M24_H5` / `LMOTS_SHAKE_N24_W1`, an accepted and
  a rejected case); and our parameter set against an independent
  implementation (`hbs-lms`) both ways: its verifier accepts our
  signatures, ours accepts its. The SP 800-208 typecodes were confirmed
  in two independent implementations' tables, and agree with RFC 9858.

Other protections already built: the address commits to the scheme; the
sighash commits to the chain ID, the spent value and the address; the chain
ID commits to the network's name **and its genesis block** (time, target and
message; `BQPCOIN/chain-id/v2`, rules version 7), so a network reset with a
new genesis is a new signing domain even under the same name; signing is
deterministic; witnesses are segregated, so txids are non-malleable; and a
signature cache with parallel verification speeds up validation.

**Verification caches are bounded** (`src/bounded.rs`, `chain::CacheCaps`).
Verified signatures (keyed by scheme, key, message and signature),
verified claim proofs (by context and proof) and headers whose PoW was
checked during sync each live in a two-generation set: new entries go into
the newer generation; when it is full the generations rotate, the older
one is dropped, and its allocation is reused. A hit in the older
generation is promoted, so an entry in use (a transaction waiting in the
mempool, then confirmed) survives rotations while the rest ages out.
Default budgets: 65,536 signatures (several full blocks' inputs, mempool
to block, and a reorg), 4,096 claim proofs (a full block holds about a
dozen), 32,768 PoW-checked headers (more than the pending headers plus the
download window). Memory is bounded at all times, and the PoW set no
longer drops everything at 100,000 entries. An evicted entry is only
verified again, so the budgets bound memory, never correctness
(`NodeConfig::cache_caps`; a budget of 0 disables a cache). A block the
local miner just found is marked PoW-checked, so it isn't evaluated twice.
A PoW-checked header is consumed by its block (removed on use), so the
set holds headers still waiting for their blocks, and abandoned ones age
out. `Chain::signatures_verified()` counts every signature verification
run, passed or failed (a refused block counts the work done on its whole
batch), and `Chain::pow_evaluated()` every block PoW evaluation at
submission; cache hits count in neither.
*Tests:* `tests/caches.rs` (a mempool signature a hit in its block; with a
budget of 2, payments through the mempool, a block, a reorg out and a
reorg back verifying evicted signatures again, ending on the same tip and
UTXO digest as the default budget; a disabled cache verifying 9 times for
3 payments, with the same outcome; branch headers PoW-checked ahead of
their blocks, consumed by them, and with a budget of 2 two of four
evicted and evaluated again; every cache within its budget throughout; a
forged signature counting as one verification, and a block of a valid
then a forged payment as two); `tests/claims.rs` (a claim proof a hit in its block, and
verified again with the claim cache disabled, the block and UTXO set the
same); `src/bounded.rs` unit tests.

## 2b. Spending policies: multisig, timelocks, hashlocks **[built]**

An address can commit to a **policy** instead of a single key
(`src/policy.rs`). There is no script interpreter: a policy is a set of
alternative **clauses**, committed as a SHAKE256 Merkle tree (MAST), and
each clause is a **flat conjunction** of conditions. All the ORs are the
tree's leaves; nothing inside a leaf branches.

| Condition | Holds when |
|---|---|
| `Keys { k, keys }` | k of the n listed keys (n ≤ 16) sign, with any allowed scheme, the LMS hybrid included. The listed keys share no signing key: a hybrid's LMS key or fallback can't appear again in the same condition, alone or in another hybrid, so one signer never fills two slots |
| `AfterHeight(h)` | the spending block's height is at least h |
| `AfterTime(t)` | the spending block's median-time-past is at least t |
| `OlderBlocks(n)` | at least n blocks since the spent output's block |
| `HashLock(h)` | a 32-byte preimage with SHAKE256-256 equal to h is revealed |

* **Commitments.** A clause's leaf is `H("policy-leaf", encoding)`;
  interior nodes are `H("policy-node", left ‖ right)`, an odd node carried
  up unchanged so every leaf has one path; the address is
  `H("policy-address", root)`, tagged apart from key addresses. A spend
  reveals only its clause and path, so unused branches stay private.
* **Timelocks need no transaction fields.** They are checked against the
  spending block and the spent UTXO's stored height. Absolute times use
  the median-time-past of the 11 blocks before the spending block (as in
  BIP 113), which its miner can't move forward, and which the mempool
  evaluates exactly for the next block. A reorg can take a timelock back
  out of reach (a lower height, or the spent output re-mined later), so
  the mempool revalidates its transactions' inputs after every chain
  change and drops those the next block could no longer include. That
  check covers only what the chain's state decides (inputs, maturity,
  nullifiers, timelocks), not signatures or claim proofs, which don't
  change. The pool takes only spends of confirmed outputs, so there are
  no pooled descendants to evict with a parent.
* **Relative age inside a block.** An output spent in the block that
  creates it has age 0: `OlderBlocks(0)` holds there and `OlderBlocks(1)`
  doesn't. Outputs enter the UTXO set at their block's height as each
  transaction is applied, and the pool refuses a child until its parent is
  mined.
* **Hashlocks are 256-bit.** A hashlock needs preimage resistance, not
  collision resistance: whoever picks h knows a preimage already, and a
  second preimage of their own choosing gains them nothing. Finding a
  preimage of a SHAKE256-256 digest costs about 2^256 classically and
  about 2^128 sequential Grover iterations, like recovering a 256-bit
  ChaCha20 key (§5) or an AES-256 key (NIST's category 5 benchmark). The
  32-byte digest keeps HTLC witnesses small. Policy *addresses* stay
  512-bit, because there collisions matter: a participant helping build a
  policy must not be able to find two policies with one address, which a
  256-bit digest would allow at about 2^85 under BHT.
* **Every clause needs a key condition.** A hashlock alone could be
  spent by whoever first sees the preimage, a relay or a miner; requiring
  a signature closes that. Policies with a keyless clause can't be built,
  and consensus refuses one revealed anyway.
* **Signatures are bound to their clause.** Signers sign
  `H("policy-sighash", sighash ‖ leaf)`, so a signature can't be moved to
  another branch with the same keys.
* **Witness.** A policy spend's witness is the clause, its path, and per
  condition its satisfaction: exactly k (index, signature) pairs with
  strictly increasing indices for a key condition, the preimage for a
  hashlock, nothing for a timelock. It is marked by `0xFF` where a key
  witness has its scheme byte, so key-spend encodings are unchanged.
* **Consensus** (rules version 6) checks, before any signature: the
  clause is in the committed tree (`AddressMismatch`), well formed with
  well-formed satisfactions (`MalformedPolicy`), every timelock reached
  (`TimelockNotReached`), every preimage right (`BadPreimage`), and every
  key's scheme allowed. Each signature is then verified like any other,
  and an LMS one-time signature's leaf is recorded and checked
  (`LeafReused`, `DuplicateLeaf`) exactly as for a single-key spend.
* **Limits:** at most 16 conditions per clause, 16 keys per key
  condition, 2^16 clauses (a path of at most 16). Validation and the wire
  decoder share these bounds, so a block valid locally is one every peer
  can decode.

What it covers: k-of-n multisig, vaults with timelocked recovery keys,
escrow, and hashed timelock contracts (HTLCs) for atomic swaps with any
chain that can verify a SHAKE256-256 preimage.

**Wallet support** (`src/descriptor.rs`, `src/partial.rs`, `src/wallet.rs`):

* **Descriptors** are a policy's canonical text form, for sharing it
  between co-signers and backing it up:
  `policy(and(keys(2,[1a2b3c4d/7]192s:<hex>,...)),and(keys(1,...),older(1008)))#<checksum>`.
  Clauses are `and(...)` of `keys(k,...)`, `after(h)`, `after_time(t)`,
  `older(n)` and `hashlock(<hex>)`, in tree order, so the text fixes the
  address. A key may carry its **origin**, the deriving wallet's 4-byte
  fingerprint and the key's index. A 4-byte checksum (a tagged SHAKE256
  hash) catches typos and truncation, and only one spelling is accepted
  (lower-case hex, no spaces or leading zeros), so a descriptor
  round-trips exactly.
* **Import and restore.** Wallet keys derive from the seed and an index
  alone, so a wallet importing a descriptor derives the keys whose origin
  names its fingerprint and checks they match (`KeyMismatch` otherwise),
  and new keys come after every imported index. A policy with none of the
  wallet's keys is tracked watch-only.
* **Backups.** The seed and the descriptors restore every policy key.
  They don't restore hashlock secrets: a descriptor holds only the hash,
  and the seed doesn't derive them. Back up the preimages the wallet
  knows (`Wallet::preimages`) separately and securely; a restored wallet
  without them can't use a branch that needs one.
* **Tracking.** For each output of a tracked policy, and each clause, the
  wallet reports the signatures it can't make, the preimages it doesn't
  know, and the first height and median-time-past its timelocks (and a
  coinbase's maturity) allow. Its policy balance splits into *spendable*
  (some clause it can satisfy alone at the next block), *locked* (alone,
  but timelocked) and *needs others*; over RPC, an output a pending
  transaction already spends (a sweep, or a co-signed spend in the pool)
  is *reserved* instead, whatever its clauses allow. Ordinary payments don't touch policy
  outputs; `sweep_policy` spends one alone with the ready clause needing
  the fewest signatures.
* **Co-signing.** A `PartialTx` carries the chain, the transaction, and
  per input the spent output, clause and path, so a co-signer needs
  nothing else to check and sign it, and every co-signer signs the same
  clause. A partial consensus would refuse for its amounts or inputs (a
  repeated input, outputs worth more than the inputs, inputs over
  `MAX_MONEY`, or a total that overflows, all with checked arithmetic) is
  refused when it's made, locally or from the wire, before anyone signs
  (or spends a one-time leaf) for it. All of that is fixed when it's made and can't be edited after,
  so no signature outlives its message. Each signature and preimage is
  verified as it's added, from a wallet, another copy (`combine`, for
  parallel signing) or the wire, so `finalize` only picks each
  condition's first k signatures. A wallet signs only inputs spending a
  policy it tracks, each the chain's unspent output it names, on its own
  chain, and stops at each condition's threshold, so no one-time leaf
  goes on a signature that wouldn't be used. Signing never reveals a
  preimage: `release_preimages` adds the wallet's for one input of a
  tracked policy, explicitly, because a secret in a partial transaction
  travels with it whether or not it's broadcast (in a swap, release it
  only when the spend should happen). An abandoned partial keeps the
  leaves it was signed with; a replacement signs with the next ones. Stateful keys sign with a reserved leaf when the
  wallet has signing state, else with their fallback, as for payments.

*Tests* (`tests/policy.rs`): every clause's path reaches the root and no
other clause's does; malformed policies are refused; witnesses round-trip
and key witnesses encode as before; 2-of-3 multisig with every malformed
satisfaction and a wrong signer; signatures bound to their clause; a
clause outside the tree, and a keyless one, refused; absolute height and
time locks in the pool and in a block; a relative lock counted from the
output's block; an HTLC claimed with the preimage and refunded only after
its height, the preimage alone useless; LMS keys in a policy keeping
their leaf rules; disallowed schemes; a reorg that moves the spent
output later, evicting the pooled spend; keys sharing a signing key
refused, in a policy and by consensus even with every signature valid;
paths of depth 16 and 17 treated alike by validation and decoding; and
relative locks for an output spent in its own block. `tests/wallet_policy.rs`
covers the wallet: descriptors round-tripping exactly and malformed ones
refused; a restored wallet recognising its keys from their origins, and a
wrong origin refused; each clause's status through a vault's timelock and
a preimage; coinbase maturity; a 2-of-3 signed serially off the wire and
in parallel; partial transactions refusing bad signatures, preimages,
paths, other spends, other chains and spent or misstated inputs; signing
never revealing a preimage, and an unrelated partial getting no signature
or secret; preimages restored from their own backup; and stateful keys in
policies signing with one-time leaves, a replacement for an abandoned
partial with the next leaf; and repeated inputs, overspending outputs
(also edited on the wire), overflowing totals and inputs over `MAX_MONEY`
refused before anyone signs, so no leaf is reserved. Each guarantee's
test fails without it (checked by mutation). Each rule's test fails without
it (checked by mutation).

## 2c. Wallet interface: RPC, wallet file, command line **[built]**

A node with `--datadir` serves a **JSON-RPC** interface (`src/rpc.rs`) and
keeps a **wallet** in its data directory. The command line's wallet
subcommands (`wallet`, `send`, `descriptor`, `partial`, `claim`, `rpc`)
are clients of it.

* **Transport and access.** JSON-RPC 1.0-style requests (positional
  params) over HTTP/1.1 `POST`, on **loopback addresses only** (default
  port: the node's own P2P port + 1, so nodes given distinct `--listen`
  ports get distinct RPC ports; an ephemeral P2P port, or 65535, gets an
  ephemeral RPC port). Only the port follows `--listen`: the RPC host is
  always `127.0.0.1`, so a node listening for peers on `0.0.0.0` still
  serves its RPC on loopback. The node records the address in
  `<datadir>/rpc.addr` while it runs (overwritten at each start, so one
  left by a killed node is replaced), and the client, given `--datadir`,
  finds it there (`--rpc` overrides). A missing, unreadable or malformed
  record is an error, never a fallback to a default port, where another
  node could receive the cookie. Before any command, the client asks the
  node for its network (`getinfo`) and refuses one other than the
  network it was given (`--network`, regtest by default), so a mainnet
  data directory used without `--network main` reaches no wallet. It also
  compares the chain ID, which commits to the genesis: after a reset (a
  new genesis under the same name), an old node's wallet can't be asked
  to sign on the old chain. Each
  request is authenticated with HTTP Basic
  against a random cookie the node writes owner-only to
  `<datadir>/rpc.cookie` at start and removes at shutdown, compared in
  constant time; whoever can read the data directory can drive the node.
  A request's head is read within a 16 KiB budget (each line bounded),
  and its body (at most 64 MiB, for hex claim proofs and partial
  transactions) only after authentication; at most 16 connections at
  once. What a refused client goes on sending is dropped, for 2 seconds
  and 128 MiB at most: closing at once would reset the connection, and
  the client could see that instead of the answer. The **client**
  (`rpc::call`, so the CLI and any library caller) refuses a
  non-loopback address before connecting: the cookie and requests
  (passphrases, seeds) travel as plain HTTP, never off the machine.
* **The wallet file** (`src/wallet_file.rs`, `<datadir>/wallet.dat`):
  * a **public section** in the clear: scheme, wallet ID and fingerprint,
    derived public keys, tracked descriptors, the hashes of known
    preimages. A **locked** wallet keeps only this, which is enough to
    track every output and report balances and policy coins;
  * a **secret section**: the seed and the preimages, sealed with
    ChaCha20-Poly1305 under a key derived from the passphrase by
    **Argon2id** (64 MiB, 3 passes, a random salt), with a fresh random
    nonce at every write. The associated data binds it to the wallet's ID
    and KDF parameters, so it opens under its own public section only.
    A wrong passphrase or any change fails authentication;
  * a checksum over the whole file, and on unlock every stored public key
    is derived from the seed again and must match (`KeyMismatch`), so a
    forged public section can't make the wallet sign for a key that
    isn't its own;
  * written atomically (a temporary file, flushed, renamed over),
    owner-only.
* **Locking.** `walletpassphrase` unlocks for a number of seconds, then the
  node locks the wallet again by itself (seed, key pairs, preimages and
  the sealing key dropped and zeroed). The passphrase is checked every
  time, so a wrong one can't extend an unlocked session either. While locked, anything needing the
  seed (new keys, signing, preimages, the seed itself) returns
  `WalletLocked`, and so does handing out a key: even one discovery has
  already derived is issued only by an unlocked wallet; a descriptor whose keys the wallet already has imports
  and saves while locked.
* **Stateful wallets.** `createwallet` with the `hybrid` scheme creates the
  wallet's one-time signing state (`<datadir>/wallet.signing-state`) with
  it, the only way state is ever created (§2); the node reattaches it at
  start if it is live and the wallet's own. A restored wallet has none
  and signs with its fallback. The passphrase is checked before any state
  is made; if the wallet file then can't be written, the state this call
  made is removed (its seed is gone with the failed wallet, so no key of
  it ever signed), so a retry works; so are the files of a state whose
  own creation fails partway (the lock it had made, a half-written
  state), removed by the constructor, which knows they are its own.
  State already there, or a stray lock file, is never touched: creation
  refuses until it is moved aside.
* **New wallets** default to SLH-DSA-SHAKE-256s (category 5) on mainnet,
  and 128f on regtest; a scheme the network doesn't allow is refused.
* **Restoring from the seed.** The seed doesn't say how many addresses were
  handed out, so `restorewallet` derives receiving keys until 20 in a row
  hold no unspent output, and further with its `keys` parameter (for
  wallets that handed out more than 20 unfunded addresses in a row; more
  than 100,000 is refused, not capped). A restore on a node that hasn't
  synced sees few funds, so discovery is **repeatable**: `rescanwallet`
  continues from what the chain now shows, deriving only keys the wallet
  lacks. It needs the wallet unlocked only when it must derive a new key
  (`WalletLocked` otherwise); checking keys it already has works locked,
  and issues none of them. Discovery asks the chain whether each
  derived address holds outputs (`Chain::is_funded`, a read of the
  store's address index, no pass over the UTXO set), under the node's
  lock for each answer but never while keys derive, and decides each gap
  against answers from one tip (§5a, "The wallet index").
  The keys discovery derives to *look* are not *issued*: the wallet keeps
  a separate, persisted issuance cursor, moved past keys handed out
  (`getnewaddress`, `newpolicykey`, imported origins) and keys found
  funded, never past the lookahead. A wallet restored with nothing to
  find hands out index 1 next, not 20, so its first payment lands inside
  the gap the next default restore or rescan scans.
  Policy keys come back with their descriptors (§2b).
* **Payments in a row.** `send` never selects an output a pooled
  transaction already spends, and holds the wallet through submission, so
  a second payment before the first confirms uses other coins instead of
  signing a conflict (which, for a stateful wallet, would spend a
  one-time leaf for nothing).
* **Signing without the chain.** `send`, `sweeppolicy` and
  `partialsign` hold the node's chain lock only to draft: select the
  coins and fee (or check a partial's inputs against the chain), lay the
  transaction out and copy what signing needs (`ChainSnapshot`, bound to
  the wallet that took it: the chain ID, a block template's room, and,
  for each stateful key the signing may use, which of the leaves it could
  take next the chain records). The signing state itself is read once,
  before the chain lock (its read waits for the state's file lock), for
  every key's next leaf; the snapshot under the lock only looks up the
  chain. Without signing state no leaf is read and stateful keys sign
  with their fallback; with it, a key reads from its next leaf until it
  has as many unrecorded leaves as it could use, usually one lookup per
  signature, instead of its whole tree (0.46 ms per hybrid key). A leaf outside what was read, as when another
  instance reserved meanwhile, is never signed with: it stays consumed
  and the signature falls back. The drafts are crate-private and carry
  the partial transaction they checked, so the transaction signed is the
  one checked, by the wallet that checked it: the same seed, and for a
  payment each input's key the one the wallet would sign with (a wallet
  restored from the seed under another scheme refuses it). The signatures, slow with
  hash-based keys, are then made with the chain free, so blocks arrive
  and the miner works meanwhile; the wallet stays held throughout, so
  payments are still made one at a time. Admission checks the result
  against the chain as it is then: an input spent while signing (a block,
  or a conflict from elsewhere) is refused, and any one-time leaf it used
  stays consumed. Measured on regtest (128f keys), the longest wait for
  the chain lock during a 40-input `send` fell from 2.16 s, the whole
  signing, to 52 ms, mostly admission verifying the 40 signatures.
* **Methods.** Node: `getinfo`, `getblockcount`, `gettxoutsetinfo`, `stop` (a clean shutdown), `sendrawtransaction`, `getrawmempool`,
  `generatetoaddress` (regtest only), `setmining` (pause or resume the
  node's own `--mine-to` miner, optionally for exactly N more of its own
  blocks; refused on a node without one), `getmininginfo` (what that miner
  has done; §5a, "Local mining"). Its controls share one lock
  with the miner's last check, submission and budget count, so once
  `setmining` returns, no block found before it is submitted or counted:
  a paused node's height stays put. The node can also start paused
  (`--mine-paused`). `getinfo` also reports
  the tip's and the next block's PoW targets, what the node asks of a
  transaction (`min_relay_rate`; §5a, "Relay fees"), how many outbound
  peers take its own (`relay_peers`; §5b, "Block-relay-only connections"),
  whether mining is paused, and whether it waits because the node is cut
  off (`mining_isolated`). Wallet: `createwallet` (returns the
  seed once, to back up), `restorewallet` (seed, passphrase, scheme,
  `keys`), `walletpassphrase`, `walletlock`, `getwalletinfo`,
  `getnewaddress`, `getbalance`, `listunspent`, `send`, `dumpseed`, `rescanwallet`. Claims: `claimstatus`. Policies: `newpolicykey`,
  `importdescriptor`, `listdescriptors`, `listpolicycoins`, `addpreimage`,
  `dumppreimages`, `sweeppolicy`. Co-signing: `partialcreate`,
  `partialsign`, `partialrelease` (the explicit preimage release, §2b),
  `partialcombine`, `partialdecode`, `partialfinalize`. Amounts are
  integers in base units; transactions and partial transactions travel
  as hex.
* **Amounts on the command line say their unit** (`src/amount.rs`): a
  decimal or a number with `bqp` is coins (`1.5`, `2.0`, `2bqp`), a whole
  number with `base` is base units (`2000base`), and `0` is either. Units
  are case-insensitive, leading zeros are allowed, `.5` is half a coin but
  `2.` is refused, and nothing above `MAX_MONEY` is accepted. A bare
  whole number such as `2` is refused as ambiguous, with both spellings in
  the error, for `send`'s amount and every `--fee`: neither `send ADDR 2`
  (2 base units, or 2 BQP?) nor `--fee 2000` can be misread 10^8 times
  over. Every command also refuses an argument it doesn't take (before
  anything is sent), so a unit typed apart from its number
  (`send ADDR 1.0 base`, `--fee 1.0 base`) is an error, not ignored.
  JSON-RPC parameters stay base-unit integers.
* **Options are checked per command, before anything connects.** A
  command family parses all its members' options, so each subcommand
  refuses the ones it doesn't take (`wallet create --seed-file F` would
  otherwise create a fresh wallet and ignore the seed), and any option
  given twice is an error, since the second value would silently replace
  the first. The node's own options and the standalone commands (`demo`,
  `keygen`, `params`, `pow-bench`, `pow-quantum`) follow the same rule;
  the node's `--connect` and `--seed` stay repeatable.
* **Payments are sized and priced before they are signed** (local policy,
  not consensus: no rules-version change). `miner::template_budget`, the
  block limit less the miner's 4 KiB header-and-coinbase reserve
  (16,773,120 bytes on mainnet), is shared by the miner, the wallet and
  the mempool, and so is what a node asks for a transaction (§5a, "Relay
  fees"):
  * without a fee, `send` and `sweeppolicy` pay 10,000 base units
    (`rpc::DEFAULT_FEE`), or what the node asks for that transaction if it
    is more. A given fee is paid as given: never raised, and refused
    before anything is signed if the node asks for more. The refusal
    (`WalletError::BelowRelayFee`) names the least that will do when it is
    given instead, counting the coins and the change it leads to, as long
    as the wallet has the coins for one that does;
  * a payment's coins, change and fee are settled together, since each
    adds to the size. The largest coins go first, each counted at the
    signature it will have now: one-time while its key has leaves left,
    then the fallback. An automatic fee passes over a coin worth no more
    than it adds to the fee. What is left over goes to the fee if it can't
    pay for a change output;
  * the wallet counts the payment's size without building any signature
    (`Transaction::serialized_size_with`: the unsigned transaction plus
    each signature's length and length prefix), first with every
    signature at its scheme's longest, a hybrid input at its fallback
    (16,225 bytes). If that fits and the fee covers it, it signs. If not, and
    the payment spends hybrid inputs whose signing state is attached, it
    plans one-time leaves for the whole payment under a single hold of
    the signing-state lock (`SigningState::reserve_plan`): each key's
    first inputs, as many as it has leaves left, are counted at the
    one-time length (901 bytes) and the rest at their fallback, and the
    leaves are reserved, one durable write per key, only if the payment
    then fits and the fee covers it. Each planned input signs with its
    leaf, and only the inputs sized at their fallback use it, so the size
    can't grow after the check (a leaf that can't be used is
    `WalletError::SigningState`). Otherwise the payment is refused before
    signing, saying how many inputs it needed and to consolidate first (or
    what the node asks for it), and no leaf is reserved.
    A restored wallet without signing state gets the fallback bound. A
    two-input payment is 2,294 bytes with two one-time signatures and
    17,618 with one and a fallback; on mainnet, 1,024 hybrid inputs fit
    with a single leaf left (832 bytes to spare) but not with none. The
    signed size is checked exactly too. On
    mainnet a two-output payment fits 560 256s inputs (16,760,396 bytes)
    but not 561, or 1,026 192s inputs but not 1,027;
  * another signer sharing the signing state can take a leaf that the
    draft's fee counted on. The payment is then drafted again, three times
    in all. The last draft counts on no leaf and uses none, so nothing can
    be taken from it (`Wallet::settle`);
  * a policy spend's bound (`PartialTx::max_final_size`) counts, per key
    condition, the k longest of its signatures: those present at their
    length, the rest at their scheme's longest. A block's room and the fee
    are both checked against it: when the spend starts, and before this
    wallet signs one received from others, with its own signatures at the
    length they will have. `partialfinalize` checks the exact size. A
    sweep's automatic fee is settled on the same count;
  * the mempool refuses a transaction larger than the budget
    (`MempoolError::TooLargeForBlock`), including one in a saved pool
    loaded again, so nothing accepted locally is too large ever to be
    mined.
* **Balances by what the next block can spend.** `getbalance` and
  `wallet balance` stay the confirmed total. `getwalletinfo` adds
  `balances` (`wallet balances`): `spendable` (mature, not already spent
  by a pending payment), `immature` (coinbases not yet mature for the next
  block), `reserved` (mature, spent by a pending payment), summing to
  `confirmed`. With testnet's maturity of 100, a wallet that mined blocks
  1-10 shows 0 spendable and 500 immature at tip 99, and 50 spendable at
  tip 100. `listunspent` marks the coins a pending payment already spends
  (`reserved`), which `send` won't select. Policy outputs follow the same
  rule: `getwalletinfo`'s `policy_balance` adds `reserved` (the four parts
  add up to the policy outputs' total), and `listpolicycoins` marks each
  coin `reserved` and `spendable` (some clause ready, and not reserved),
  each clause's own `ready` unchanged. `getwalletinfo` computes both
  breakdowns in one pass over the UTXO set (`Wallet::wallet_balances`),
  with no policy work for a wallet without descriptors, and reports the
  confirmed total as `balance`.
* **Secrets never on the command line.** Arguments are kept by shell
  history and shown in the process list, so the CLI reads a restored seed
  (`wallet restore`), a claim's Bitcoin key and a hashlock preimage
  (`descriptor preimage`) from a file option (`--seed-file`, `--key-file`,
  `--preimage-file`) or standard input, and refuses them as arguments;
  passphrases come from `BQPCOIN_PASSPHRASE` or standard input. The raw
  `rpc` command reads a parameter given as `-` from standard input, and
  requires it for the secret parameters of `createwallet`,
  `restorewallet`, `walletpassphrase` and `addpreimage`.
* **Claims** (`src/claim_tool.rs`, `bqpcoin claim`): the snapshot's entries
  as a file (`BQPSNAP1`), a Bitcoin private key as WIF or hex. The tool
  finds every entry the key determines in each format (compressed and
  uncompressed P2PKH, P2WPKH, P2SH-P2WPKH, from `outputs_of_key`), checks
  the file's root against the node's (`getinfo`), proves one claim per
  entry (seconds each) paying its value less a fee to a BQPCoin address,
  and submits them (`sendrawtransaction`), or prints them with
  `--dry-run`. The snapshot file's root is checked against the node's
  first, before any entry is skipped or proved. Outpoints are shown and
  selected (`--outpoint`, any case) with the txid as Bitcoin prints it,
  in reversed byte order; the snapshot stores the internal order. Each
  entry is handled on its own, so an interrupted run can
  simply be repeated: entries already claimed on chain or pending in the
  pool (`claimstatus`, by nullifier) are reported and skipped before any
  proving, as is an entry worth no more than the fee, and a failure on
  one entry doesn't stop the rest. A proof's size isn't known until it is
  made, so without `--fee` a claim pays what the node would ask with the
  longest proof there can be, or 10,000 base units if that is more. With a
  lower `--fee` it warns that this may be too little, and tries.
  `--outpoint` selects entries. On regtest, `node --snapshot FILE` sets
  the snapshot root from a file, for testing claims end to end.

What it doesn't do yet: the key derivation is fixed per wallet file;
changing the passphrase means a new file. (The mempool now persists
across restarts, and the seed plumbing exists: §5b.)

*Tests:* `tests/wallet_file.rs` (round trip, locked wallets refusing
everything secret, wrong passphrases, no secret in the clear, owner-only
permissions, tampered sections, a secret section moved under another
wallet, saving locked and unlocked, unlock checking the seed against the
stored keys); `tests/rpc.rs` (the cookie, JSON-RPC errors, loopback only
for the server and the client, an unauthenticated request answered
without waiting for its body, a refusal that reaches a client still
sending, the wallet's create/lock/unlock/relock/restart
cycle with a wrong passphrase unable to renew it, two payments before
either confirms, the mainnet default scheme, a restore finding a later
address's funds and spending them (and `keys` past the gap), a restore
before sync completed by a rescan after it, a restored wallet's next
address (index 1, also after a reopen) found by a later default restore
and rescan, a failed stateful creation retried with existing state and
a stray lock left alone, and three nodes co-signing a 2-of-3 over the
RPC, and payments, sweeps, partials and raw transactions following the
node's relay fee); `tests/stateful.rs` adds a state creation failing
partway and leaving nothing behind; `tests/relay_fee.rs` (an automatic fee
following the inputs, the change and the leaves that are left, a given one
kept or refused with nothing signed and no leaf used, a coin that costs
more than it is worth passed over, a policy spend held to the fee before
anyone signs it); `tests/claim_tool.rs`
(the Bitcoin wiki's WIF vectors, snapshot files, a key's entries in every
format, claims built for the right snapshot and accepted); `tests/cli.rs`
(the binary: a node with its RPC and a regtest snapshot, driven by the
wallet, send, rpc and claim subcommands: secrets on standard input and
refused as arguments (the claim key, a preimage, raw RPC parameters), a
wrong snapshot refused before anything is skipped, a claim of one
output selected by its txid as Bitcoin prints it (upper case), then a
rerun claiming the other three
while skipping the claimed one and one below the fee, and a second node
restoring the wallet from a seed on standard input to the same balance). Each
guarantee's test fails without it (checked by mutation).

## 3. Throughput and signature aggregation **[open: aggregation measured, not viable as designed]**

| Scheme | ≈ 1-in/2-out tx | Per 16 MiB block | At 600 s spacing |
|---|---|---|---|
| 256s | 30.1 KB | ~550 | ~0.9 tx/s |
| 192s | 16.5 KB | ~1,000 | ~1.7 tx/s |
| 128s (regtest only) | 8.1 KB | 2,048 signatures (budget) | ~3.4 tx/s |
| Hybrid, one-time (LMS) | ~1.2 KB | 2,048 signatures (budget) | ~3.4 tx/s |

(The 128s row is a hypothetical comparison: only regtest allows it, §2.)

**The signature budget** (consensus rules v10,
`Params::max_block_signatures` = 2,048). One-time signatures are ~1 KB but
verify about as slowly as SLH-DSA ones (~2–3 ms), so a 16 MiB block of
them held ~15,700 and took 30–46 s to verify on one core. A block may now
carry at most 2,048 signatures (one per key spend, plus each one a policy
spend's clause carries), counted from the witnesses before anything is
read. 192s and 256s spends never reach it, because the block's 16 MiB fill
first. (128s spends, if they were enabled, just would: 2,067 of the
payments above fit by size.) The projected worst case, for signature
checks in any mix of spends, is now 4–6.4 s on one core
(`tests/block_capacity.rs`, docs/MAINNET.md "Block capacity"). End to end
(`bqpcoin qualify-block`: real distinct inputs, a cold database, decode to
committed tip), the worst mix took 4.54 s on one core of the build
container; the same run on the launch reference hardware is a launch gate
(docs/LAUNCH.md). The mempool, the template and the wallet respect it, and
so do policy spends (`tests/signature_budget.rs`,
`tests/wallet_policy.rs`).

The structural fix is a **block-wide STARK proving that every SLH-DSA
signature in the block verifies**, so blocks can drop the witnesses. The
trade-offs:

* Prover latency on the miner's critical path.
* A STARK proof's soundness becomes a consensus assumption. It is still
  hash-only, but it is a much larger and more complex piece of code than
  FIPS 205.
* Witness data still has to be available somewhere for at least the reorg
  window.

### Feasibility study (`src/sigagg/`, not consensus) **[measured]**

**What a verification costs.** `sigagg::slh` is a reference SLH-DSA-SHAKE
verifier written from the FIPS 205 algorithms (pure mode with a context
string) that records every hash call. Tests check that it agrees with the
`slh-dsa` crate on every parameter set, valid and tampered. (Only regtest
allows 128s and 128f, §2; they are here for comparison.) Its transcripts
give the exact work, in Keccak-f permutations, for a 64-byte sighash under
the transaction context. The chain steps depend on the message's digits;
everything else is fixed:

| Parameter set | Permutations, 8 signatures (min / median / max; the median is the mean of the middle two) | Of which WOTS+ chain steps |
|---|---|---|
| SLH-DSA-SHAKE-128s | 2,129 / 2,189 / 2,279 | ~87% |
| SLH-DSA-SHAKE-192s | 3,004 / 3,049 / 3,154 | ~87% |
| SLH-DSA-SHAKE-256s | 4,318 / 4,483 / 4,783 | ~89% |
| SLH-DSA-SHAKE-128f | 6,083 / 6,240.5 / 6,398 | ~94% |

Every F and H call is one permutation. The compressions (T_len, T_k)
absorb several blocks, and so does the message digest for n > 16: its
input is `3n + 87` bytes, which crosses SHAKE256's 136-byte rate.

**The chains as an AIR.** `sigagg::wots_chain` proves a list of WOTS+
chains on Plonky3's Keccak-f AIR (`p3-keccak-air`, 2,633 columns, 24 rows
per permutation).
* For n ∈ {16, 24, 32} a step's input `PK.seed ‖ ADRS ‖ x` fits one
  SHAKE256 block in whole lanes. So the seed, the padding, the start and
  end values, the step-to-step link and the hash-address increment are
  all **linear constraints on the AIR's own limbs**, with no extra
  columns, selected by periodic columns the verifier derives from the
  public chain list.
* **The whole statement is in the transcript** (PR #12 review). The seed
  and the chain list reach the constraints only as AIR constants and
  periodic columns, which the verifier evaluates *after* sampling the
  out-of-domain point. Without binding them first, whoever chose the
  statement after seeing a proof could make coordinated edits whose
  contributions cancel at that point. The transcript therefore starts
  from a tagged digest of a canonical encoding of n, the seed, the chain
  count and every ordered (address, start, steps, end). A test checks
  this on the transcript itself (the first challenge), apart from any
  constraint, for every field and for coordinated edits that keep the
  trace height, and fails if the digest is left out.
* Tests isolate each constraint group by rebuilding a fully consistent
  Keccak trace from edited inputs, and each fails without its group.
* The proof configuration (`sigagg::config`) uses the claims' commitments
  and transcript, without zero knowledge: signatures are public. Its
  profiles' query counts are the fewest that reach 128 bits by Plonky3's
  full conjectured estimate for this AIR (with the random-words
  correction): 114 at rate 1/2, 57 at 1/4, 29 at 1/16. A test checks
  each, and that one query fewer falls short.

**Measurements** (4-core container, `--features parallel`, all 1,845
chain steps of one 128s signature, 2^16 rows):

| Profile | Prove | Verify | Proof | Statement (public data) |
|---|---|---|---|---|
| rate 1/2, 114 queries | 6.9 s (268 permutations/s) | 56 ms | 2.98 MB | 16.0 KB |
| rate 1/4, 57 queries | 10.8 s (170 permutations/s) | 56 ms | 1.63 MB | 16.0 KB |
| rate 1/16, 29 queries | needs a ~22 GB extension: not run | | | |

* The chain wiring costs almost nothing over the bare Keccak AIR; padding
  to a power of two accounts for most of the gap.
* At rate 1/4 the proof is **1.55 MB for 120 steps, 1.58 MB for 478 and
  1.63 MB for 1,845**: nearly flat, as STARK proofs are.
* **The prototype replaces no signature bytes.** Its statement holds
  every chain's start value, and those *are* the signature's WOTS+
  elements: 16 KB of public data for one 128s signature's chains, twice
  the 7.9 KB signature. Dropping signatures needs a **complete circuit**:
  FORS, the hypertree and the digest proven too, with only the public
  key and the sighash public (which the block holds anyway).

**Break-even, an optimistic projection for such a complete circuit.** If
its proof stays at the measured ~1.6 MB (the complete circuit is wider
and taller, so this is a lower bound) and its public data is only what
the block already holds, one proof replaces signatures once it covers
about 1.6 MB of them:

| Scheme | Signature | Signatures to break even | Permutations (median) | Trace (2,633 columns × 8 B) |
|---|---|---|---|---|
| 128s (regtest only) | 7,856 B | ~205 | ~450,000 | 2^24 rows: ~353 GB, ×4 extended |
| 192s | 16,224 B | ~100 | ~305,000 | 2^23 rows: ~177 GB, ×4 extended |
| 256s | 29,792 B | ~55 | ~247,000 | 2^23 rows: ~177 GB, ×4 extended |

Each proven permutation costs about 0.5 MB of trace (24 rows × 2,633
columns) before the blowup. **Merely breaking even needs hundreds of GB of
prover memory**, and a meaningful saving needs a multiple of that. On
this container the time would be about 45 minutes per break-even batch;
a large machine would make the time tolerable, but not the memory.

**Recursion doesn't rescue it.** Splitting a block into per-signature
proofs and aggregating those recursively means verifying each proof inside
another. With this proof system that is itself Merkle and FRI hashing: tens
of thousands of Keccak-f permutations per proof, more than the signatures
it replaces.

Other hash-based provers do make recursion cheap without an algebraic hash
such as Poseidon. Research notes on a [post-quantum Zcash][pq-zcash],
published as rough notes without warranty,
[merge two proofs][pq-recursion] in about 0.7 s on one core. That still
isn't an option here:
* their circuits compute BLAKE3, and SHA-256 for
  [the standard signature they check][pq-sha2], SLH-DSA-SHA2-128f. §1 rules
  out both;
* a recursive circuit computes the hash its own challenges come from, so
  such a system's security is assumed, not proved. The notes say so of
  theirs. Consensus shouldn't rest on that.

**Leaner proofs about SHAKE exist.** The same notes describe a ledger
without recursion, [the flat design][pq-flat]. Its hash-based proofs cover
Keccak permutations directly, use no SHA-2, and commit to far less per
permutation than the AIR above. These figures are the notes' own, on one
core of a Xeon 8488C. We haven't reproduced them:

| Proof | What it covers | Cost | Hashes |
|---|---|---|---|
| [One payment][pq-wallet] | An SLH-DSA-**SHAKE**-128f verification with every WOTS+ chain at full length (11,963 permutations), and the payment's other checks | 0.52 s, 287 MB of memory, a 710 KB proof | SHAKE256 in the signature, TurboSHAKE256 (12 rounds) in its commitments, BLAKE3 for challenges |
| [A block][pq-block] | The hashing that checks 910 such proofs (about 6,000 permutations each, 5.5 million in all) | [46 s][pq-times], [about 4 GB][pq-memory], a 311 KB proof, checked in 0.26 s | TurboSHAKE256 in what it proves, BLAKE2b in its own commitments and challenges |

* **The hundreds of GB come from the AIR above, not from using only
  hashes.** For the first row's 11,963 permutations its trace would take
  about 6 GB, before the blowup.
* **A full BQPCoin block is a job of similar size.** With every chain at
  full length, an upper bound, a 192s signature takes 5,749 permutations
  and a 256s one 8,578. A block of about 1,000 192s signatures takes at most
  5.8 million, about as many as the second row, but of 24 rounds, not 12.
* **SHAKE is no handicap there.** With SLH-DSA-SHA2-128f instead, the
  payment proof takes slightly longer, 0.55 s.

**What a BQPCoin version would still need:**
* *SHAKE256 throughout:* every commitment and challenge on the full 24
  rounds, with neither TurboSHAKE nor BLAKE (§1). By the notes' own
  computation, full SHAKE256 commitments grow the first proof to about
  840 KB. They give no time for it.
* *An argument for one hash in both roles.* The notes take challenges from
  a second hash on purpose. A proof *about* SHAKE256 whose challenges also
  come from SHAKE256 is outside the usual random-oracle proof. There are
  [attacks][2025/118] on proof systems of this kind, which save memory by
  not committing to the rounds, when a circuit can compute the proof's own
  challenges. This is a price of the one-hash rule, and needs its own
  analysis.
* *The circuit itself,* for 192s and 256s and a whole block, built and
  measured.

**Verdict.** A block-wide STARK over SLH-DSA verification is **not viable
on commodity hardware with the uni-STARK Keccak arithmetization measured
here**: the break-even batch alone needs hundreds of GB of prover memory.
A leaner SHAKE256-only proof is an open research question, not a plan. It
would also keep the trade-offs above: prover latency on the miner's
critical path, and a proof's soundness as a consensus assumption. For now,
throughput comes from smaller signatures: the opt-in stateful hybrid, with
an SLH-DSA fallback key in the same address (§2, **[built]**). Its
901-byte signatures make a one-input, two-output payment 1,224 bytes
instead of 192s's 16,499. The signature budget stops the gain at about 2×
the payments per block: 2,048 signatures, about 3.4 payments/s. Going
further needs a larger budget, and so cheaper verification, which is what
an aggregate proof would offer.

128s isn't another way there. It is regtest only (§2), and its hypothetical
8,115-byte payments would stop at the same budget.

The prototype stays in the tree as measured evidence. It is not used by
consensus.

[pq-zcash]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/README.md
[pq-recursion]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/07-recursion.md
[pq-sha2]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/notes/systems/recursive-design-exchanged-parts.md#a-standard-signature
[pq-flat]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/notes/systems/flat-design.md
[pq-wallet]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/code/quantum-proofs/chained-blake2b-oracles/bench.out
[pq-block]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/notes/systems/flat-ledger-theorems-details.md#s2-the-block-proof
[pq-times]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/code/shared/keccak-block-proof/times.out
[pq-memory]: https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/code/shared/keccak-block-proof/README.md
[2025/118]: https://eprint.iacr.org/2025/118

## 4. Proof-of-work: SeqMem-SHAKE **[built]**

Implemented in `src/pow.rs`, with parameters in `Params::pow`.

```
seed   = H("pow/seed", header)
mem[0] = H("pow/fill", seed)
mem[i] = H("pow/fill", mem[i-1] ‖ mem[idx(mem[i-1]) mod i])       i = 1 … M-1
s      = mem[M-1]
R times:  j = idx(s) mod M;  s = H("pow/mix", s ‖ mem[j]);  mem[j] = s
pow    = H("pow/final", seed ‖ s)          valid iff leading 128 bits ≤ target
```

Mainnet: M = 2^17 blocks (8 MiB), R = 2^17. That is 262,146 chained
SHAKE256 calls per evaluation, measured at **~176 ms on one x86 core**
(`bqpcoin pow-bench`).

### Why this shape

* **Adversary A gets nothing.** Search over an unstructured function needs
  Ω(N) evaluations classically, with no conditions attached. P = BQP does
  not change this. (Your proposal argued this from simulation overhead,
  "(√N)^c ≥ N". The sturdier argument is that the classical lower bound is
  unconditional, and P = BQP says nothing about exponential-time search.)
* **Adversary B's Grover advantage is limited by depth and memory.** Grover
  needs √N oracle calls run *in sequence* inside one coherent computation.
  Every oracle call here is:
  1. **Sequentially deep:** S = M + R chained hashes. The circuit can't be
     shortened by parallelism, because each hash depends on the last.
  2. **Memory-hard with data-dependent addresses:** each step reads, and in
     the mixing phase writes, an address that depends on the current state.
     Doing that in superposition needs a QRAM over the full M × 512-bit
     scratchpad, used S times per oracle call.

### Grover cost model **[estimated]**

`src/pow_quantum.rs` models a quantum miner from published resource
estimates, and `bqpcoin pow-quantum` prints it. Every input is an explicit
assumption with its source, so the estimate can be re-run as figures
improve.

**The oracle.** One evaluation runs all `M + R` calls reversibly, then
undoes them:
* **Two Keccak-f per call.** A fill or mix call absorbs a tag prefix
  (about 20 bytes) and two 64-byte blocks, 148 bytes, more than
  SHAKE256's 136-byte rate. So an evaluation is **524,291 sequential
  permutations** on mainnet (counted exactly by
  `keccak_calls_per_evaluation`), twice what one permutation per call
  would suggest.
* **Keccak-f cost:** T-depth 432 and T-count 5.07×10^5 per permutation,
  derived from Amy, Di Matteo, Gheorghiu, Mosca, Parent and Schanck,
  *Estimating the cost of generic quantum pre-image attacks on SHA-2 and
  SHA-3* (SAC 2016, arXiv:1603.09383): their SHA3-256 Grover circuit's
  totals (T-depth 2.31×10^41, T-count 2.71×10^44) over ⌊π/4·2^128⌋
  iterations of one permutation and its inverse. 432 is 24 rounds × 18.
* **Memory is quantum data.** Addresses depend on the state, and the mix
  phase writes back, so the scratchpad depends on the superposed nonce. A
  read-only lookup table (QROM, 4L − 4 T gates over L classical words;
  Babbush et al., arXiv:1805.03662) does not apply: each access is a
  controlled-swap network over all M blocks of 512 qubits, gates
  proportional to M · 512 per access, depth proportional to log M. This
  is the "active QRAM" Jaques and Rattew (*QRAM: a survey and critique*,
  Quantum 9, 1922, 2025) argue gives no advantage over classical hardware
  of the same size. A controlled swap is counted as 4 T, an optimistic
  floor.
* **Width.** The scratchpad (M · 512) plus every block the mix phase
  overwrites, kept for reversibility (R · 512): **1.34×10^8 logical
  qubits** on mainnet.

**Hardware.** *Projected:* Gidney and Ekerå's assumptions (*How to factor
2048 bit RSA integers in 8 hours using 20 million noisy qubits*, 2019): a
1 µs surface-code cycle and 10 µs reaction time, so 10 µs per layer of
dependent T gates; about 1,500 physical qubits per logical. *Optimistic:*
100× faster T layers (100 ns), a minimal swap tree, about 600 physical
per logical.

**What drives what.** Timing comes from the oracle's T-depth, which the
Keccak-f permutations dominate: removing all memory-access depth shortens
an optimistic iteration by under 2% (46.19 s to 45.30 s). The access
network instead sets the T-count (gate supply) and the width (qubits),
which the model reports but does not feed back into timing.

**How it is compared.** One quantum machine and one CPU core over the same
**fixed window** (one 600 s target interval), at launch difficulty
(1 nonce in 4,096), the quantum machine **measuring once**: its chance of
a block is sin²((2I + 1)·asin √p) after I iterations (Boyer, Brassard,
Høyer and Tapp, arXiv:quant-ph/9605034; it overshoots past the optimum, so
the model also reports the best stopping point), and the core's is
1 − (1 − p)^n after n evaluations. The (2I + 1)² "candidates' worth" is
only a low-success approximation of the former, and is not used to
compare.

| Mainnet (M = R = 2^17), 600 s window | Projected | Optimistic |
|---|---|---|
| Oracle T-depth (compute + uncompute) | 4.7×10^8 | 4.6×10^8 |
| Oracle T-count | 1.4×10^14 | 1.4×10^14 |
| One Grover iteration | 4,708 s | 46 s |
| Complete iterations in 600 s | **0** | 12 |
| P(block), one measurement | 0.0002 (one guess) | 0.145 |
| P(block), one CPU core (3,409 evaluations) | 0.565 | 0.565 |
| Logical / physical qubits | 1.3×10^8 / 2.0×10^11 | 1.3×10^8 / 8.0×10^10 |

A fixed window is not a block race. Real intervals vary: if competing
blocks arrive exponentially with mean 600 s, a projected machine gets an
uninterrupted 4,708 s for even one iteration about 0.039% of the time,
before any check of success. A share of mined blocks needs a model of
competing arrivals, when the miner measures, and restarts (Nerem and
Gaur, *Blockchain: Research and Applications*, 2023,
doi:10.1016/j.bcra.2023.100141, discuss why the measurement interval can
differ from the mean block interval). The block-race model below does
this. The estimates are also generous to the quantum miner: they ignore
magic-state supply (1.4×10^14 T gates per 46 s iteration) and the √P
scaling of P machines.

**The block race.** A quantum miner makes attempts of I Grover
iterations (and a fixed overhead for preparing, measuring and verifying)
of `t` seconds each, each succeeding with q = sin²((2I + 1)·asin √p),
starting over on a failure, while the rest of the network finds blocks at
exponential times with mean λ⁻¹. Each attempt survives with e^(−λt), so
its chance of winning is

  P = q / (q + e^(λt) − 1)

(`pow_quantum::race_share`, after the independent reference by the
project's reviewer). The miner picks the integer I ≥ 1 that maximises P
(`best_race`; the search stops once e^(−λt), an upper bound for every
longer attempt, falls to the best found). One core races the same way,
one evaluation per attempt. Each attempt keeps one template for its whole
length: unlike the node's own miner, which refreshes its template every
30 s, transactions arriving meanwhile wait, and a competing block ends
the race. Against a network averaging one block every 600 s, at launch
difficulty, with no overhead:

| k | Hardware | Iterations | Attempt | P(win) | P(one core wins) |
|---|---|---:|---:|---:|---:|
| 16 | optimistic | 25 | 577 s | 24.06% | 62.47% |
| **17** | optimistic | **16** | **739 s** | **9.11%** | **45.42%** |
| 18 | optimistic | 9 | 832 s | 2.77% | 29.38% |
| 17 | projected | 1 | 4,708 s | 0.000086% | 45.42% |

Each is a separate race against the same network, at fixed difficulty.
Simulated races (`simulate_race`, seeded; `bqpcoin pow-quantum --trials
N`) agree with the closed form, and every iteration count to 1,000 is
checked against the early stop. `--mean`, `--overhead` and `--machines`
(several machines measuring together, success 1 − (1 − q)^n) vary the
rest. Not modelled: propagation delays, retargeting, several quantum
miners racing each other, and gate supply.

**Other sizes.** M = R = 2^k, optimistic hardware, the same window,
target and single measurement (`bqpcoin pow-quantum` prints the sweep,
from the configured parameters):

| k | Verify (s) | Iterations | P(quantum) | P(quantum, best stop) | P(one core) |
|---|---|---|---|---|---|
| 15 | 0.044 | 52 | 0.995 | 1.000 | 0.964 |
| 16 | 0.088 | 26 | 0.543 | 0.543 | 0.811 |
| **17** (mainnet) | **0.176** | 12 | **0.145** | 0.145 | **0.565** |
| 18 | 0.352 | 6 | 0.041 | 0.041 | 0.340 |

Below 2^16 the **best-stop** quantum probability and the classical one
both approach 1 in a single window, so the window no longer separates
them; it says nothing about rates there. The two quantum columns differ
because Grover overshoots: using every iteration that fits can land past
a peak. At k = 14, all 104 iterations give 0.015, while stopping at 50
gives 0.99995. The best stop compares every reachable peak (a later one
can fall closer to an integer than the first), and the core counts only
evaluations it completes in the window (1,704 at k = 18, not 1,704.5).

**Decision: keep M = R = 2^17,** frozen since for mainnet
(docs/MAINNET.md). In one fixed window at launch difficulty, an optimistic
machine of 1.3×10^8 logical qubits has about a quarter of one core's
chance of a block, and projected hardware completes no iteration at all.
In the block race it does worse: 9.11% against one core's 45.42%, about a
fifth, and projected hardware 0.000086%. Going higher buys little and
doubles every node's sync cost. The race still sets no hard floor below
which the PoW becomes unsafe: difficulty feedback, several quantum miners
and propagation are open. The margin rests on the published Keccak-f
costs, and the width and gate supply on fault-tolerant QRAM costing gates
in proportion to its size; a cheap passive QRAM, which Jaques and Rattew
judge unlikely, would change the latter. It remains a cost argument, not a
proof of zero advantage.

### "AI fairness"

No known AI technique speeds up evaluating or inverting SHAKE256. The
fairness risks in PoW come from hardware: ASICs and Grover. The design
addresses those directly. AI-driven cryptanalysis is a threat to
*structured* assumptions, and §1 keeps those out of consensus.

### Trade-offs

* **Verification cost,** accepted with the frozen parameters
  (docs/MAINNET.md). PoW is symmetric, so every node pays ~176 ms per
  header. That is ~2.6 CPU-hours per year of chain (52,560 headers) to
  sync, and headers verify independently, so they can be checked in
  parallel. Halving M and R halves the cost but weakens the Grover margin.
  A further cost: an attacker can make a node evaluate PoW by sending
  headers. Two defences are built. `submit_block` and `precheck_headers`
  run every cheap check (parent known, continuity, expected target,
  timestamp) *before* evaluating PoW. And the node verifies header batches
  one header per core, banning the peer at the first failure, so an
  attacker wastes at most one batch of our time per IP address.

  Two further bounds:
  * **Memory and threads.** Every network-triggered PoW check leases a
    scratchpad from one process-wide pool holding at most one per core
    (`pow::with_scratchpad`). Header batches run on one fixed, process-wide
    set of verification workers, also one per core, instead of threads
    spawned per call. Concurrent syncs from many peers queue jobs rather than
    multiplying threads. PoW memory is at most cores × 8 MiB and PoW threads
    at most one per core, however many peers sync at once. Previously both
    were peers × cores.
    A batch counts as verified only if *every* header produced a passing
    result. A missing result (a job that failed internally) is an internal
    error: nothing is cached or downloaded, and the peer is not blamed.
    Workers catch a panicking job, so the pool never shrinks.
  * **Lower-work branches.** A peer's headers are pre-checked and buffered,
    and their PoW is evaluated, and blocks fetched, only once the branch's
    *claimed* work (from its pre-checked targets) exceeds our tip's. A
    lower-work fork therefore costs only cheap checks and at most 10,000
    buffered headers (about 1.6 MiB) per peer. A peer that exceeds that is
    disconnected without a ban.
    Each new page is checked only against the last buffered header, and its
    work is added to a running total, so a branch costs one check per
    header whatever the page size. The previous version re-checked the
    whole buffer for every page, which was quadratic.
  * **Minimum chain work.** A new node has no chain to compare a peer's
    with, and mining at the difficulty floor is cheap, so whoever it meets
    first could have it download a long, worthless chain. Each release can
    therefore carry `Params::min_chain_work`, the work of the live chain
    when it was cut (docs/RELEASE.md). While a node's own chain has less,
    it *holds* a branch that beats its own but hasn't reached the minimum:
    it goes on asking for headers and downloads no block. Unlike a
    lower-work branch, a held one has its PoW checked as it arrives, so:
    * reaching the minimum takes real work, not only claimed work;
    * its length needs no fixed limit, and an honest chain of any length is
      synced. Every header carries at least the floor's work, so a peer can
      make us remember at most `min_chain_work` divided by that (16
      evaluations on the testnet), and only headers somebody has mined.

    A peer whose whole chain is below the minimum isn't blamed (it may be
    syncing itself): the branch stays held, and its next header continues
    it. The node warns once on standard error, since it stays where it is
    until some peer has more. Once its own chain has the minimum, the check
    no longer does anything.
    The minimum isn't a consensus rule and isn't in the consensus digest: a
    block below it is as valid as before, the node's own miner and
    `submit_block` ignore it, and nodes with different minimums talk to each
    other. It doesn't pick a chain either: any chain with enough work will
    do, and the one with the most still wins. It is 0 (off) on every network
    until a release sets it; `--min-chain-work` overrides it.
    *Tests:* `tests/min_chain_work.rs`.
  * **No duplicate work.** Each peer keeps a record of headers whose bodies
    are queued or in flight. Re-announcing one of them is neither new nor
    re-verified, and pages that extend one are checked against it instead
    of triggering a re-fetch. PoW is skipped for headers already verified,
    including by another peer's sync, and a header being verified for one
    peer isn't verified again for another at the same time: that peer's
    thread takes the next headers, or waits for the result.
  * **One download per block** (`src/net/download.rs`). Peers offering the
    same blocks don't each send them: one is asked, and the others stand
    by. So that no peer can hold a block back:
    * a fetch has an allowance of `block_wait` (10 s), plus the time its
      arriving bytes take at 512 KiB/s (unfinished ones count up to one
      block's maximum size). Once it is overdue, every peer standing by
      may ask for its blocks at once, and the late peer never keeps others
      waiting again on that connection;
    * a block that a peer was asked for and didn't deliver (it left,
      answered `NotFound`, or sent a body we refused) is open to everyone
      from then on, so colluding peers can't pass it round, each within
      its allowance;
    * a peer that delivers in time, but at less than about half the speed
      expected of one standing by, gives way to it between batches.

    What remains: a malicious peer that is first to be asked can delay a
    block by one allowance, once per connection. Several of them can each
    delay a different block, but can't add their delays up on the same one.
    *Tests:* `tests/fetch_once.rs` and the unit tests in
    `src/net/download.rs`.
  * **Bounded download window.** A branch that passes the work gate is
    verified and scheduled in full, however long it is, so an honest
    heavier fork is never dropped. Its bodies are then fetched through a
    window of `download_window` hashes queued or in flight (default 1,024;
    requests go out 16 at a time), and the rest wait in a backlog that
    refills the window as bodies arrive.
    Verified-but-unfetched headers are capped per peer, sized from the gate
    itself: `max_pending_headers` plus one page (the largest run the gate
    can release), plus one page of slack for new-tip announcements during a
    long download. That is about 14,000 headers, roughly 2.8 MiB. A branch
    held for the minimum chain work and then released may be longer, and
    raises that peer's cap by its length. Only a peer pushing beyond that
    is disconnected.
    An earlier version capped scheduling at a fixed 4,000. A heavier fork
    that only overtook our chain after more than 4,000 buffered headers was
    then refused outright, and the peer dropped every time.
  * **Only requested blocks.** A block body is processed only if we asked
    this peer for it, which happens only after the header gate and PoW
    verification. An unsolicited body is ignored, so it can't bypass the
    gate to cost a PoW evaluation and storage.
    **[open]** As a result, a heavier fork that diverged more than about
    10,000 blocks back is not followed automatically. Fixing that needs
    header-only storage.
* **Launch difficulty** (`MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2` in
  `src/params.rs`). The genesis target expects 2^12 evaluations per block,
  which is ten-minute blocks from about 1.2 CPU cores. `pow_limit` is 256×
  easier (16 evaluations a block, since consensus rules version 8; 16×
  before), so a network far smaller than assumed can still retarget down.
  Earlier drafts used 2^32 evaluations for both, about 24 core-years per
  block, with no way to get easier. Under ASERT (below, "ASERT") a wrong
  assumption costs days: 1,000 cores are on schedule after about a day,
  0.1 cores after about 2.6 days. Under the window rule it cost periods:
  1,000 cores mined the first 2,016 blocks in about 24 minutes, and an
  overestimate stalled the chain until the first retarget, which with a
  4× clamp per period could take years.

  **The window rule** (consensus rules version 2; mainnet's and the
  testnet's until version 8, regtest's still; committed in
  `Params::consensus_digest`):
  * Arithmetic is exact: `floor(old · actual / expected)` with a 192-bit
    intermediate. The previous overflow fallback divided first and could
    land 241,983 below `floor(old/4)` at the mainnet genesis target.
  * Header pre-checks take their bounds from the same `next_target`
    function, so they can never reject what full validation accepts. That
    disagreement used to get honest peers banned.
  * The measurement window runs from block `max(h − 2016, 1)` to block
    `h − 1`, and the expected time is spacing × the intervals actually
    measured. The window never starts at genesis, whose timestamp is fixed
    long before mining starts: a late launch would otherwise make the first
    retarget 4× *easier* however fast the first period was mined. This also
    removes Bitcoin's off-by-one between 2,016 blocks and 2,015 measured
    intervals.

  The freeze kept the launch difficulty above, under ASERT
  (docs/MAINNET.md). The genesis timestamp doesn't affect it, and is set at
  launch. The simulation below made the case for a per-block rule, which
  adapts within hours or days instead of 2,016-block periods, though still
  only when a block arrives.
* **Classical ASIC resistance is modest.** An 8 MiB scratchpad fits in large
  on-die SRAM. Making it RandomX-class (GiB of DRAM) would make verification
  impractical without a light-verification mode. **[open]**

### Launch calibration and network growth **[modelled; the window rule, before rules version 8]**

This section measures the window rule that mainnet and the testnet used
up to consensus rules version 7 (`bqpcoin difficulty-sim --rule window`
reproduces it); its findings led to ASERT, below, which they use now.
Regtest still uses a window. The figures here are historical: under
version 8's floor of 16 evaluations some of them would differ (a network
of 0.01 cores, for one, gets ten-minute blocks).

`bqpcoin difficulty-sim` (`src/difficulty.rs`, not consensus) runs seeded
histories of the retarget rule against a schedule of CPU cores
(`--cores 100,1@720`: 100 cores, then 1 from hour 720). Each run mines block
*times*, not blocks, and computes every target with the chain's own
`Params::next_target` and window; timestamps follow the chain's rule (the
current second, or one past the median of the last 11 if later; a block
more than two hours ahead is held). `tests/difficulty.rs` checks the
simulator against the chain: twenty simulated regtest histories, covering
clamped and unclamped retargets both ways and the PoW floor, are mined as
real blocks with the simulated timestamps, and the chain requires the
simulated target at every height. The model has one honest chain with
instant propagation and no strategic miners: no timestamp games, no miners
hopping between chains as difficulty lags.

All figures are medians of 100 runs at 176 ms an evaluation, over ten
years. "Settled" (back to the target cadence) is the first *finished*
retarget period, after the schedule's last change, whose blocks average
450–800 s; "mined" is the coins issued between that change and settling,
against the total supply. The command counts a run that never gets there
as beyond the horizon in its time figures, and gives heights and coins
among the runs that settled, with their count. Here every scenario either
settled in all 100 runs or in none, so the medians below are over all
runs.

**A launch network of constant size** (genesis assumes 1.2 cores):

| Cores | Mainnet: first retarget | settled | mined | Testnet: first retarget | settled | mined |
|---:|---:|---:|---:|---:|---:|---:|
| 0.01 | 4.6 years | not in 10 years | — | 119 days | 159 days | 0.14% |
| 0.1 | 167 days | 210 days | 0.96% | 12 days | 15 days | 0.07% |
| 0.3 | 56 days | 56 days | 0.48% | 4.0 days | 4.0 days | 0.03% |
| 1.2 | 14 days | at once | 0 | 24 h | at once | 0 |
| 10 | 40 h | 8.4 days | 0.96% | 2.9 h | 14 h | 0.07% |
| 100 | 4.0 h | 3.5 days | 1.44% | 17 min | 6.8 h | 0.10% |
| 1,000 | 24 min | 5.7 days | 2.40% | 103 s | 9.6 h | 0.17% |
| 10,000 | 2.4 min | 9.2 days | 3.36% | 10 s | 15.5 h | 0.24% |
| 100,000 | 14.5 s | 3.7 days | 3.84% | 1.0 s | 6.4 h | 0.27% |

* **Overestimating the network stalls it.** 0.01 cores never settle on
  mainnet: its floor is only 16× below genesis (256 evaluations), which is
  75-minute blocks at that size. The testnet's floor is 2^8 below genesis,
  so it gets there.
* **Underestimating it gives away early supply.** Each 4× clamp lets one
  period through at a fraction of the work, so on mainnet a large launch
  mines 2.4–3.8% of all coins within days, before the difficulty catches
  up. The testnet's shorter window gives away about a fourteenth as much.
* **Timestamps.** At 100,000 cores, blocks come many times a second and
  the median-time-past rule pushes timestamps up to 12 minutes ahead of
  real time. No block came near the two-hour limit: the clamp slows blocks
  within a few periods.

**A network that changes size** (the testnet's 144-block window is also
what mainnet would get from that window alone, since the floor is never
reached here). "Blocks" are those mined between the change and settling;
"longest wait" is the longest time without a block after the change:
from the change to the first block, between blocks, and from the last to
the ten-year horizon:

| Change | Mainnet (2,016): settled after | blocks | longest wait | Testnet (144): settled after | blocks | longest wait |
|---|---:|---:|---:|---:|---:|---:|
| 1.2 → 1,000 cores at day 30 | 5.7 days, 2.33% mined | 9,792 | 2.3 h | 12 h, 0.18% mined | 748 | 2.4 h |
| 1,000 → 100 at day 10 (−90%) | 132 days | 3,412 | 12.6 h | 7.3 days | 214 | 8.1 h |
| 1,000 → 10 at day 10 (−99%) | 3.9 years | 7,444 | 5.3 days | 81 days | 500 | 3.4 days |
| 1,000 → 1 at day 10 (−99.9%) | not in 10 years | — | 45 days | 2.2 years | 646 | 34 days |
| 1,000 → 0.1 at day 10 | not in 10 years | — | 296 days | not in 10 years | — | 304 days |

(A steady network's longest wait over ten years is about 2.3 h: the tail
of the exponential, not a fault.)

**Miners leaving is the larger risk.** The retarget only runs once a
period's blocks are mined, at the old difficulty. A small early network is
exactly where a burst of rented hash rate can arrive, mine through the
cheap periods and leave: on mainnet, a 99% drop after launch then takes
about 3.9 years to return to the target cadence. The chain doesn't stop:
7,444 blocks come over those years, the first about 10 hours after the
drop, about one every 4.6 hours, with waits of up to about 5 days. The testnet recovers about 18× faster and still takes over two
years from a 99.9% drop. Choosing the genesis target
can't fix this; only the retarget rule can.

**What this led to.** Mainnet and the testnet replaced the 2,016-block
retarget with a per-block rule, ASERT, simulated in the same way below.
The launch difficulty is frozen at 4,096 evaluations a block, about one
core's worth (docs/MAINNET.md). Strategic miners (timestamp manipulation,
hash rate hopping when difficulty lags) are still open (§8).

### ASERT **[built: consensus rules version 8]**

Mainnet and the testnet (and its rehearsal network) set every block's
target by ASERT (aserti3-2d), the rule Bitcoin Cash has used since
November 2020: the target is computed from one fixed anchor block and the
tip, doubling for each half-life the chain falls behind its ideal
schedule (one block per 600 s since the anchor) and halving for each
half-life it gets ahead. There is no window and no clamp; a hash-rate
change is answered within days. Regtest keeps the window rule, for fast
local tests of retargeting. The choice, its arithmetic and the comparison
behind it follow; "In consensus" below says how it is wired in.

**Arithmetic** (`src/asert.rs`): all integers. The exponent, in 1/65536ths
of a half-life, is `((tip time − anchor's parent time) − 600 · (tip height
− anchor height + 1)) · 65536 / half-life`, truncated toward zero. Its
whole part is a shift; its fractional part goes through the
specification's cubic approximation of `2^x` (within 0.013%); the product
with the anchor's target is taken in 256 bits, floored, and clamped to
`[1, floor]`. Three checks:
* all 14,000 rows of Bitcoin Cash's published aserti3-2d test vectors
  (`tests/data/aserti3-2d`, MIT, with their source commit), at their
  256-bit targets and 2-day half-life, through `next_target_wide`
  (`tests/asert.rs`);
* an independent Python implementation written from the specification
  (`scripts/asert_reference.py`), which also passes all 14,000 rows and
  generates 70 vectors on BQPCoin's 128-bit targets (half-lives of 6 to
  48 hours, on and off schedule, at and without mainnet's floor, the
  extremes), pinned in `tests/asert.rs`; CI runs both checks;
* mutations: flooring the division instead of truncating, or dropping the
  cubic's rounding term, fails both the vectors and the Python check.

**Anchor.** Block 1, mined at the genesis target, with its parent's time
taken as one spacing before block 1's own: the schedule starts when mining
does. Anchored at genesis instead, a launch after the genesis timestamp
counts as the chain being behind: 30 days late, the first day mines about
4,428 blocks at the floor (table below).

**Simulation.** `bqpcoin difficulty-sim --rule asert --half-life H
[--anchor first|genesis]`, with the window rules kept as baselines. The
simulator also takes `--floor EVALS`, `--launch-delay HOURS` and
`--jitter SECS` (each block's clock off by up to that much, within the
median-time-past and two-hour rules). Its tests recompute every simulated
ASERT target from the run's timestamps with `src/asert.rs`, under both
anchors. Every rule is judged the same way, by the **expected** block
interval (the evaluations the next block needs, over the network's
evaluations a second): *in band* when it is within 450–800 s; the *7-day
stretch* is the first time it then stays in band for 7 days on end. That
a stretch starts says nothing about afterwards, so the simulator also
reports, from its start to the end of the run, whether the expected
interval left the band again, the share of the time it spent outside,
and the furthest it went. `bqpcoin difficulty-sim --compare` prints every
table below (1,000 runs a cell, a year each, mainnet's parameters;
medians, 95th percentile in brackets; 97 s on 4 cores).

_Miners leaving: 1,000 cores from launch, a drop at day 30 (times after
the drop)._

| Rule | 1,000 → 100: stretch starts | 1,000 → 10: first block | in band | stretch starts | left the band again after | time out of band after | blocks in 30 days (ideal 4,320) | 1,000 → 1: stretch starts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2,016-block window | 78.8 days (81.1) | 11.2 h (2.0 days) | never | never | — | — | 43 | never |
| 144-block window | 8.5 days (11.0) | 11.4 h (46.4 h) | 92.7 days | 92.7 days (118.8) | 151 of 1,000 | 0.00% (0.59%) | 43 | never |
| ASERT, 6 h | 32.3 h (10.7 days) | 11.6 h (2.1 days) | 47.6 h | 2.2 days (11.5) | 1,000 of 1,000 | 0.35% (0.62%) | 4,081 | 7.6 days (24.6) |
| ASERT, 12 h | 2.4 days (2.8) | 11.4 h (2.3 days) | 4.0 days | 4.1 days (4.6) | 168 of 1,000 | 0.00% (0.03%) | 3,841 | 6.5 days (24.2) |
| ASERT, 24 h | 4.8 days (5.3) | 11.3 h (2.1 days) | 8.1 days | 8.2 days (8.8) | 0 of 1,000 | 0 | 3,363 | 11.6 days (23.6) |
| ASERT, 48 h | 9.5 days (10.3) | 12.3 h (2.0 days) | 16.4 days | 16.4 days (17.2) | 0 of 1,000 | 0 | 2,408 | 23.0 days (24.2) |

After a 99% drop, the excursions after the stretch began went furthest to
a median 13.4 min at 12 h (5th–95th percentile 7.2–13.9 min, against the
band's 7.5–13.3), 7.1 min at 6 h (6.5–15.5), and 13.5 min for the 144-block
window (7.4–14.5).

_Launching at the wrong size (genesis assumes 1.2 cores; at mainnet's
floor of 16, a launch at 0.01 cores also recovers under ASERT: 4.9 days
at 12 h, against never under either window)._

| Rule | 1,000 cores: stretch starts | blocks until then | blocks in the first 30 days (ideal 4,320) | 0.1 cores: stretch starts | blocks in the first 30 days |
|---|---:|---:|---:|---:|---:|
| 2,016-block window | 5.7 days | 10,079 | 13,575 | 210 days | 359 |
| 144-block window | 9.8 h | 719 | 4,951 | 14.9 days | 2,446 |
| ASERT, 6 h | 15.0 h (8.5 days) | 426 | 4,669 | 36.0 h (9.5 days) | 4,182 |
| ASERT, 12 h | 24.4 h (33.0 h) | 817 | 5,019 | 2.6 days (3.1) | 4,052 |
| ASERT, 24 h | 2.0 days | 1,630 | 5,717 | 5.2 days | 3,793 |
| ASERT, 48 h | 4.0 days | 3,255 | 7,114 | 10.2 days | 3,277 |

_Steady state, clocks and intermittent mining: blocks per day over days
31–365 for every rule (mean ± sd; ideal 144, and a steady Poisson rate
alone gives ± 12.0), and for intermittent mining also over the whole
year, launch transient included._

| Rule | steady 1.2 cores | clocks ± 3,600 s | 100 cores 6 h a day, 1 core otherwise | the same, whole year |
|---|---:|---:|---:|---:|
| 2,016-block window | 143.9 ± 12.4 | 143.9 ± 12.4 | 143.9 ± 12.8 | 154.9 ± 122.2 |
| 144-block window | 143.0 ± 13.8 | 142.9 ± 14.4 | 129.7 ± 39.1 | 129.9 ± 42.6 |
| ASERT, 6 h | 144.0 ± 7.1 | 144.0 ± 7.1 | 144.0 ± 7.4 | 144.3 ± 8.8 |
| ASERT, 12 h | 144.0 ± 8.9 | 144.0 ± 8.9 | 144.0 ± 8.9 | 144.7 ± 15.1 |
| ASERT, 24 h | 144.0 ± 10.2 | 144.0 ± 10.3 | 144.0 ± 10.2 | 145.6 ± 26.0 |
| ASERT, 48 h | 144.0 ± 11.1 | 144.0 ± 11.1 | 144.0 ± 11.0 | 147.3 ± 42.9 |

_The floor (the easiest target, in evaluations a block; mainnet's is
256)._

| Rule | floor | 1.2 → 0.01 cores at day 30: stretch starts | launch at 0.01 cores: stretch starts |
|---|---:|---:|---:|
| 2,016-block window | 256, 16 or 1 | never | never |
| ASERT, 12 h | 256 | never | never |
| ASERT, 12 h | 16 | 4.2 days (4.7) | 4.9 days (6.8) |
| ASERT, 12 h | 1 | 4.2 days (4.7) | 4.9 days (6.7) |

_Launch delay (ASERT, 12 h, a steady 1.2 cores)._

| Anchor | mining starts after the genesis timestamp | blocks in the first day (ideal 144) | in the first 30 days (ideal 4,320) |
|---|---|---:|---:|
| block 1 | 0, 1 or 30 days | 144 | 4,319 |
| genesis | 1 day | 266 | 4,463 |
| genesis | 30 days | 4,428 | 8,639 |

What this says:
* **ASERT answers in days what the window rule answers in months or
  years.** After a 99% drop, a 12-hour half-life is back in band in 4.0
  days (95th percentile 4.4) and its first 7-day stretch starts at 4.1;
  the 144-block window takes 93 days, the 2,016-block window more than
  the year. A 90% drop: 2.4 days against 79.
* **The half-life trades speed for stability.** Each doubling of it
  doubles the recovery time and the excess issuance after a large launch
  (817 extra-fast blocks at 12 h, 3,255 at 48 h). At 6 h the expected
  interval keeps leaving the band once few miners remain: every run does
  after its stretch begins, 0.35% of the time, and the stretch itself has
  a long tail (95th percentile 10.7–11.5 days). At 12 h, 17% of runs
  (168 of 1,000) leave the band again, but slightly: a median 0.00% of
  the remaining year outside (95th percentile 0.03%), to about 13.4
  minutes against the band's 13.3. At 24 and 48 h no run leaves it
  within the year, at twice and four times the recovery time. **12 hours
  is the shortest half-life tested whose excursions after recovery stay
  marginal**; 24 hours if no excursion at all is required.
* **No rule shortens the wait for the first block after a drop.** It is
  mined at the old difficulty: about 11 hours (median) after a 99% drop,
  4.7 days after a 99.9% drop, under every rule. ASERT starts adjusting
  only when that block arrives.
* **Steady state is calmer, not noisier.** ASERT's daily block count
  varies less than a constant rate would (± 8.9 at 12 h against ± 12),
  because each block's target pulls the chain back to its schedule; the
  window rules vary more. Hour-scale clock errors change nothing at these
  half-lives. Under daily intermittent mining (counted from day 31, after
  the launch transient), the 2,016-block window settles at ± 12.8, close
  to a steady rate, because each window averages whole days; the
  144-block window, one day long, swings ± 39 and runs 10% slow; ASERT at
  12 h holds ± 8.9. Including the launch transient, the 2,016-block
  window's year is ± 122.
* **The floor must come down as well.** At mainnet's floor of 256
  evaluations, a network of 0.01 cores cannot get below 75-minute blocks
  under any rule. A floor of 16 (the testnet's) recovers it in about 4
  days; going lower to 1 adds nothing for these sizes.
* **Anchor at block 1.** A genesis anchor turns any launch delay into a
  burst of floor-difficulty blocks.

**In consensus** (rules version 8; `Params::retarget`, committed in the
consensus digest): mainnet and the testnet use ASERT with a 12-hour
half-life (`MAINNET_ASERT_HALF_LIFE_SECS`), and mainnet's floor is 16
evaluations a block (`MAINNET_POW_LIMIT_HEADROOM_LOG2` = 8); the testnet
now has mainnet's rule and floor, and regtest keeps the window.
* **The rule, exactly.** Block 1 has the genesis target. Block h ≥ 2, on
  a chain whose block 1 has timestamp t1, has
  `asert::next_target(genesis_target, pow_limit, 1, t1 − 600, h − 1,
  time(h − 1), 600, 43200)` (`Params::asert_target`): the anchor is block
  1, its parent's time taken as one spacing before t1. Every branch is
  measured from its own block 1, so two chains that fork at genesis have
  different anchors.
* **Full validation** (`Chain::expected_target`) looks block 1 up on the
  parent's own branch (`Chain::block1_time`).
* **Header pre-checks** demand each target exactly (the window rule only
  bounded retarget heights), which needs the branch's block 1 before its
  bodies arrive. Header sync carries it with each run: from the stored
  ancestry when a run starts at a stored block (or the run's own first
  header, if that is block 1; `Chain::branch_block1_time`), then with the
  pending run and with each scheduled header, for the pages that extend
  them. Without it a page is treated as an orphan (resolved with a
  locator), never as a bad target.
* **The header gate.** A branch whose timestamps barely advance is far
  ahead of ASERT's schedule, so its targets harden exponentially (2× every
  72 headers at one second apart): a few hundred headers can *claim* more
  work than any real chain, with no PoW behind them. The window rule
  limited that to 4× per period. The pre-check still demands every target
  exactly, and the gate then verifies PoW in batches (one per PoW worker
  thread), stopping at the first that fails: such a peer costs one batch
  of evaluations and a ban, however many headers it sends
  (`tests/header_gate.rs`: 2,000 such headers on the rehearsal network).
  The lower floor makes *valid* low-work branches cheaper to mine, but
  those never claim more work than our chain, so they are buffered and
  dropped at `max_pending_headers`, as before, without PoW evaluations.
* **Tests and independent checks.** The 14,000 Bitcoin Cash vectors and
  70 128-bit vectors (above). On the rehearsal network: every block's
  target recomputed with `src/asert.rs` through fast, slow and steady
  stretches; block 144 at 1 s and 900 s spacing pinned to the values
  `scripts/evidence.py` computes from its own copy of the rule
  (`04165b…`, `1fb19f…`); the simulator's targets equal the chain's at
  every height; branches forking at genesis (different block 1s) synced
  across pending and overtaking header pages without a ban (and refused
  pre-check anchors fail that test); a 900-header mainnet page from
  genesis passing the pre-check exactly, with any target off by one or a
  moved timestamp refused, and a continuation needing the branch's block
  1. `scripts/evidence.py` verifies every block's target in a hosted
  run's evidence, and `scripts/testnet_rehearsal.sh` checks the next
  target at tip 143, and every node's at 145, against it. The consensus
  digests and network IDs in `tests/vectors.rs` change, and
  `scripts/reference_vectors.py` computes the new ones independently.
* **Open.** Strategic miners (timestamps at the edges of the
  median-time-past and two-hour rules, hash-rate hopping) aren't modelled;
  12 hours leaves marginal excursions after recovery in 17% of simulated
  runs (24 hours none, at twice the recovery time). Local tests never
  reach the header-sync path where a page extends a header whose body is
  still downloading (bodies arrive first), so its anchor is covered by
  review and the shared code, not by a failing mutation.

## 5. P2P transport **[built]**

### Corrections to the proposed "ring-free" handshake

* **HQC is not ring-free.** It rests on *quasi-cyclic* syndrome decoding:
  its codes are ideals in F₂[x]/(xⁿ − 1), the code-based counterpart of
  Ring-LWE. It was the hybrid's second component until P2P protocol 6,
  which dropped it: its implementation couldn't be shown to match any
  published HQC (docs/REVIEW.md §3.1), and mainnet's decision record
  (docs/MAINNET.md) chose FrodoKEM alone over an unverified second
  component.
* **The genuinely unstructured KEMs** are FrodoKEM (plain LWE) and
  Classic McEliece. McEliece's binary Goppa codes are a hidden algebraic
  trapdoor, but one that has gone unbroken for decades.

### Design (implemented in `src/net/`)

| Role | Primitive | Public key | Ciphertext / signature |
|---|---|---|---|
| Ephemeral KEM (forward secrecy) | FrodoKEM-976-SHAKE (P2P protocol 6; FrodoKEM ⊕ HQC-192 before) | 15,632 B | 15,792 B |
| Peer identity (mainnet) | SLH-DSA-SHAKE-192s over the handshake transcript | 48 B | 16,224 B per handshake |
| Peer identity (regtest) | SLH-DSA-SHAKE-128f, for fast local tests | 32 B | 17,088 B |
| Record layer | ChaCha20-Poly1305, one key per direction, counter nonces | 32 B keys | +16 B per record |

Notes on the choices:

* **Peer identity is SLH-DSA, as decided.** Authentication therefore rests on
  SHAKE256 alone, the same assumption as consensus. A node ID is the
  `bqp1…` address of its identity key. Peers are given as `NODEID@host:port`
  to pin identities; given only `host:port`, the identity is learned on
  first use.
* **Frodo ciphertext size.** FrodoKEM is the salted (non-ephemeral) variant:
  48 B larger than eFrodoKEM, but safe even if a key were accidentally
  reused.
* **Handshake size.** Dropping HQC saved 4,514 B of public key and 8,978 B
  of ciphertext per handshake.
* **ChaCha20-Poly1305** is a symmetric primitive with no algebraic trapdoor.
  256-bit keys leave 128-bit security against Grover.

**Session secret.** `K = SHAKE256("BQPCOIN/p2p-kem/v2" ‖ lengths ‖ ss ‖ ct ‖ pk)`.
FrodoKEM is IND-CCA on its own (Fujisaki–Okamoto with implicit rejection);
hashing the ciphertext and public key in as well binds the key to this
exchange. (Until protocol 6, `p2p-kem/v1` combined both KEMs' secrets,
ciphertexts and public keys, secure while either held.)

**Handshake** (`src/net/handshake.rs`):

```text
I → R  M1: magic, version, network_id, nonce_i, ephemeral hybrid public key
R → I  M2: nonce_r, hybrid ciphertext                     R: encapsulate (ms)
I → R  M3: AEAD_hs{ id_I, SLH-DSA_I(H(M1‖M2)) }           I: pays for a signature first
R → I  M4: AEAD_hs{ id_R, SLH-DSA_R(H(M1‖M2‖M3)) }        R: verifies (ms), then signs
traffic keys = SHAKE256(K, H(M1‖M2‖M3‖M4)), one per direction
```

Its properties:

* Forward secrecy: the ephemeral KEM keys are dropped after the handshake.
* Mutual authentication over the whole transcript.
* Identities are hidden from passive observers.
* Network separation: the **network ID** is part of M1 and the
  transcript. It is `Params::network_id` = `H(chain ID ‖ consensus
  digest)`, so two nodes with the same network name and genesis but any
  other consensus parameter different (a different claim snapshot root,
  for one) refuse each other during negotiation. Neither can then relay
  the other a block or claim it would reject, and get banned for it.
* Signatures use a P2P-only FIPS 205 context string, so they can never be
  confused with transaction signatures.
* No downgrade: only the network's identity scheme is accepted.
* Self-connections are refused, and a node keeps one link per identity
  ("One link per identity" in §5b says which).

A mainnet handshake takes **~2.7 s**: two sequential SLH-DSA-192s
signatures. That is acceptable for long-lived peer connections.

**Node** (`src/net/node.rs`):

* **Header-first sync.** It runs in rounds:
  1. Ask for headers using a locator.
  2. Pre-check them cheaply.
  3. Verify their PoW in parallel, one header per core, banning at the
     first failure.
  4. Download the blocks in batches of 16, each from one peer at a time.
  5. Ask for headers again until the peer has nothing new.
* **Relay.** New tips are announced as single headers. Transactions are
  announced by ID and fetched on request.
* **Misbehaviour.** These get a 24-hour IP ban:
  * undecodable messages;
  * headers that fail the pre-checks or PoW;
  * invalid blocks;
  * transactions with forged signatures.

  Benign failures are tolerated: clock skew, orphans, double-spend races.
* **Limits:**
  * per-peer send queues bounded in messages and in **bytes**
    (`NodeConfig::send_budget`, 64 MiB). Messages are encoded once and
    shared: a broadcast block, or a pooled transaction served to many
    peers, is one buffer. Gossip that doesn't fit drops the peer. Answers
    to the peer's own requests wait for room instead, for up to
    `send_stall_timeout` (60 s), and then drop it: a peer that asks for
    more than it reads stalls only its own link. A request that repeats
    a block or transaction ID gets it once;
  * a maximum of 32 inbound peers; a newcomer beyond that evicts one by
    peer diversity (§5b), or is refused if every peer is protected;
  * at most 64 inbound handshakes in progress, 8 of them computing our
    signature (see "Handshake slots" below);
  * 10 s for an inbound peer's first message and 30 s for a whole
    handshake, inbound or outbound: totals, which trickled bytes don't
    extend;
  * a 5-minute idle timeout, with pings every 60 s;
  * every length prefix checked before allocating.

**Implementation risks** (your open problem 4):

* **Crate maturity.** FrodoKEM comes from `frodo-kem-rs` 0.10, pure Rust.
  **It has not had an independent audit**, and I have not verified its
  constant-time behaviour. (`hqc-kem` 0.1.0-rc.0 is no longer a
  dependency.) The Fujisaki–Okamoto implicit-rejection
  paths in particular need dudect-style testing before mainnet. **[open]**
* **Known answers** (`tests/known_answers.rs`). FrodoKEM-976-SHAKE
  matches all 100 cases of the FrodoKEM team's KAT. HQC-192, the hybrid's
  other half until P2P protocol 6, couldn't be shown to match any
  published HQC (docs/REVIEW.md §3.1), so it was dropped rather than
  verified (docs/MAINNET.md). **[resolved: protocol 6]**
* **Constant-time behaviour at source level.** FrodoKEM's FO check is
  written to be constant-time: `frodo-kem-rs` uses `subtle`-style
  `ct_eq`. Whether optimised builds
  preserve that is what dudect-style testing of the compiled binary must
  establish. **[open]**
* **This layer can fail without costing coins.** A complete transport break
  costs privacy and eclipse resistance, never funds, because blocks and
  transactions are validated independently of who relayed them.
  Authentication can't provide integrity *after* the handshake if the KEM
  falls. Node identities are signature keys, which give two peers no shared
  secret to mix into the key schedule, so an attacker holding the session
  key could forge records. Per-record signatures would cost about 16 KB
  each. That is why the design relies on consensus validation, not on the
  transport, for safety.

**Handshake admission (protocol v3).** Before authenticating anyone, a
responder spends about 9.4 ms (measured on mainnet parameters): 8 ms for
the hybrid encapsulation, plus 1.4 ms to reject a garbage SLH-DSA-192s
signature. Without a defence, an attacker could make us spend that for
almost nothing. So:
1. On accepting a connection, the responder sends a **challenge** (M0),
   SHAKE256 of a per-node secret and the current 60-second time bucket.
   It is stateless: nothing is stored per connection.
2. The first message (M1) must echo a current challenge from *this*
   responder (this bucket or the previous one), plus a **work puzzle**:
   SHAKE256 over (a commitment to the whole of M1, a nonce) must have
   `p2p_puzzle_bits` leading zero bits. That is 18 on mainnet, about 2^18
   small hashes or ~90 ms for the initiator, ~10× the responder's cost;
   regtest uses 8.
3. The responder checks both before any expensive work, at the cost of one
   hash of the ~20 KB message plus a few small hashes. It then admits the
   message into a **replay record**, which refuses any M1 seen before.

**What the work buys.** Because the puzzle commits to the responder's own
challenge, a solution is spent on one responder: it is useless at any other
node, and at this one after a single use. Precomputing solutions is limited
to the challenge's 60–120 s lifetime. An earlier version had no challenge,
so one solved M1 could be presented once to every node in the network,
spreading its cost across all of them.

**Replay record.** Entries expire 120 s after admission, which is when their
challenge expires anyway. They are kept in admission order, which is also
expiry order, so purging pops only expired entries from the front. A full
record (100,000 live entries) answers `Busy` immediately, without scanning,
and fails closed until entries expire.

**Handshake slots** (`src/net/inbound.rs`). The puzzle prices our CPU
time, but a connection holds a thread and a socket before solving it, and
solving one is cheap enough that a peer can then stall. Neither may lock
honest peers out:
* A full table (64) evicts to make room. The victim is from the most
  crowded network group, and in it the most crowded host (an IPv4 address
  or IPv6 /64); then a peer that hasn't solved the puzzle before one that
  has; then the oldest. So a flood from few places displaces itself. A
  newcomer is refused only if every other slot is a solved puzzle alone in
  its network group.
* The limit of 8 applies only while a responder computes its own
  signature, after the initiator has authenticated. Nobody holds one of
  those permits while we wait for them, and honest peers queue for one.
  A permit is held until the computation ends, even if the peer is evicted
  meanwhile (that doesn't interrupt it), and none is granted past the
  handshake's deadline.
* A handshake becomes a peer only if it still held its slot at the end: one
  evicted at the last moment, its stream closed, must not displace a live
  peer.
* Until a peer has completed its handshake and sent its `Version`, no
  message of its is read past a small limit (128 KiB; `Version` itself, its
  real maximum size).

What remains: an attacker with addresses in many network groups can still
crowd the table, evicting unsolved newcomers before they finish. That needs
more connections in the time an honest peer takes to solve its puzzle (a
round trip and ~90 ms) than there are slots.

*Tests:* `tests/handshake_slots.rs` and the unit tests in
`src/net/inbound.rs`.

The challenge costs half a round trip, and honest nodes don't notice the
~90 ms next to ~3 s of SLH-DSA signing. Clock skew no longer matters,
because only the responder's own clock is used. A v3 initiator talking to a
pre-v3 responder waits for a challenge that never comes and times out
(30 s), with no ban.

### Toolchain note: LLVM miscompilation workaround

With rustc 1.97 on x86-64, an optimised build miscompiled
`PublicKey::verify_with_context`. Shrink-wrapping placed the inline
stack-probe loop *after* a value had been loaded into `r11`, and the probe
loop uses `r11` as its scratch register. The result was a SIGSEGV on a wild
table load, reproducible in release builds only.

`.cargo/config.toml` disables shrink-wrapping
(`-C llvm-args=-enable-shrink-wrap=false`) for the whole build, and CI now
also runs the test suite in release mode. This should be reported upstream
and removed once a fixed toolchain is confirmed.

## 5b. Peer discovery **[built]**

Implemented in `src/net/addrman.rs` (the address book) and
`src/net/node.rs` (gossip and the connection manager).

**Address entries carry node IDs, and every automatic dial pins one.**
* A gossiped `Addr` entry *must* include the `bqp1…` ID of the SLH-DSA
  identity expected there. An entry without one is a protocol violation.
* The connection manager only dials book entries that have an ID, and pins
  it in the handshake.
* An operator-configured pin (`--seed ID@host:port`) overrides any learned
  identity on **every** dial path (book, anchors, seeds and manual
  `connect`). The pin is resolved once, in the common outbound handshake
  path, on the *canonical* endpoint. An IPv4-mapped IPv6 address is the
  same endpoint as its IPv4 form, and is dialled as IPv4.
* A manual dial that requests a different identity than the configured pin
  is refused (`PinConflict`). Conflicting pins for one endpoint, in any
  address form, are a startup configuration error.
* The address book, peer addresses and the ban list all key on canonical
  endpoints, so the mapped form can't dodge a ban or create a duplicate
  entry.
* An entry's ID is set by the first claim and never changed by later
  gossip. Once a handshake proves it, the entry is *verified*. Verification
  is tracked independently of table membership, so it survives an entry
  sitting in the new table.
* **A false first claim is corrected once.** Suppose an attacker gossips an
  honest endpoint with an ID that will never answer there, before the true
  claim arrives. The pinned dial then fails with the identity actually
  presented. If the entry is unverified and has no operator pin, the book
  adopts the observed ID once and refunds the failed attempt, so the next
  dial reaches the honest node. Verified entries (the tried table, and any
  endpoint a handshake has proved) are never re-pointed, and a second
  correction is refused. A poisoned claim can therefore cost one dial to
  one unverified entry, and nothing else.

Gossip can therefore point a node *at* an attacker's address, but cannot
make an honest or operator-pinned endpoint lead to the attacker, or
re-point an address at an identity that will never answer there.

**Gossip.**
* Protocol version 5. Version 2 added the discovery messages, 3 added the
  responder challenge and work puzzle, 4 added the block-relay-only
  flag in `Version`, and 5 added `GetPool` (see "The mempool across
  restarts"). The handshake rejects a version mismatch before any
  message is exchanged, so old and new nodes part ways without decode
  errors, and without bans.
* `Version` carries the sender's listening port. The receiver pairs it with
  the IP address it actually sees, so nodes never self-report their IP.
  Port 0 means "not listening": the receiver records and relays nothing. A
  node announces 0 if it has no listener ("Seeds only", below) and, on a
  public network, if it listens on loopback only (the CLI's default),
  where no peer could reach it.
* Outbound connections send `GetAddr`. It is answered **once per
  connection** with a random sample of about a quarter of the book (at
  most 1,000), so a peer can't enumerate it.
* An inbound peer's listening address is a self-announcement and is relayed
  to two random full-relay peers. `Addr` batches of at most 10 fresh, newly
  learned entries are relayed the same way.
* Each peer has an address **token bucket** (a burst of 1,000, then 0.1 per
  second). Entries beyond it are dropped unprocessed. Flooding addresses is
  not bannable, but it achieves nothing.

**Address book (eclipse resistance).** Modelled on Bitcoin Core's
`addrman`:
* Two tables. **New** holds addresses only heard about (64 buckets × 16).
  **Tried** holds addresses with a verified handshake (32 buckets × 16).
* Bucket placement uses a keyed hash with a secret per-node key, so an
  attacker can't predict where its entries land.
* One *source* network group reaches at most 16 of the 64 new buckets, and
  one *address* group at most 4 tried buckets.
* An occupied slot is only taken over from a "terrible" entry (stale for 30
  days, or failing repeatedly). A test floods 50,000 addresses from one /16
  and checks that no honest entry is evicted.
* **A verified endpoint the book didn't know** (from a seed or a manual
  connection) goes straight to the tried table if its tried slot is free,
  even when its new-table slot is taken.
* **Tried-slot collisions keep a healthy incumbent.** The newly verified
  address stays, still verified, in the new table. Only a terrible
  incumbent is replaced, and nothing healthy is ever dropped to make room.
* **Source groups are persisted**, along with the secret key, so every
  entry reloads into exactly the slot it held. A restart cannot move an
  entry outside its source's bucket share, or create collisions.
* Timestamps are validated before use: no more than 10 minutes in the
  future, and within the 30-day horizon. All timestamp arithmetic
  saturates, so a hostile value cannot overflow while the book's lock is
  held.
* Network groups are IPv4 /16 and IPv6 /32. Non-routable addresses are
  rejected on public networks; regtest accepts them for local testing.

**Connection manager.** Every 200 ms it tops up to `target_outbound`
(default 8) full-relay and `target_block_relay` (default 2)
block-relay-only outbound connections, with at most 2 dials in flight.
Sources, in order:
1. Anchors: the outbound peers at last shutdown, used once, filling
   block-relay-only slots first.
2. The address book: tried or new with equal probability, skipping retry
   backoff (doubling from 60 s).
3. Seed endpoints, with at least 60 s between dial attempts to the same
   endpoint, and only as a fallback: a node that starts knowing peers
   (anchors or address-book entries) leaves them alone for
   `NodeConfig::seed_fallback_delay` (30 s), so a restart doesn't lean on
   them; a node that starts knowing none (a new data directory) uses them
   at once.

**Seeds** (`src/net/seeds.rs`). Each network's default list is
`Params::default_seeds`, P2P-only (not in the consensus digest, so it can
change without forking anything). Every entry is identity-pinned,
`NODEID@HOST:PORT`, the same form as `--seed`; a unit test checks each
network's entries parse and carry an identity. An IP literal (IPv6 in
brackets, stored bare) is pinned at start. A **name** is resolved by the
node only when it needs seeds and a named one isn't connected, in the
background, and again for as long as that lasts: DNS that is down at start,
or addresses that change, don't leave a node isolated until a restart.
Each name is looked up on its own, and at most 16 lookups run at once. So in
a list of up to 16 names a slow one holds up no other, except where two names
have the same address: the first of them keeps it until its own next lookup
is over. In a longer list, names that find all 16 places taken wait until a
lookup ends. Those that have waited longest go first.
An answer is good for `NodeConfig::seed_retry` (60 s) from the end of its own
lookup. That is also the soonest a name is looked up again; one that has to
wait for a place is looked up later. An older answer isn't dialled until the
name has been looked up again: a seed that was connected for days may have
moved, and dialling its old address would show the node's own to whoever has
it now.
A name that can't be looked up (DNS is down) keeps the addresses it had,
as the seed is most likely still there, except on a seeds-only node
(below). "No such name" is an answer, and leaves it none.
**Every address** a name resolves to (several, or IPv6 and
IPv4) is a candidate pinned to the seed's identity, each with its own
retry, so a dead first answer doesn't block a live second one. One seed is
dialled through one address at a time; one named without its identity
counts as connected if any of its addresses is. The identity pins that the
answers imply are rebuilt each time a name has been looked up, so a pin
leaves with the answer that produced it: when DNS moves one seed off an
endpoint and another onto it, the new one's identity is accepted there.
Configured pins (`--seed` IP literals) last for the life of the
configuration and win over DNS-derived ones; a name resolving to an endpoint
pinned to another node has that answer skipped.

Which list the node uses (`seeds::choose`, unit-tested with a non-empty
default list):
* no `--seed`: the network's defaults;
* any `--seed`: those only, replacing the defaults;
* `--no-default-seeds`: none (with `--connect` and `--max-outbound 0`, a
  private network that dials nothing else).

The node prints which it chose (`seeds  N default`, `N given`, or none).
**Regtest's list is empty**, so tests and local networks never dial out
on their own. **Mainnet's is empty until launch nodes exist**; adding one
is a parameters change: the launch node's `node id`, `@`, and a stable
DNS name or IP with the port.

There are **no DNS seeds**: a DNS answer carries addresses, not
identities, so it could hand a new node only unpinned peers. A pinned
entry's name can be re-pointed by whoever controls DNS, but the
handshake then fails rather than connecting to someone else.

It keeps **at most one outbound connection per network group** and never
dials an address or identity it is already connected to, or itself.

**One link per identity.** A node that finds it has dialled a peer it is
already linked to drops the new link itself, before sending its `Version`.
So when a `Version` arrives on an inbound link from an identity the node
already lists, that peer has lost the listed link (a power cut, a change of
network) and the close never got through. The node closes that link and
admits the new one as it would any other. If the old link was inbound, that
leaves its slot free, and nobody is evicted. If the node had dialled it, the
new one needs an inbound slot of its own. When all are taken, it evicts a
peer as any newcomer does ("Inbound eviction" below), or is refused if all
are protected.

Versions up to 0.1.0-rc.1 refuse the new link instead, until the old one
times out: up to 5 minutes, in which a peer that knows no others is alone.

The exception is two nodes that dial each other at once, since each has
registered its own link by then: while a link the node dialled is younger
than the handshake timeout, an inbound one from that peer is refused. An
identity belongs to one node at a time: two that run with the same one keep
taking each other's place.

The operator's `--max-outbound N` (default 10) caps all of these
persistent connections together: up to 2 of the N are block-relay-only,
never more than half (and none on a seeds-only node, below), and the rest
are full-relay. With `--max-outbound 0`
the node makes no automatic connections at all, feelers included; manual
`--connect` still works.

**Seeds only** (`--seeds-only`, `NodeConfig::seeds_only`). The IP address
of a node that accepts connections is public: its peers record it and pass
it on. This option is for a node that should stay out of that, such as one
that only mines. The node
* doesn't listen, so it announces port 0;
* dials only its seeds (`--seed`, or the network's defaults) and any
  `--connect` peer. It never dials an address it learned, so it uses no
  anchors, address book or feelers: whoever it dials sees its address;
* dials a seed given by name only on a fresh DNS answer, for `seed_retry`
  (60 s) after that name's lookup. While DNS is down it dials none of them: a
  seed that has moved may have left its old address to somebody else, who
  would see the node's;
* uses its seeds at once, without the fallback delay, and keeps a link to
  each of them (up to `--max-outbound`), even two in one network group. The
  one-per-group rule guards against addresses an attacker gossips, and here
  every address is the operator's choice;
* makes all its links full-relay: it has no other peers to carry the
  transactions that a block-relay-only link doesn't.

Otherwise it is an ordinary peer, relaying blocks, transactions and other
nodes' addresses, and its peers need not know of the option.

Three limits. The seeds still see the address, and which blocks and
transactions come from it first, and a dishonest one could publish either;
only a VPN or the like hides the address from them too. The node depends on
them alone: if they are all down it has no peers, and if they collude they
decide what it sees. It should have several. And with seeds given by name it
depends on DNS. While that is down the links it has stay up, but one that
drops is not replaced. If DNS gives an address that is somebody else's,
because a cache is out of date or the name has changed hands, they see the
node's (see "Moving a seed" in docs/OPERATING.md). A seed given by address
needs no DNS, but then nothing tells the node that it has moved.

The CLI refuses the option without a seed, and with `--listen` or
`--max-outbound 0`.

**Block-relay-only connections.** The dialler sets a flag in its `Version`
message, and both ends then treat the link as carrying headers and blocks
only:
* no `GetAddr`, `Addr` or transaction messages are sent over it, and any
  received are ignored;
* the peer's listening address is not recorded or relayed.

`Version` must be the first message on every link, and only the first
counts. The link's type belongs to whoever opened it:
* **Inbound:** the node doesn't register an inbound peer until its
  `Version` has arrived (within the handshake timeout, while it still
  holds a handshake slot). The relay mode is therefore known before any
  gossip could reach the peer.
* **Outbound:** the type is the slot we dialled. A responder that sets the
  flag can't turn our full-relay slot into a block-relay one, which would
  make us dial another full-relay peer. Its preference is honoured only
  as "send me no gossip". Gossip on a full-relay outbound link starts
  only once the responder's `Version` has arrived without the flag, so
  nothing is sent while its preference is still unknown.

An attacker watching address and transaction propagation therefore can't
discover these links, so it can't target them for eclipse. They also
can't be used to fill our book with poisoned addresses. Anchors use these
slots first, so a restarted node gets its hidden block-relay links back
from peers it already trusted.

In a small network those peers may be all that a restarted node can reach,
and none of its own payments would leave it over such links. So a node that
has had no outbound full-relay link for `NodeConfig::relay_wait` (30 s)
trades one block-relay-only link for a full-relay one: it closes it, dials
the same peer again and, if that peer takes transactions, announces its
pending ones there. Its other block-relay-only links stay as they are.
Inbound links don't count, since anyone can open one and pass nothing on.

If a full-relay dial is in progress when the time is up, the node waits for
its outcome, which takes 40 s at most, and starts no other meanwhile. If the
dial succeeds, nothing is traded. If it fails, the trade follows at once.
Dials and trades share one count of the links, so a trade doesn't take the
node over its limit (`--max-outbound`).

A node that starts knowing peers holds its seeds back for 30 s as well
(`NodeConfig::seed_fallback_delay`), so by default a trade and the first
dial to a seed come due together. The trade then goes first: a payment may
be waiting, and dialling a seed that is down could put it off for another
40 s. So an anchor can lose its hidden link although a seed would have
answered. The seed is dialled next, into a slot that is still free. With
`--max-outbound 2` that is the one for blocks only.

While any outbound full-relay link is up nothing is traded, so holding all
of those doesn't make a node give a hidden one away. That holds even if the
peer has asked for no gossip and the payments can't leave: `getinfo` then
says so, since its `relay_peers` counts only the outbound peers that take
transactions. Whether such a peer passes them on, no node can tell.

**Feelers.** Every 2 minutes the node makes one short-lived connection to a
random new-table entry. A successful handshake verifies the entry and
promotes it to the tried table, and the link is then closed. The tried
table therefore fills with addresses tested by us, not just ones heard
about. Feelers don't count against the outbound targets or network-group
limits.

**Inbound eviction.** When all 32 inbound slots are full, a newcomer that
passes the handshake and sends its `Version` doesn't get turned away.
Instead one inbound peer is picked for eviction, in the manner of Bitcoin
Core. A feeler hangs up after the handshake and never sends a `Version`,
so it can never cost a node an established peer. Protected from eviction,
in order:
1. the longest-connected peer in each of up to 4 network groups, picked by
   a keyed hash an attacker can't predict;
2. the 4 peers that most recently gave us a new block;
3. the 4 peers that most recently gave us an accepted transaction;
4. the longest-connected half of those remaining.

Among the rest, the youngest peer in the most crowded network group is
evicted. If nobody is left unprotected, the newcomer is refused. An
attacker who floods inbound connections from a few network groups can
therefore only displace its own peers, never the diverse, long-lived or
useful ones.

**Persistence** (in `--datadir`):
* `peers.dat` (format v2) holds the book, including its secret key and each
  entry's source group and verification flag, so bucketing is identical
  after a restart. It is saved every 10 minutes and at shutdown.
* `anchors.dat` holds the outbound peers at shutdown, block-relay-only
  peers first. A restarted node reconnects to peers it trusted before,
  instead of to whatever it hears first.

Both are written atomically (a temporary file, then a rename).

**Not yet:**
* Tor and I2P addresses;
* mainnet seed entries: the plumbing exists, but the list stays empty
  until launch nodes exist. (DNS seeds are left out on purpose; see
  "Seeds" above.)

## 5a. Persistent storage **[built]**

Implemented in `src/store.rs` (the `Store` trait, with `MemStore` and the
redb-backed `DiskStore`). `Chain` records what changed and commits it.

**Memory model.** In memory: the block index (headers, height, cumulative
work and validation status of every stored block), the active chain, a
bounded cache of unspent outputs, the wallet index (the outputs of the
addresses a wallet watches), the one-time nullifiers and the verification
caches. On disk: block bodies, undo data, and the UTXO set with an index
of it by address. Memory no longer grows with the UTXO set.

**The UTXO set on disk** (database format 5). Before, the whole set was
loaded into memory at start-up and kept there: about 340 MiB at a million
UTXOs, growing about 1 GiB a year at the mixed workload below. Now it
stays in the store:
* **Reads** go through the uncommitted changes of the block being
  processed, then the outputs read to validate it, then a cache of
  committed outputs, then the store (`Chain::try_utxo`).
* **The cache** holds outputs recent blocks created (the likeliest to be
  spent soon), at most its budget of them from any one commit
  (`CacheCaps::utxos`, default a million outputs, about 190 MiB at 201
  bytes each, measured; `node --utxo-cache MIB`; 0 for none). After each
  commit it is trimmed to three quarters of its budget, dropping arbitrary
  entries, and when its table has grown well past the budget (the budget
  lowered, say) the table itself is rebuilt smaller: dropping entries alone
  keeps their memory.
* **Validation reads first, and apart.** A transaction's inputs are read
  before its checks run (`prefetch`), into a table of their own that is
  emptied, and its memory returned, once the block or transaction is
  checked, passed or refused: checking transactions never grows the cache.
  A store that fails to read is a storage error, never a missing input:
  that would mark a valid block invalid, for good. While connecting a
  block it stops the chain, as a failed write does; while checking a loose
  transaction it is only reported (nothing in memory moved ahead of the
  store), and the chain goes on. The table of uncommitted changes also
  gives its memory back after a large commit (a wide block, a reorg's
  several).
* **No answer from a failed read.** Every read of the set returns the
  store's error rather than a partial answer: a wallet's balance and coins
  (`Chain::utxos_for`), discovery (`Chain::discovery_view`; a restore that
  can't read installs nothing), and the pool's reconciliation at a new tip
  (`Mempool::sync_with_chain` judges every transaction before removing
  any, so a failed read removes nothing).
* **No block from an unreconciled pool.** A pool whose reconciliation
  failed may still hold transactions the chain has confirmed or spent, so
  the node marks it unreconciled (`State::unreconciled`) and tries again
  before every block template and at every tip; until it succeeds, a
  miner's template holds the coinbase alone (`State::template_snapshot`),
  never a block the chain would refuse. A template's fees are the ones the pool
  validated at admission, so building it reads nothing that could fail and
  leave a fee out of the reward. Transactions a reorganisation took off
  the chain are kept until the pool reconciles, and so is one whose inputs
  can't be read when it goes back in; deferred transactions are kept too.
  What is kept is bounded: each transaction once, oldest first, within the
  chain's reorg recovery budget across every reorganisation meanwhile.
* **No start from a replay that couldn't read.** The saved pool is
  replayed through admission at start; a storage error during that replay
  isn't a verdict on a transaction (`LoadError::Storage`): the node doesn't
  start, so the file is never overwritten by the partial pool.
* **A failed commit stops every read.** When a commit fails, memory may be
  ahead of the store (block 4's tip and count, block 3's set). From then
  on, until a restart, every read of the set fails, so nothing can pair
  one block's tip with another's digest, balance or output.
* **Writes** are unchanged: each block's changes, with the address each
  output pays, are committed in its one transaction.
* **The table is in outpoint order:** an outpoint's key is its txid and
  then its index big-endian, so the store's order is the digest's. The
  UTXO digest streams the rows into the sponge as they are read, through
  a stack buffer, and never holds the set or its encoding. Tests pin it to
  the buffered version (`Chain::utxo_digest_reference`).
* **An address index:** a second table keyed by each output's address
  fingerprint (its first 8 bytes) and outpoint, written in the same
  transaction. It answers "what does this address hold" with a range read
  (`Chain::is_funded`, `Chain::watch`, and `Chain::utxos_for` for an
  address not watched), never a pass over the set. Anyone can pay any
  address, so an attacker can make one sharing a wallet address's
  fingerprint: every answer compares whole addresses
  (`tests/wallet_index.rs`).
* **Restart reads no outputs:** it loads the block index, the active
  chain, the nullifiers and the set's row count.
* **The database's own page cache** (redb, 1 GiB by default) is the other
  bounded term in memory.

Databases of earlier formats are refused, with what to do (move
`chain.redb` aside and resync; OPERATING.md, "Consensus upgrades").

**At scale.** Measured by `tests/scale.rs` (ignored; release build;
coinbases of 100,000 outputs, each to its own address, on this
development container), with the default cache budget. Memory comes from
a counting allocator that passes every call, `realloc` included,
straight to the system allocator; "peak" is the most allocated at once on
top of what was live before. Times are from a run with the counting
switched off (`BQPCOIN_SCALE_NO_COUNT`).

| | 100,000 UTXOs | 1,000,000 UTXOs | 10,000,000 UTXOs |
|---|---:|---:|---:|
| Building it | 0.52–0.62 s | 8.5–9.7 s | 194–205 s |
| Most allocated while building | +153 MiB | +1,018 MiB | +1,478 MiB |
| Database on disk (balanced / full compaction) | 64 MiB (56 / 48) | 1,028 MiB (504 / 408) | 6,156 MiB (5,008 / 4,033) |
| Restart (`Chain::open`) | 0.4–0.6 ms | 0.7–1.2 ms | 1.2 ms |
| Held by the open chain right after it | 0.1 MiB | 0.1 MiB | 0.5 MiB |
| Live heap, store open / closed, after all of this | 39 / 0.7 MiB | 243 / 0.7 MiB | 1,043 / 0.7 MiB |
| 10,000 cold reads (from the store) | 2.1–2.6 µs each | 4.4–4.5 µs | 4.5–4.6 µs |
| `utxo_digest` (streaming) | 39–55 ms | 0.41 s | 5.4–5.7 s |
| One new block on top | 4.5–5.7 ms | 6.2–6.9 ms | 7.7 ms |

The database is measured as built, before anything else is added. Last,
on the chain reopened at a small budget (`--utxo-cache 1`, 5,242
outputs): no block (a control), a block of one output, and one of
100,000, each built after the first heap sample and consumed by the
chain. Live heap differences, signed:

| | No block | 1-output block | 100,000-output block |
|---|---:|---:|---:|
| Store open, over the block (100k / 1M UTXOs before it) | 0 / 0 | +0.06 / +16 MiB | +65 / +189 MiB |
| Then a budget of 0 | 0 | 0 | −1.2 MiB |
| Store closed, against before opening | 0.00 / +0.01 MiB | +0.01 / +0.01 MiB | 0.00 / +0.01 MiB |
| UTXO table slots (budget 1 MiB / 0) | 0 / 0 | 6 / 6 | 7,168 / 0 |

With the store closed, the wide block leaves the heap where the control
does: the chain keeps nothing of it (its cache, validation reads and
uncommitted changes). What the open store holds over it is the
database's page cache, which redb bounds at 1 GiB.

Before (format 4, at a million UTXOs): 514 MiB of database, 565 MiB held
right after a 0.85–0.88 s restart, 340 MiB left once the store closed
(the set itself), and a 10 s restart at ten million.

What it costs:
* **Building wide blocks is slower, because of the address index.** Its
  keys arrive in random order, and redb copies each page it changes, so
  100,000 outputs to random addresses touch about as many pages. The same
  10-million build without the index's writes (an experiment, not a
  setting) took 58 s and 3,824 MiB, against 194–205 s and 6,156 MiB. That
  is about 19 µs an output at ten million in this worst case, so a full
  block of outputs to distinct addresses would take seconds to connect.
  At the mixed workload below, submission is unchanged.
* **The file holds free pages** after large writes: about half, at these
  sizes (the compacted figures). Later writes reuse them; nothing compacts
  automatically.
* **Cold reads:** an output no one has read lately costs one read of the
  store, 2–5 µs.
* **Full passes read the disk.** `gettxoutsetinfo` holds the chain lock
  while it streams the digest, 5.7 s at ten million UTXOs, so blocks wait
  that long. It is never called on a node's own schedule, only on request.
  `funded_addresses` (measurements only) took 9.2–9.7 s and 1.5 GiB there.

**A mixed history.** `tests/scale_mixed.rs`'s `mixed_history_at_scale`
(ignored; release build; its own test binary, so its allocation counts
are its own) builds a chain of real, signed payments instead of wide
coinbases. Each block has a coinbase, two fan-outs (one input to 40
outputs, each also paying a wallet and one of its policy addresses) and a
consolidation (three inputs to one). That is 86 outputs created and 5
spent, so the set grows by 81 a block; undo data accumulates and the
block index grows. Fan-outs spend only coins of at least 0.01 BQP, and
smaller ones are consolidated. The benchmark's network is regtest with
the subsidy halving as rarely as mainnet's, so every coinbase is a full
50 BQP. Two fast tests run the same coin plan for 100,000 blocks without
signing: on that network, checking every block's growth and that value is
conserved; and on plain regtest, whose subsidy runs out, checking no
fan-out ever splits a coin too small. The chain is closed and reopened at each checkpoint, and
the run ends with a three-block reorg that disconnects blocks of
payments, their undo read back from disk, checked against the workload:
their outputs gone, their inputs back, the rival coinbases in.

Measured with the UTXO set in memory (format 4):

| Blocks | UTXOs | Database | Encoded blocks | Held (open) | Left after close | Restart | Digest | Wallet balances | Policy coins | Node per block |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 500 | 40,302 | 98 MiB | 44 MiB | 19.8 MiB | 9.9 MiB | 24 ms | 22 ms | 3.0 ms | 2.5 ms | 9.5 ms |
| 1,000 | 80,802 | 196 MiB | 88 MiB | 39.7 MiB | 19.7 MiB | 46 ms | 47 ms | 6.2 ms | 6.8 ms | 9.6 ms |
| 2,000 | 161,802 | 392 MiB | 176 MiB | 79.5 MiB | 39.4 MiB | 105 ms | 95 ms | 10.6 ms | 12.5 ms | 10.0 ms |
| 4,000 | 323,802 | 784 MiB | 352 MiB | 158.7 MiB | 78.9 MiB | 231 ms | 204 ms | 24.7 ms | 26.1 ms | 9.6 ms |

And with it on disk (format 5; a run without allocation counting, so no
memory columns; the wallet columns read the store's address index, as
the benchmark doesn't watch):

| Blocks | UTXOs | Database | Restart | Digest | Wallet balances | Policy coins | Node per block |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 500 | 40,302 | 129 MiB | 0.8 ms | 21 ms | 2.9 ms | 1.2 ms | 9.1 ms |
| 1,000 | 80,802 | 259 MiB | 1.2 ms | 42 ms | 6.5 ms | 2.9 ms | 8.6 ms |
| 2,000 | 161,802 | 517 MiB | 2.1 ms | 83 ms | 14.4 ms | 7.0 ms | 9.0 ms |

"Node per block" is `submit_block` alone; the benchmark's own building
and signing (about 112–134 ms a block) is timed apart. The reorg (nine
payments disconnected, fifteen inputs restored) took 3.1 ms in memory and
4.3 ms on disk. Submission stays at 8.6–10.0 ms a block through these
heights; that is the measured range, not a constant cost, since choosing
the best chain scans the block index and so grows with history. What
this says about storage:
* **Disk is the growing term.** With the set on disk the database grows
  about 265 KiB a block at this workload (the address index adds about a
  third), 13.3 GiB a year (52,560 blocks). Encoded blocks are a third of
  the file, about 90 KiB a block or 4.5 GiB a year. That is the payload
  ratio, not a pruning saving: what pruning block bodies would free
  depends on how the database lays out and compacts pages, and needs a
  prune-and-compact measurement. With every block a full 16 MiB, the
  blocks alone would be about 821 GiB a year.
* **Memory is bounded.** The UTXO cache (its budget), the database's page
  cache (1 GiB by default) and the block index (about 100 bytes a block)
  are what the chain holds; the set itself, about 255 bytes a UTXO in
  memory before, no longer is. The process still needs headroom for the
  mempool, peers and verification.
* **Pruning is what's left.** Block bodies and undo data are kept for
  ever; how much pruning them saves is open until it is measured.

**The wallet index.** A wallet's queries (`getbalance`,
`getwalletinfo`, `listunspent`, `listpolicycoins`, coin selection for
`send` and `sweeppolicy`) used to filter every UTXO under the chain lock.
Now:
* **The wallet index** (in memory): each *watched* address with its
  unspent outputs, kept in step with every change (block, payment, reorg
  undo). `Chain::utxos_for` answers watched addresses from it, in time
  following their outputs. Its size follows the watched outputs: about
  300 bytes each (it holds them by value, since the set is on disk), on
  top of the cache's budget.
* **The store's address index** answers everything else exactly:
  `Chain::is_funded`, `Chain::watch`, and `Chain::utxos_for` for an
  address not watched (counted by `Chain::unwatched_queries`), each a
  range read, never a pass over the set. (Before the set moved to disk,
  this was a count of outputs per fingerprint held in memory, about 34
  bytes per funded address, and an unwatched query passed over the set.)

A node keeps its wallet's addresses watched. Each RPC method that uses
the wallet takes it through one guard that first watches the addresses
the wallet has gained since the last time (`Wallet::watch_since`: its keys
and tracked policies, in the order gained), then reads with that same
guard, so no address can be added between the two. Each new address costs
one lookup and one read of the address index, so registering addresses
as they come is linear (`Chain::watch_lookups` counts them). Methods that
don't use the wallet (`getblockcount`, `setmining`, `stop`, ...) never
wait for it, even while it signs. The wallet index lives in memory only:
after a restart the node watches again.

Discovery (`restorewallet`, `rescanwallet`) used to copy every funded
address first (1 GiB and 3 s at ten million) and decide each gap against
that one copy. It now derives keys with no chain access and asks the
chain, under one lock per answer, which addresses hold outputs
(`is_funded`), naming the tip of its last answer
(`Wallet::discover_coherent`):
* **While the tip stays put,** the chain answers for just the keys derived
  since, so on a still chain each key is asked about once: keys 19, 39,
  ..., 1,999 funded is 100 rounds and 2,020 addresses checked, not about
  102,000.
* **When the tip has moved,** it is asked again about every derived key,
  and the scan starts over on that answer.
* **Each answer is applied to the whole contiguous run of keys the wallet
  already has,** not only up to the gap an older answer left, so a funded
  key derived earlier moves the issuance cursor and the lookahead past it:
  the next address is never one the chain shows funded.

It stops once an answer changes nothing, so the gap it stops at holds
against a single state of the chain even if blocks arrive meanwhile.
Deciding key by key against a changing chain could see a key empty before
a block and another empty after it, and stop short of a key funded
throughout. Funds that arrive after it has finished are for a rescan. A
key taken as used by an older answer only keeps the issuance cursor past
it.

Measured by `tests/scale_wallet.rs` (ignored; release build; its own test
binary): wide coinbases to distinct addresses, one output in 1,000 to one
of the wallet's 20 receiving addresses and one in 2,000 to its policy,
with the UTXO set on disk. Times are from a run without allocation
counting; memory from one with.

| | 100,000 UTXOs | 1,000,000 UTXOs | 10,000,000 UTXOs |
|---|---:|---:|---:|
| The wallet's outputs | 150 | 1,500 | 15,000 |
| Wallet balances, from the store's index / the wallet index | 0.20–0.32 ms / 14–17 µs | 3.2–3.4 ms / 0.11 ms | 48 ms / 1.6 ms |
| Spendable coins, store / wallet index | 90–115 µs / 4–5 µs | 1.9–2.0 ms / 0.13 ms | 35–36 ms / 2.3 ms |
| Policy coins, store / wallet index | 45–49 µs / 10–12 µs | 1.0–1.1 ms / 0.13–0.26 ms | 15–16 ms / 2.0 ms |
| Watching the wallet's 22 addresses | 0.13 ms | 2.1–2.2 ms | 46 ms |
| The wallet index's memory | 0.04 MiB | 0.35 MiB | 4.3 MiB |
| Watching 20 addresses no one paid | 44–52 µs | 66–73 µs | 99–116 µs |
| Discovery: 1,000 `is_funded` lookups | 2.9–3.3 ms | 5.0 ms | 8.4–8.8 ms |
| Discovery: snapshot of every funded address (before #39) | 29–32 ms | 0.53 s, +195 MiB | 9.6 s, +1,560 MiB |
| A block of 2,000 outputs, all the wallet's / reorg taking it off | 13–14 ms / 6.4–7.3 ms | 16–17 ms / 11 ms | 18–20 ms / 19–71 ms |
| Restart, then watching the wallet | 1.2 ms | 9.5 ms | 0.10–0.12 s |

With the set in memory (#39), restart and watching took 10–12 s at ten
million UTXOs, and the wallet index answered balances in 7–9 ms (it held
outpoints, and read each output from the set). The block's 2,000
outputs all pay the wallet, which the benchmark asserts exactly; it
checks that the wallet index gives exactly what a pass gives after the
block, after the reorg, and after a restart.

Tests: `tests/wallet_index.rs` checks the wallet index and the store's
address index against a pass through payments, an output spent in its
own block, a reorg and a restart, and tells apart an address built to
share another's fingerprint; that discovery finds a key funded
throughout however the chain changes between its answers, never issues a
funded key it has already derived, and asks about each key once on a
still chain. `tests/rpc.rs` checks that no wallet method over RPC misses
the wallet index (including a wallet loaded from its file at start and a
rescan) and that issuing addresses one at a time looks each up once;
`tests/signing_lock.rs` checks that `getblockcount` answers while `send`
is signing.

**One atomic commit per block.** `submit_block` tracks every index entry,
UTXO, undo record and active-chain height it changes. At the end it writes
their *final* values in a single redb write transaction, which is fsynced
before returning. Consequences:

* A crash leaves the database at the last fully processed block. It is
  never half-way through a block, and never in the middle of a reorg.
* A reorg that fails part-way and rolls back writes nothing spurious,
  because only final values are written.
* A restart loads the snapshot **without re-validating**: no PoW or
  SLH-DSA work. Loading checks that the database belongs to this network
  and format version, that the active chain starts at this network's
  genesis, is linked, and agrees with the block index.

**Failure policy.** If a read or commit ever fails, memory may be ahead of
disk. The chain then refuses all further work (`ChainError::Storage`) and
does not commit. A restart recovers the last committed state, which a
failure-injection test exercises. The node logs the failure as fatal and
does not blame the peer that sent the block.

**Tables.** `meta`, `blocks`, `index`, `active` (height → hash),
`utxos` (outpoint → entry), `undo` and `nullifiers` (claimed snapshot
entries and used one-time leaves). The database file is locked to one
opener at a time.

* **`meta`** holds the chain ID, the format version (currently 4), and a
  versioned digest of **every consensus parameter**
  (`Params::consensus_digest`). Reopening refuses any database created
  under different rules, even with the same network name and genesis.
  P2P-only settings are excluded from the digest.
* **The metadata is written in the same transaction as the genesis block.**
  A crash during creation leaves either nothing or a complete database.

**Undo records** are an ordered log of individual UTXO changes (`Created` /
`Spent`) and are reverted newest-first. An output created and spent within
the same block therefore nets out exactly. An earlier draft stored "spent"
and "created" as two separate lists, and it resurrected such outputs when a
block was disconnected or failed validation.

**Node data directory** (`--datadir`):

* `chain.redb` holds the chain database.
* `identity.key` holds the 64-byte node identity seed, created on first
  start with mode 0600, so a node's ID is stable across restarts.

**Not persisted (yet).** The ban list, and the (bounded) signature, claim
and PoW verification caches.

**Ledger digest.** `Chain::utxo_digest()` is SHAKE256 over the sorted UTXO
set. Tests use it to check that a restarted chain, and a disk-backed chain
against an in-memory one, agree exactly. It is also the natural starting
point for a future UTXO commitment.

### Relay fees **[built]**

A node takes into its pool, passes on and mines only transactions that pay
for the room they use: at least `NodeConfig::min_relay_rate`
(`node --min-relay-rate N`), in base units per 1,000 virtual bytes. The
default is 250 on the public networks, the private trial's rate, to be
settled again before the testnet is announced (docs/ROADMAP.md), and 0 on
regtest. This is each node's own policy. It is in no consensus parameter
and no chain ID, a block may hold transactions that pay nothing, and nodes
that ask for different rates agree on every block.

**Virtual bytes.** A block runs out of bytes or of signatures (§3, "The
signature budget"), so a transaction is priced by whichever it uses the
larger share of (`mempool::virtual_bytes`, `mempool::minimum_fee`):

    virtual bytes = max(bytes, ceil(signatures * B / S))
    minimum fee   = ceil(rate * virtual bytes / 1,000)

B is the template budget (16,773,120 bytes) and S the signature budget
(2,048), so each signature counts as at least 8,190 bytes. The whole
transaction is priced once, change included. With two outputs, at 250:

| Signatures | Bytes | Virtual bytes | Minimum fee |
|---|---|---|---|
| One one-time | 1,224 | 8,190 | 2,048 |
| Two one-time | 2,294 | 16,380 | 4,095 |
| One one-time, one fallback | 17,618 | 17,618 | 4,405 |
| Two fallbacks | 32,942 | 32,942 | 8,236 |

A 192s payment with one input (16.5 KB) comes to about 4,125 base units
and a 256s one (30 KB) to about 7,500. The wallet's 10,000 covers all of
these. Every transaction but a claim has a signature (a policy's clause
needs one), so only claims pay for their bytes alone.

**Where it is checked.** On admission, once the inputs are found and the
amounts add up, and before any signature or claim proof is verified. A
refusal therefore costs little: 0.02 ms for one one-time input and 7 ms
for 2,048 of them, against 1.4 ms and 1.5 s to verify them
**[measured]** (`tests/scale_relay.rs`). Whatever enters the pool passes
this check, so nothing below the rate is passed on: a payment from a peer
or the RPC, the saved pool at start, a deferred transaction once it is
due, and what a reorganisation took off the chain. The peer that sent it
isn't penalised, as its own node may ask for less.

A refusal isn't remembered, so the same payment is downloaded again from
each peer that announces it. A record by txid could shut out the same
payment with a smaller witness, because a txid doesn't cover the witness.

**Eviction** goes by the same rate, fee per virtual byte (below).

### The mempool across restarts **[built]**

The pool (`src/mempool.rs`) holds at most a **byte budget** of serialized
transactions (300 MiB by default, `NodeConfig::mempool_max_bytes`),
counted in real bytes. When full, a new transaction gets in only by paying
more per virtual byte than every entry it evicts: those that pay least,
and of equal ones the lowest txid first (`MempoolError::Full` otherwise,
or when it alone is larger than the budget). Before, the pool had no
bound. A transaction larger than a block template is refused outright
(`MempoolError::TooLargeForBlock`), as above.

A node with a data directory keeps its pool in `<datadir>/mempool.dat`:

* **Format:** the magic `BQPMEM1` and a version byte, the chain ID (which
  commits to the network and genesis), a count, the transactions with
  their witnesses, and a tagged checksum. Transactions are in arrival
  order. Every pooled transaction spends confirmed outputs only (no
  unconfirmed chains), so any order loads; arrival order would also put a
  parent before its child.
* **Saving:** at shutdown and every ten minutes, written atomically (a
  temporary file, flushed, renamed over) and owner-only. The pool is
  copied under the state lock and encoded, hashed and written without it,
  so block processing and admission never wait on the disk; writers are
  serialized, so snapshots reach the file in the order taken.
* **Loading:** at start, **every transaction is checked again as if new**,
  through the pool's own admission path: one spent, confirmed or
  double-spent while the node was down, an LMS leaf or a snapshot entry
  recorded on chain meanwhile, a timelock a reorg undid, or a transaction
  the budget no longer fits is skipped and counted (`LoadReport`). The
  whole file is refused, with nothing added and the start going on, if it
  is larger than the budget allows (not even read), not a mempool file of
  this version, saved for another chain, truncated or damaged. It is read
  through one handle and a limit (the size checked is the size read), its
  framing checked before anything is allocated per entry, and every
  transaction decoded (and dropped) before any is added; the admission
  pass then decodes them again one at a time from the same bytes, so at
  most one decoded transaction is held at once.
* **Relay:** when a full-relay peer's handshake completes, the node
  announces its pool (`InvTx`, in batches of `MAX_INV`), and the peer
  fetches what it lacks. A restarted node's reloaded transactions reach
  the network that way; so does any pool to a newly connected peer.
  Every inventory the node sends, at handshake or when deferred
  transactions enter at a new tip, is split at `MAX_INV` (a larger one
  would get it banned).
* **Inventory held while syncing.** While the receiver is still
  downloading from a peer (a header page asked for and unanswered, more
  to ask for, or blocks queued, in flight or in the backlog), what that
  peer announces is remembered (at most 4,000 IDs per peer,
  `NodeConfig::max_announced_while_syncing`) rather than requested: its
  transactions may spend outputs in blocks not yet here. Once caught up
  with that peer, the receiver asks for them, on the same connection,
  however far behind it started. If more was announced than it could
  remember, it then also sends **`GetPool`**, and the peer announces its
  whole pool again; it is sent after the `GetTxs`, and the peer answers
  in order, so what those fetch is already in the pool and isn't asked
  for twice. A whole-pool announcement is large, so it is rationed:
  a node sends one peer `GetPool` at most every `GETPOOL_INTERVAL`
  (10 minutes; an overflow too soon after the last waits for a later
  catch-up, at the next block) and answers one peer's at most every
  5 minutes (a repeat is ignored, not punished), and only on full-relay
  links.
* **A reorganisation's losing branch.** The transactions of blocks a
  reorganisation takes off the active chain (`Chain::take_reorged_out`,
  oldest block first) go back into the pool, or into the deferred set if
  refused only for where the chain is, and those that enter are announced.
  So a payment confirmed only on the losing side of a partition is mined
  again on the winning side, not lost. Those the new branch confirmed, or
  conflicts with, are refused. The losing branch is read a block at a time
  and collected within a byte budget (`DEFAULT_REORG_RECOVERY_BYTES`, 32
  MiB, two full blocks; `Chain::set_reorg_recovery_bytes`), oldest block
  first so parents come before their children, so a deep reorg can't hold
  an unbounded amount in memory before the mempool's own budget applies. A
  pending payment whose parent the reorganisation took off the chain loses
  its input only until the parent confirms again: it waits in the deferred
  set instead of being dropped, and enters once the parent is mined.
* **Deferred transactions.** A peer still catching up gets the
  announcement before the blocks that fund those transactions; a peer a
  block behind gets a payment from a coinbase not yet mature for it; a
  policy spend can arrive before its timelock. A transaction refused only
  for such a reason (a missing input, an immature coinbase, a timelock not
  reached) is kept, not dropped (`mempool::Deferred`, node-wide, 16 MiB,
  the oldest evicted first) and tried again at **every new tip**: a
  state-only check first, then full admission, and relay once it enters.
  It is dropped when it enters, fails for another reason, or 200 blocks
  pass; the inventory held while syncing keeps that age limit from
  mattering during a long catch-up. Nothing is downloaded again, and
  announcements of deferred transactions aren't requested again.
* **A clean stop** (Ctrl-C or SIGTERM on Linux, or the `stop` RPC) runs in
  one order, owned by `Node::shutdown`: the RPC first (no new connections,
  open ones closed and drained; a `generatetoaddress` in progress stops
  within one PoW evaluation), then admission stops (checked under the state lock,
  for transactions and for blocks, local or from peers, so neither the
  pool nor the chain changes after), peers are disconnected
  and the node's threads joined, then **one** final mempool save, then
  the chain database is closed. A failed final save is an error exit
  (status 1). The signal handler only sets an atomic flag (the code
  base's second `unsafe`), which the main loop checks every 200 ms. A node killed
  otherwise loses at most the last ten minutes of its pool; the chain
  database is crash-safe regardless.
* **Output:** the node's status lines and its `--verbose` log ignore a
  closed standard output or error, so a node in the background, its
  output piped to something that exits, keeps running (`println!` and
  `eprintln!` would panic on the broken pipe).

*Tests:* `tests/mempool.rs` (a round trip in arrival order, owner-only
and atomic; transactions confirmed or double-spent meanwhile skipped and
counted; another chain's, damaged, truncated, foreign, other-version and
over-budget files refused whole; the budget evicting the lowest rates and
refusing a lower one or one larger than the budget; eviction all or
nothing; an evicted LMS transaction's one-time leaf freed and the
transaction taken again later; eviction by fee per virtual byte, in a
fixed order among equals, freeing real bytes; the relay fee's prices, the
fee checked before any signature, on a reload and when a deferred payment
is due, and a block with a payment that pays nothing accepted);
`tests/node_mempool.rs` (a node restarted from its data directory reloads
its pool and announces it to a reconnecting peer, which fetches the
payment it missed; a damaged file ignored; a peer still behind the
funding block getting the payment once caught up, and one whose funding
block is pages of headers away; a payment from a coinbase a block short
of maturity arriving when it matures; a receiver more than 200 blocks
behind getting the payment once caught up, on the original connection;
a receiver that remembers only 2 of 3 announced payments getting all
three through `GetPool`; a reorganisation returning to the pool only what
pays the relay fee; shutdown saving everything
accepted and accepting nothing after); `tests/mempool.rs` also covers the
deferred set (entering when due, kept until then, expiring, the oldest
evicted); `tests/node_lifecycle.rs`
(the binary: `stop` and SIGTERM each save the pool for the next start,
`stop` closing an idle RPC connection rather than waiting it out, `stop`
cutting a `generatetoaddress` of 1,000 blocks short (the restarted chain
below that) and starting again on a consistent chain, and a
node started, or restarted verbose, with its output closed keeps
running). Each guarantee's
test fails without it (checked by mutation).

### Local mining **[built]**

`--mine-to` mines on its own thread, so the node's control loop answers
a stop request during a search. Every search (`Node::mine_block_until`,
used by `--mine-to`, `generatetoaddress` and `Node::mine_block`) checks
before **every** PoW evaluation, so at mainnet's calibration (~176 ms
per evaluation, a search averaging minutes) it reacts within one:
* **shutdown, or the caller's stop request** (`generatetoaddress` passes
  the RPC's shutdown flag): the search is abandoned and nothing is
  submitted;
* **a new tip** (from a peer, or another local submission; the node bumps
  an atomic tip counter, so the check takes no lock): the template is
  rebuilt on it, so no work goes on a stale parent;
* **`NodeConfig::template_refresh`** (30 s) since the template was
  built: it is rebuilt, picking up transactions that arrived meanwhile.
  A rebuilt header that differs from the last one only in its nonce (the
  same parent, transactions and timestamp, as when the chain's minimum
  timestamp is ahead of the clock) resumes at the next untried nonce
  instead of searching the same ones again. Each search keeps that point
  to itself, so two miners on one node (different payouts) can't restart
  each other's searches. A refresh comes only after at least one nonce
  per template, so even a zero interval makes progress. The template's
  timestamp is the clock, but never below the chain's next minimum
  (median time past + 1).

**What goes in a block** (`src/selection.rs`). Either of a block's two
budgets can run out first. One-time payments are short, so a block of them
runs out of signatures with most of its bytes unused; stateless ones are
long, and run out of bytes. No single rate orders both well, so three
choices are made and the one that pays most is mined:
* by fee per byte, the only rule before. A tie goes to it, so no block
  pays less than that rule's would have;
* by fee per virtual byte, as relay and eviction go;
* paired: the best payments short of signatures beside the best that are
  short of bytes, sharing the block in the way that pays most.

With 2,048 one-time payments paying 1 each and 1,200 stateless ones paying
8 each, these pay 2,048, 8,135 and 8,584, and 8,584 is the most there is.
Over 3,000 small random pools, the choice kept 99.2% of the most possible,
where fee per byte alone kept 95.1%. The pool takes only spends of
confirmed outputs, and none that conflict, so any transaction can be left
out of a block without another one failing. Taking unconfirmed chains
would need another rule here first.

**The choice is made without the node's lock** (`Shared::template` in
`src/net/node.rs`), since with a full pool it and hashing the block take up
to 0.16 s. The miner takes the lock twice, briefly. First it copies an entry
for each pooled transaction: its txid, its sequence number in the pool, fee,
size and signature count, and no witness. Then it copies the transactions
chosen, if the tip is still the same, the pool is reconciled with it, and
each of them is still the entry it was. The sequence number tells: a
transaction can leave the pool and come back under the same txid with a
longer witness. Payments that merely arrived don't matter. If the choice no
longer holds it is made again, three times in all, and the last one keeps
what is left of it, so no amount of change leaves a miner without a valid
block. From a full pool (300 MiB) the lock is held for 4 to 17 ms in all,
where it was 27 to 51 ms **[measured]**, and the choice takes up to 36 MiB
of memory (257,000 one-time payments).

A win is checked again before it is submitted: a stop request that came
during the winning evaluation is honoured (nothing submitted), and the
block is submitted only if its parent is still the active tip, checked
under the same state lock submission takes. Otherwise the miner starts
over on the new tip, so `generatetoaddress` never returns a side-branch
block as one it generated. The miner has just seen that exact header meet
its target, so its PoW isn't evaluated again under the state lock (about
176 ms at mainnet's calibration). At shutdown the `--mine-to` thread is
told to stop (it gives up within one evaluation, or 20 ms of its wait
between blocks) and joined before the RPC and the node stop.

**Waiting while cut off** (`src/net/mining.rs`; `node
--pause-mining-if-isolated SECS`, off by default). What a node mines while
it has no peers is lost if the others mined more meanwhile. With this option
the node's own miner waits once there has been no peer for SECS, on a
monotonic clock:
* **Who counts as a peer:** anyone whose `Version` has arrived, whether they
  send blocks or not. On a network with one miner nobody else does, and that
  is no reason to stop. Each peer starts the time again, also one that came
  and went between two looks. A link that is dead without the node knowing
  counts until `IDLE_TIMEOUT` (5 minutes) shows it.
* **When it goes on:** once one peer has nothing more for us and none has
  more to come. Before that it would mine on an old parent. A peer has more
  to come while its headers are being checked (minutes, for a full page) or
  blocks it has are missing. Once it has sent blocks or a full page of
  headers, there may be more until it says that this was all, so a peer that
  is behind doesn't end the wait between two pages of another's chain. An
  answer to a question from before the last block no longer counts: whoever
  sent that block may have left halfway.
* **How long at most:** a peer that never answers, or announces a block and
  never sends it, would hold that up for ever. So once a peer is back but
  nothing new has come for SECS (no header checked and no block taken), the
  miner goes on all the same.
* **How soon:** it looks before every evaluation, and every 20 ms while it
  doesn't mine. A block already found is still submitted.
* **The operator's pause is separate** (`setmining`, `--mine-paused`).
  Either one stops the miner, and neither ends the other or changes how many
  blocks are left to mine. The time without peers runs on during a pause.
* **Only this miner waits.** `generatetoaddress` and `Node::mine_block`
  don't.

Fork choice isn't involved: a node that waits and one that doesn't agree on
every block. Where nobody else mines, nothing would be lost, and the option
only makes the chain stand still while its miner is alone.

**What the miner did** (`getmininginfo`, for the operator only: no peer is
told). It counts from the start of the node: PoW evaluations finished, and
how many a second of mining; the time spent mining, and waiting while cut
off; templates built, and those given up because the tip had moved; blocks
found, and those that became the tip. Of the latter it adds up fees, bytes
and signatures, and says what share of their room for transactions the last
two are. A reorganisation later corrects nothing. The times leave out the
operator's pause and `--mine-every`'s wait between blocks.

**The energy it takes** isn't the node's to know, and it doesn't guess.
`scripts/mining_energy.py` divides measured energy by the evaluations
counted meanwhile. The energy comes from the processor's own counters (RAPL:
its packages, and their memory where that is counted apart), or from a power
meter for the whole machine. It reports which, the idle power it was given,
and the share of the time that the miner was mining. The counters count
through a break in the mining. What a meter shows is the power at that
moment, so with a meter the miner has to work all the time (99% of it).
Otherwise, as without either source, there is no figure.

One 8 MiB scratchpad is reused across templates and blocks rather than
allocated per search. *Tests:* `tests/node_mining.rs` (shutdown and a
stop request each ending a search no nonce could finish, within seconds
and with nothing submitted; a competing block submitted during a search
moving the miner onto it, the block it finds extending the new tip; on a
regtest variant where every nonce wins, a stop request during the
winning evaluation submitting nothing, and a competing block arriving
during it moving the miner onto it; across a dozen refreshes of a header
held fixed, the next nonce equal to the evaluations run, and the same for
each of two concurrent miners with different payouts; a zero refresh
interval still mining a block; a node cut off ending its search, and mining
again only once it has caught up, however slowly, and whatever a peer that
is behind says while another's headers are checked, between two pages of
them, or after the other has left; the operator's pause and the blocks left
to mine unchanged by that; silent peers not stopping the miner, and not
holding it up for ever once cut off; a peer that came and went between two
looks noticed; a block found as the node is cut off still submitted);
`src/net/mining.rs` (the same decisions on a simulated clock);
`tests/rpc.rs` (an RPC shutdown ending an unfinished `generatetoaddress`
promptly, the call answered "shutting down"; what `getmininginfo` reports);
`tests/node_lifecycle.rs`
(a `--mine-to` node mining, answering its RPC and stopping cleanly, and one
that waits for want of peers; the option refused without a miner);
`src/selection.rs` (the fixture above, and 3,000 random pools of up to 11
transactions against all their subsets: both budgets kept, never less than
fee per byte alone, the same choice whatever the order);
`tests/block_template.rs` (a choice holding while payments arrive, and
given up for a new tip, an unreconciled pool or a witness of another
size); `src/net/node.rs` (a state that changes under every try still
ending in a valid block; what the miner counts when a block arrives in the
middle of its search); `tests/scale_relay.rs` and `src/mempool.rs` (the
measurements, ignored in ordinary runs); `scripts/mining_energy.py selftest`
(the arithmetic, on made-up counters that start again at 0, and no figure
from a meter for a miner that took breaks).

## 5c. The testnet **[built]**

`Params::testnet()` (`--network test`): the public test network. It runs
**mainnet's rules**: the same spendable schemes (192s, the LMS hybrid,
256s; no 128-bit-category keys), the full 8 MiB SeqMem-SHAKE PoW at
mainnet's launch difficulty (about 12 core-minutes per block), 192s P2P
identities, 18-bit handshake work, 100-block coinbase maturity, and no
snapshot (BTC claims disabled, as on mainnet). Under its own identity:
* name `bqpcoin-testnet-1`, genesis 2026-12-01, P2P port 19333 (RPC
  19334), so its chain ID, network ID and ports differ from mainnet's and
  regtest's;
* mainnet's retarget rule and floor since consensus rules version 8
  (ASERT with a 12-hour half-life, 16 evaluations a block), which suit a
  small, changing set of miners; before, it retargeted every 144 blocks;
* a public network's peer rules: no loopback or private peers, one
  outbound peer per network group. `--local-peers` relaxes both, to run
  several nodes on one machine;
* no default seeds and no minimum chain work until it has nodes and a chain
  that are kept (docs/RELEASE.md).

**Reset.** Bump the generation in the name (`bqpcoin-testnet-2`) and set a
new `genesis_time`. The chain ID commits to both, so after a reset nothing
signed before it verifies (a payment can't spend the same output again),
and the old mempool file and partial transactions are refused as another
chain's. *Tests:* `tests/testnet.rs` (mainnet's rules under its own name,
IDs and ports, and a public network's peer rules; a payment signed before a
reset, with the same name and a new genesis, refused as a bad signature
after it while a fresh one is valid; a renamed generation a new domain; a
testnet signature verifying on no other network); `tests/node_lifecycle.rs`
(the client reaching a testnet node only with `--network test`).

**Rehearsal.** `scripts/rehearsal.sh` runs five nodes from empty data
directories, on regtest so CI can (the testnet's real PoW takes minutes
per block): a seed and three nodes bootstrapping from it; a late joiner
syncing (time reported); payment 1 relayed and mined by another node; the
seed stopped, the rest still relaying and mining; a partition into two
mining sides, payment 2 confirmed on the lighter one; rejoining, every
node converging on the heavier side's tip and UTXO digest, payment 2
returned to the pool, relayed and mined again, and the payee's balance
holding both payments. It reports each node's peak memory and
verification-cache sizes. Peak memory is sampled before every stop and at
the end, so the peak across restarts counts initial sync (where creating
a wallet, with its 64 MiB password hash, dominates). `getinfo` reports
`verification_caches`; the UTXO digest is a separate, explicit diagnostic,
`gettxoutsetinfo` (it sorts and hashes the whole set), returned with the
tip it belongs to. CI runs it.

**Under the testnet's rules.** `scripts/testnet_rehearsal.sh` runs the
hosted runbook below on one machine, on `Params::testnet_rehearsal()`
(`--network test-rehearsal`): the testnet's rules (100-block maturity,
ASERT with a 12-hour half-life, its schemes, identities and peer rules, hence
`--local-peers`) with regtest's cheap PoW and an easy genesis target, under
its own name, chain ID, network ID and port, so nothing crosses to the
testnet. Its nodes mine with `--mine-to`, as hosted miners do, and are
paused at every checkpoint. CI runs it. It checks:
* the payer's coinbase from block 1 is spendable at tip 100 and not at
  tip 99, and its wallet stays locked until then (the address comes from
  `wallet create`; a locked wallet hands out no new address);
* a late joiner syncing 100 blocks (time reported);
* ASERT on every node: blocks come seconds apart, far ahead of schedule,
  so the target hardens; `next_target` at tip 143, and every node's target
  at tip 145, equal what `scripts/evidence.py` computes from its own copy
  of the rule and the recorded headers;
* losing the seed, a partition into two mining sides, and rejoining onto
  the heavier side's tip and UTXO digest, the losing side's payment
  returned to the pool and mined again, the payee holding both payments.

**Hosted runbook.** On five hosted `--network test` nodes (S, the seed;
A, the payer and first miner; B; C, the payee; D, the late joiner), the
same sequence as the script, at the testnet's real PoW: about 12
core-minutes per block at launch difficulty, so the first 100 blocks are
about 20 core-hours and the run takes a day or two. Before a launch it
runs on the candidate commit's draft binaries (docs/LAUNCH.md), on the
public testnet: the gate is its real PoW, never the cheap
`test-rehearsal` network CI uses.
`scripts/hosted_plan.py ROSTER.json` writes every host's exact commands
for the steps below, from a roster of the hosts' addresses, the
candidate's commit and paths (and, once step 1 has run, the node IDs and
wallet addresses). It refuses a roster with a network other than `test`,
a host missing, two hosts on one address or IPv4 /16 (one outbound peer
per network group), or a malformed commit, network ID, node ID or
address.
Every node runs with a reachable P2P address and a persistent data
directory (`--listen 0.0.0.0:19333 --datadir DIR`: the defaults are
loopback and, without `--datadir`, in memory). The CLI unlocks a wallet for
300 seconds by default and a restart locks it again, so A unlocks just
before each payment.
1. **Start.** S with `--no-default-seeds`; A, B and C with `--seed`
   pinned to S. Every node, D included, runs with `--min-chain-work 0`: the
   run starts an empty chain, which a minimum taken from an older one would
   keep them from downloading. Create A's and C's wallets (`wallet create`,
   which prints the address) and restart A with `--mine-to` that address
   and `--mine-paused`.
2. **Mine to maturity, wallet locked.** `rpc setmining true 100` on A.
   A budget counts only that node's own blocks accepted as new tips (not
   peers', not searches given up), so with several miners, pause each
   (`setmining false`) once the height is reached instead. Leave A's
   wallet locked: check `wallet balances` until `spendable` covers the
   first payment (at tip 100, a block-1 coinbase).
3. **Checkpoints.** Before each check, pause every miner. A pause that has
   returned is final: the miner submits nothing found before it, so the
   height stays put. Then record the checkpoint on every node with the
   same label (`evidence.py checkpoint --label L`, below): height, tip and
   UTXO digest together, `target` and `next_target`, `verification_caches`
   and the process's memory. The heights, tips and digests it prints must
   agree; the final report checks every label again. The plan's labels:
   maturity, late-joiner, payment-1, tip-143, tip-145, seed-loss,
   partition-ab, partition-cd, rejoin, final.
4. **Late joiner.** Start D with `--seed` S once the chain has 100
   blocks; record its sync time.
5. **Payment 1.** `wallet unlock` on A, pay C, and mine one block
   (`setmining true 1`); checkpoint, and check C's confirmed balance.
6. **ASERT targets.** Mine to tip 143 exactly (`setmining true N`),
   checkpoint, and record `next_target`: the target block **144** will
   need. Then mine two blocks and checkpoint. Check header 144's target
   (`rpc getblockheaders 144 1`) equals the recorded value, and that every
   node's tip target (block 145's) is what `evidence.py`'s ASERT gives
   from header 144's time and block 1's (the shell rehearsal's
   `asert_next`). Under ASERT every block has its own target, so 144's
   and 145's can differ; the final report recomputes them all anyway.
7. **Seed loss.** Collect S's evidence (step 3 of the evidence below,
   `--name S --out S.json`) and check it against the others at this
   checkpoint (`evidence.py report S.json A.json B.json C.json D.json
   --expect-commit CANDIDATE --expect-network bqpcoin-testnet-1
   --expect-names S,A,B,C,D`), then stop S, mine a block, checkpoint.
8. **Partition.** Split A–B from C–D: restart each with
   `--max-outbound 0` and `--connect` only to its side, A and D with
   `--mine-to` and `--mine-paused`. `wallet unlock` on A again (the
   restart locked it), pay C, and mine one block on A. Check payment 2 is
   confirmed there: gone from A's and B's pools, its change an unspent
   output of A's wallet. Mine more blocks on D, and record the C–D
   checkpoint (height and tip).
9. **Rejoin.** Restart A connected to both sides. Check every node
   converges on exactly the recorded C–D tip and UTXO digest, and that
   payment 2 is back in D's pool. Mine one more block on D, checkpoint,
   and check C's confirmed balance holds both payments.

The numbers to record for sign-off: the build commit, D's sync time, the
height and tip at each checkpoint, the targets of blocks 144 and 145, each
node's peak memory and verification caches, and the final tip and UTXO
digest.

**Recording the evidence.** `scripts/evidence.py` (standard-library
Python, run on each host next to its node, through `bqpcoin rpc`) records
and checks these:
1. **Build** each host's binary with `BQPCOIN_BUILD_COMMIT=$(git rev-parse
   HEAD) cargo build --release`; `getinfo` then reports `build_commit`,
   with `version` and the `network_id`.
2. **Watch** each node's tip for the whole run: `evidence.py watch
   --datadir DIR --network test --name A --out A.tips.jsonl`. It appends
   each new tip with the host's clock and rides out restarts (D's starts
   before D does, so its sync time can be read from it). With the hosts'
   clocks synchronised (NTP), the report turns these into propagation
   latency, when each node first saw each block.
2a. **Checkpoint** at each step that says so: `evidence.py checkpoint
   --datadir DIR --network test --name A --label L --out
   A.checkpoints.jsonl --pid PID`. It reads `getinfo`, then
   `gettxoutsetinfo`, then `getinfo` again, and retries until all three
   name one tip, so a block arriving mid-read can't mix two states.
3. **Collect** each node's evidence at the end: `evidence.py collect
   --datadir DIR --network test --name A --out A.json --pid PID`. That is
   `getinfo`, `gettxoutsetinfo` (height, tip and UTXO digest together),
   every active-chain header (`getblockheaders`), the wallet's balances,
   and the process's peak and current memory.
4. **Report** from all of them on one machine: `evidence.py report
   A.json B.json C.json D.json --tips *.tips.jsonl --checkpoints
   *.checkpoints.jsonl --expect C=500000000 --expect-commit CANDIDATE
   --expect-same partition-cd=rejoin --late-joiner D --hosted --out
   report.md`, the
   four nodes running at the end (S stopped at step 7, its evidence checked
   then; its checkpoints are included). It checks that every node has the
   same network, chain ID, network ID and build commit (with
   `--expect-commit`, the candidate's), and the same final height, tip,
   UTXO digest and headers. At each checkpoint label, every node recorded
   there agrees on height, tip and UTXO digest. A checkpoint on the final
   chain recorded the tip's target and next target its headers have (so
   tip-143's `next_target` is block 144's). The rejoin checkpoint equals
   partition-cd exactly. D's sync time is read from its tips: from its
   first recorded tip to the height the others had by then. It recomputes every retarget
   from the recorded header timestamps, with its own copy of the rule
   and parameters (`tests/testnet.rs` checks the parameters still match
   `params.rs`). It reconciles each wallet (confirmed = spendable +
   immature + reserved = `balance`, and any expected confirmed totals),
   tabulates memory, caches and propagation, and exits non-zero if any
   check fails.

   `--hosted` makes it the gate, strictly, since a generic report only
   compares the rows it is given (two records from one node would agree
   with themselves). It also requires the public testnet
   (`bqpcoin-testnet-1`), the candidate's full commit, final captures of
   exactly A, B, C and D, and every label of the runbook recorded by
   exactly its nodes: maturity S A B C; late-joiner, payment-1, tip-143 and
   tip-145 all five; seed-loss A B C D; partition-ab A B; partition-cd C D;
   rejoin and final A B C D. The heights must be the runbook's (maturity
   at 100 or more, tip-143 at 143, tip-145 at 145, each later step higher
   than the one before, partition-cd above partition-ab). Every checkpoint
   must be on the final chain except partition-ab, which must not be (the
   losing branch). Rejoin must equal partition-cd, and final the state
   the captures recorded. Every record must be complete (a height, a tip
   and a UTXO digest) before any comparison, so a missing tip can't pass
   for another branch; and any report with checkpoints requires one UTXO
   digest per (height, tip) across every label and capture: one block,
   one UTXO set. `--expect-network-id` (from the roster) pins the
   testnet's network ID too.

Every block's target follows ASERT from block 1 (consensus rules version
8). Mined fast, the local rehearsal runs far ahead of schedule, so its
targets harden (block 144 near a quarter of genesis's). A hosted run at
the real PoW should sit near the schedule, where the target tracks the
hash rate. `evidence.py selftest` and `tests/testnet.rs` pin block 144's
target on synthetic schedules from their separate copies of the rule:
blocks 1 s apart give `04165b…` and blocks 900 s apart `1fb19f…` (about
1.981 times the genesis target) on the rehearsal network.
`scripts/testnet_rehearsal.sh` runs all of these steps in CI: it watches,
records every checkpoint label above on the nodes present, finally
collects A to D, and checks S's evidence against the others just before
stopping it. It also checks the report refuses a changed UTXO digest, a
block-144 target the rule doesn't give, a wrong expected balance, a
checkpoint where one node recorded another digest, and another build
commit than the one expected. Its evidence passes the strict `--hosted`
report only under an explicit override for its own network
(`--hosted-network bqpcoin-testnet-rehearsal`, for this test, never the
gate), and is refused without it, without one rejoin host, without the
tip-143 label, and with only D's partition-cd and rejoin records.

## 6. Migrating BTC value: claim proofs **[in progress]**

ECC signatures prove nothing once ECDLP ∈ P. Claims must instead prove
knowledge of a **hash preimage** that the attacker cannot compute. The right
proof depends on whether the public key has been *exposed*.

| Snapshot output | Public key on chain? | What adversary A knows | Sufficient claim proof |
|---|---|---|---|
| Unspent P2PKH with a **compressed** key, and native P2WPKH, whose key was **never revealed in any format** | No (only HASH160 of the 33-byte compressed key) | Nothing usable | Knowledge of *k* with HASH160(compress(k·G)) = the output's hash. **Built** (`stark::claim`) |
| Unspent P2SH-P2WPKH whose key was never revealed in any format | No (only HASH160 of the redeem script `0x0014 ‖ HASH160(compressed key)`) | Nothing usable | As above, plus a second HASH160 in the same proof: of the 22-byte redeem script built from the inner hash, which must equal the output's script hash. **Built** (`stark::p2sh_p2wpkh`) |
| Unspent P2PKH with an **uncompressed** key, never revealed in any format | No (only HASH160 of the 65-byte key `0x04 ‖ x ‖ y`) | Nothing usable | Knowledge of *k* with HASH160(uncompressed(k·G)) = the output's hash: SHA-256 over two blocks (65 bytes don't fit one). **Built** (`stark::p2pkh_uncompressed`) |
| P2PK, reused addresses, P2TR, and *any* output whose key was revealed by spending an output in another format | Yes (**every P2TR output exposes its tweaked key**) | *k* | Knowledge of a seed or chain code *above a hardened derivation step* |
| Exposed, non-HD (raw random keys, early wallets) | Yes | *k*, which is everything | **None exists**: indistinguishable from the thief (your open problem 1) |

**Exposure is a property of the key, not the address.** One key controls
outputs in several formats, all derived from the same public key:
* P2PKH with the compressed or uncompressed encoding;
* native P2WPKH;
* P2SH-P2WPKH.

Spending any one of them reveals the public key, and adversary A computes
the private key from it. A can then produce a valid claim for every
*other* output of that key, including ones whose own address was never
used. So an output is unexposed only if its key was never revealed
anywhere on chain, in any format.

`src/snapshot.rs` applies this rule ahead of the consensus side. Given
every public key revealed on chain, `snapshot::classify` derives the
output hash each key determines in all four formats, and flags matching
snapshot outputs as exposed. Those fall under the exposed-key policy
rather than the unexposed-output claims.
* Keys come in either SEC1 encoding, or **x-only** (BIP 340, 32 bytes):
  Taproot output keys, internal keys revealed by script-path spends, and
  Tapscript keys. Each is parsed and checked to be on the curve.
* **Both parities are exposed**, `P` and `−P`, whatever the encoding. An
  x-only key fixes the point only up to sign. And whoever recovers `k`
  for `P` knows `n − k` for `−P`, whose encodings, and so whose output
  hashes, differ (`snapshot::outputs_exposed_by`).
* Producing the list of revealed keys from the BTC chain (every input
  and witness that shows one, every P2PK, bare-multisig and P2TR output)
  is the snapshot builder's job, outside this crate **[decision]**.

A regression test covers one key with three outputs. Its legacy P2PKH
output was spent, revealing the key; its native P2WPKH and P2SH-P2WPKH
outputs were never touched. All three are flagged, while another key's
outputs are not. Revealing the *uncompressed* encoding exposes the
compressed-key formats too. A second test reveals one key as x-only, as
compressed, as uncompressed, and as its negation's compressed encoding:
each exposes all eight outputs of `k` and `n − k` (`n − k` computed with
`k256`), and leaves another key's outputs alone.

Refinements to the proposal:

* **Unexposed outputs don't need the seed at all.** The attacker never sees
  *Q*, so knowledge of *k* alone authenticates the owner. That gives a
  smaller circuit: one secp256k1 scalar multiplication, then SHA-256 and
  RIPEMD-160.
* **Exposed HD outputs don't need the full PBKDF2 either.** The circuit can
  take the 512-bit BIP-39 *seed*, the output of PBKDF2 rather than the
  mnemonic, as its witness. The seed is exactly as secret as the mnemonic,
  so this drops ~4,096 SHA-512 compressions (2,048 PBKDF2-HMAC iterations)
  from the circuit. What remains is BIP-32 HMAC-SHA512 steps, at least one
  of them hardened; a non-native secp256k1 scalar multiplication; and
  HASH160.
* **Caveat for exposed HD outputs:** if an xpub *above* the hardened step
  has leaked, adversary A can compute every sibling private key, but still
  not the hardened parent's chain code. The claim stays sound as long as
  the proof goes through a hardened step whose parent chain code never
  left the wallet.
* **The claim must bind the BQPCoin destination address and the snapshot
  output as public inputs.** That prevents front-running and replaying the
  proof. Consensus tracks claimed snapshot outputs, so each can be claimed
  only once.
* **Zero knowledge is mandatory, not optional** (your open problem 2).
  Without trace and FRI blinding, the proof can leak witness bits, and here
  the witness is the user's seed. The chosen prover's ZK mode must be
  verified, or added, before any claim circuit is written.
* **Prover hash.** SHAKE256 and its permutation only (§1): a SHAKE256
  transcript, and Merkle commitments on the full Keccak-f[1600] at
  SHAKE256's rate and capacity, as built below. **Algebraic hashes**
  (Poseidon, Rescue) are excluded: they bring back the algebraic structure
  §1 removes. SHA-256 and RIPEMD-160 appear only in the statement, because
  Bitcoin's addresses are made with them. Target at least 128-bit
  conjectured soundness for the STARK.
* **Snapshot policy for exposed raw keys** is a governance decision as much
  as a cryptographic one. The options are to exclude them, to require an
  earlier timestamped commitment, or to make them claimable only after a
  long delay (which still loses to the thief). **[decision]**

### The proof system **[built]**

Implemented in `src/stark/` on Plonky3 (`p3-uni-stark`), pinned exactly at
`0.9.0-rc.2`, a release candidate, so the proof format can't change
underneath us. Winterfell 0.13 was the other candidate, but it has no
zero-knowledge mode. Claim proofs are consensus-visible, so the proof
system is versioned (see "Smaller proofs: proof system v2" below).

| Choice | Value | Why |
|---|---|---|
| Field | Goldilocks (2^64 − 2^32 + 1); challenges in its degree-5 extension (~2^320) | Fast 64-bit arithmetic; the extension keeps the DEEP and batching rounds far from binding |
| Merkle commitments | Keccak-f[1600] sponge, SHAKE256's rate and capacity, 384-bit digests | Non-algebraic. 192-bit collision resistance classically, 128 under BHT |
| Fiat–Shamir | SHAKE256, tag `BQPCoin/stark/transcript`, 64-byte squeezes | The transcript starts from the proof-system version (`BQPCoin/stark/v2`), the FRI profile, the statement and its context (for a claim: snapshot output and destination), all length-prefixed. A proof made for one context or profile fails for any other |
| Zero knowledge | Hiding FRI PCS (randomised trace and quotient, 5 random codewords) and salted Merkle leaves (256-bit salts) | Seeded from the OS for every proof. A non-hiding PCS is a compile error |
| FRI | A named profile (below). Default `proven-128` (since consensus rules v9): rate 1/64, 43 queries, no grinding, folding arity up to 8 | Proof size is nearly `width × (8·queries + 80)` bytes, so fewer queries at a lower rate shrink every proof; the rate also allows degree-16 constraints |

**Security: what the figures are.** Every figure below is a **Plonky3
estimator result** for the FRI-based IOP, computed by a test for each
circuit. The estimator is given:
* the commitment hash's collision resistance, capped at 128 bits (its
  BHT figure for 384-bit digests);
* the query grinding, credited in full. Against Grover it is worth about
  half, so the tests also report the figure at half credit.

These are not an end-to-end bound against a quantum adversary. The
soundness of *multi-round* Fiat–Shamir in the quantum random-oracle model
([Don–Fehr–Majenz, arXiv:2003.05207]) is not established here for this
protocol, and remains open.

| SHA-256 circuit, Plonky3 estimator | `conjectured-128-r64` (default until v9) | `proven-128` (default since v9) |
|---|---|---|
| FRI | rate 1/64, 22 queries, no grinding | rate 1/64, 43 queries, no grinding |
| Conjectured | 128 bits (no grinding to discount) | 128 bits |
| Proven (list-decoding) | 65 bits | **128 bits** |
| Hiding mask rows used (of 128) | 64 | 106 |
| Proof size | ~175 KB | ~295 KB |
| Prove / verify (release) | ~0.29 s / ~2.5 ms | ~0.27 s / ~3.2 ms |

The default was `conjectured-128` (rate 1/16, 29 queries, 16 bits of
grinding) until proof system v2. At rate 1/64 a query is worth 6 bits
instead of 4. **Choosing the query count** (PR #11 review), measured on
every claim circuit at rate 1/64:

| Queries, grinding | Compressed key | Uncompressed key | P2SH-P2WPKH | Conjectured (grinding at half credit) |
|---|---|---|---|---|
| 19, 16 bits | 597 KB | 688 KB | 765 KB | 128 (121) |
| 20, 16 bits | 621 KB | 713 KB | 792 KB | 128 (127) |
| 21, 16 bits | 645 KB | 738 KB | 822 KB | 128 (128) |
| **22, none (default until v9)** | **663 KB** | **760 KB** | **850 KB** | **128 (128)** |

With no grinding, the 128 bits don't depend on how grinding is credited
against Grover, as for `proven-128`. That costs about 3% over 21 queries
with grinding, and a test asserts the half-credit figure.

The estimator's reference ([2025/2010]) recommends proven bounds for
deployment. **Consensus rules v9 made `proven-128` the default** (PR #42):
128 bits by the proven (list-decoding) estimate, where `conjectured-128-r64`
had 65. Its claim proofs are 1.12–1.43 MB, about 1.7 times as large, so
`Params::max_claim_proof_bytes` went from 1 MiB to 1.5 MiB in the same
change (a 16 MiB block holds about 11 of the largest claims, down from
about 19). Proving and verification times barely change: the trace is the
same, only the FRI queries grow. The remaining gap is the one below: the
estimate is for the IOP, not an end-to-end bound against a quantum
adversary.

**The hiding budget limits the queries.** Each opening discloses mask
evaluations. The pinned PCS therefore requires `2·(queries + 5·points)`
mask rows: 5 is the extension degree, and the trace is opened at 2 points.
The mask has as many rows as the trace. A 128-row trace thus allows at
most **54 queries**. `proven-128`, the default since consensus rules v9,
uses 43, leaving 11 queries of headroom; `conjectured-128-r64` used 22.
A test
pins `FriProfile::max_queries` to the PCS itself (54 queries prove, 55 are
refused), and the prover refuses a profile that doesn't fit. Taller
circuits get proportionally more room.

**Verifier boundary.** The wrapper doesn't trust the proof's stated height:
`degree_bits` must be this statement's (7 for the trace, plus 1 for
hiding), or the proof is refused before Plonky3 sees it. A proof also has
exactly one accepted byte encoding: the decoder re-encodes what it decoded
and requires an exact match. That refuses trailing bytes and non-minimal
integer encodings, which postcard's decoder alone accepts.

**Zero knowledge, status (open problem 2).** Plonky3 has a hiding mode, and
the configuration can't be built without it. Each proof draws fresh
randomness, and a test checks that proving the same witness twice gives
different proofs. Hiding FRI itself has not been independently reviewed.
That review remains a prerequisite before any real seed is used.

**The SHA-256 gadget** (`src/stark/sha256.rs`) proves "I know a message of
`len` ≤ 55 bytes whose SHA-256 is `digest`". This is one block, enough for
the 33-byte compressed public key inside HASH160.
* The trace has 128 rows, one per round, and 322 columns:
  * state words as bits;
  * the message-schedule window as words, with bit decompositions only
    where σ0, σ1 and range checks need them;
  * carries for every addition mod 2^32.
* Constraints have degree at most 3, before selectors.
* The length is a parameter of the AIR. It fixes the padding through
  periodic columns, so a proof for one length fails for any other.
* Tests check the following:
  * the reference implementation against `sha2`, at every length;
  * that honest traces satisfy every constraint;
  * that edits to the message, padding, bits, carries, state, schedule and
    range break at least one constraint;
  * that proofs bind digest, length, context and profile;
  * that tampered, extended or non-canonical proof bytes, and a wrong
    proof height, are rejected.

**The RIPEMD-160 gadget** (`src/stark/ripemd160.rs`) computes one block's
compression in 292 columns:
* the message block as 16 little-endian words, constant across rows;
* for each of the two lines, `b c d` as bits (the boolean functions read
  them), `a e` as words, the pre-rotation sum `v` as bits, and the
  carries;
* the carries of the final three-term combination.

One row is one step of both lines. Each step's message word, constant,
boolean function and rotation (5 to 15) is a public schedule. It is
supplied by periodic one-hot selectors, so every row runs one constraint
polynomial: degree 3 for the boolean functions, one more for a selector.
The step's output `T` is the next row's `b`, so it needs no columns of
its own. The gadget leaves the message to its caller. A test-only harness,
with block and digest public, checks it on its own.

**HASH160** (`src/stark/hash160.rs`) proves **knowledge of a 33-byte
HASH160 preimage**: "I know 33 bytes whose HASH160 is `h`".
* The AIR fixes the length and checks both hashes. It does **not** check
  that the input is a valid compressed secp256k1 key: neither the prefix
  byte nor that the x-coordinate is on the curve. A test proves the
  relation for an off-curve x-coordinate and for a 0x05 prefix.
* It is the hash half of the claim for compressed-key P2PKH and native
  P2WPKH outputs. Key validity comes from the next gadget, which derives
  the compressed encoding from the private scalar inside the same proof.
* One 128-row trace holds three column groups side by side, 678 columns in
  all: the SHA-256 gadget (its padding fixed for 33 bytes), the RIPEMD-160
  gadget, and 64 link digits.
* The link digits (base 16, range-checked, 8 per word) decompose
  RIPEMD-160's message words 0–7 on every row. A byte is two whole
  digits, so the byte-swapped words are linear in them; they are what
  SHA-256's row-64 feed-forward must equal: SHA-256 output is big-endian,
  and RIPEMD-160 reads little-endian. (Bits did this until proof system
  v2, at four times the columns.)
* Words 8–15 are the fixed padding of a 32-byte message.
* The public values are the HASH160's five little-endian words.

Tests:
* the reference implementations against `sha2` and `ripemd`;
* honest traces satisfy every constraint;
* tampering with either gadget, its padding or the link breaks a
  constraint;
* a trace whose RIPEMD-160 half is fully consistent, but for an input other
  than the preimage's SHA-256, fails **only** at the row-64 digest check: the
  link alone binds the two hashes;
* a value-preserving edit of one byte's two link digits (d₀ + 16, d₁ − 1)
  on every row fails **only** the range checks. Without them each word's
  digits would have many field solutions, and the link would bind
  nothing;
* proofs bind hash, context, profile, statement and height.

| HASH160 proof (release build) | `conjectured-128-r64` (default until v9) | `proven-128` (default since v9) |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~333 KB (was ~370 KB) | ~576 KB |
| Prove / verify | ~0.74 s / ~6 ms | ~0.72 s / ~7 ms |

Proof size grows with trace width: a uni-STARK commits every column on
every row, even columns only read on one. (v1: ~370 KB. This relation is
not a claim; its degree-16 link checks add quotient chunks, so it gains
less from the narrower link than the claims do.)

**The secp256k1 gadget** (`src/stark/secp256k1.rs`) computes k·G and its
compressed encoding.

*The computation.* The scalar is split into 64 4-bit windows. Row `t`
adds one public table point to the accumulator: `acc_t = acc_{t+1} + P_t`,
running from row 65 up to row 0.
* `P_t = (w + 1)·16^(t−1)·G` for that row's window `w`, chosen from 16
  periodic candidates by a one-hot. The `+1` keeps every entry finite.
* The accumulator starts at `S + C`. `S` is an offset point with a
  hash-derived discrete log. `C = −(Σ 16^i)·G` cancels the `+1`s.
* Row 0 adds `−S`, so the result, k·G, lands on row 0: the row holding
  SHA-256's message words. No copy columns are needed.

*Non-native arithmetic.* Each coordinate mod p is 16 limbs of 16 bits,
held as 4 base-16 digits each, range-checked by `d(d−1)⋯(d−15) = 0`.
* The range check has degree 16, the AIR's highest, which the rate-1/64
  profile accommodates. Base-4 digits (degree 4) took twice the columns
  until proof system v2.
* Each addition proves four congruences as integer identities,
  `A·B + K·p − C = q·p`:
  * `λ·(x₂ − x₁) ≡ y₂ − y₁`
  * `inv·(x₂ − x₁) ≡ 1`
  * `λ² ≡ x₃ + x₁ + x₂`
  * `λ·(x₁ − x₃) ≡ y₃ + y₁`
* Each identity is checked limb by limb, with a range-checked quotient
  and 31 signed, range-checked carries.
* Every intermediate value stays below 2^40. That is far under the
  Goldilocks modulus, so the field equations are the integer ones.

*Row 0's result.* Both coordinates are proven canonical
(`v + gap = p − 1`, with limb carries), and y's lowest digit is split
into the parity bit plus twice a digit.
* These checks run on the **last row**, which reads row 0 as its next row
  (the trace is cyclic), in mulmod columns that are idle there. Only the
  parity bit has a column of its own. Until proof system v2 they took
  286 columns of their own, used on one row.
* The limb carries need no bit constraints: summed with their weights,
  the limb equations telescope to `v + gap = p − 1` as integers, whatever
  small values the carries take, and the gap's digits make it
  non-negative.

**Doubling is excluded, not assumed away.** Incomplete addition formulas
leave λ free when the two points coincide. A prover who can steer the
accumulator could then forge any result, and adversary A can, because it
computes discrete logs. The `inv` congruence makes every step prove
`x₁ ≢ x₂`, so each step is the true group sum whatever the prover knows.
A test builds the trace of a key whose row-1 step *is* a doubling. The
offset's discrete log is public, so such keys are computable. The test
fills that row with the *correct* tangent-slope doubling, and checks that
it is rejected at exactly that row, in the `inv` identity only.

The flip side is completeness. With the offset fixed, exactly three valid
keys meet an exceptional addition, and the prover refuses them:
* `−s`: the point at infinity on row 1;
* `4 − s`: a doubling on row 1;
* `−2s`: a doubling on row 0, the final `−S`.

Here `s` is the offset's discrete log. Checking every window and both
signs leaves no others: a row's high windows would have to be a multiple
of 16^t, which fails from row 2 up. The PR #7 review derived this, and
it was re-checked independently. Tests force a correct doubling at both
row 1 and row 0, and each is rejected at that row only.

**What the AIR proves about the scalar.** The windows define an integer
`K` in [0, 2^256), and the AIR proves the result is `K·G`. It does not
compare `K` with n.
* A trace for `n + 1`, or for 2^256 − 1, satisfies every constraint,
  giving the key of `K mod n`.
* `0` and `n` need the point at infinity and have no trace.
* Only the prover's input check requires 0 < k < n.

That suffices for ownership: whenever the result is a point, `K mod n` is
a valid private key for it. Tests show both sides: the bypass, and the
refusal. **Before composing with BIP-32,** whose HMAC hashes the 32-byte
private key, the canonical scalar bytes must be constrained wherever they
enter the hash.

**Side channels** (PR #42). The secp256k1 witness arithmetic runs on
`crypto-bigint`'s constant-time fixed-width integers: the range check
(`scalar`), the public key (`public_point`, `public_key`) and the
gadget's witness behind every claim (`secp256k1::fill`). What that does
and doesn't cover is below; the STARK prover around it is not covered.
* Each row's table point is chosen by a masked scan of all 16
  candidates, never by indexing with a secret window, and all 16 one-hot
  columns are written.
* Field arithmetic is Montgomery arithmetic with a fixed modulus;
  inversion is constant-time safegcd.
* The mulmod quotients come from constant-time widening multiplication
  and division; every consistency check is a `Choice`, and all of them
  are combined.
* An exceptional addition is detected as a `Choice` across all 65 rows
  and reported once at the end, so control flow reveals only whether the
  key is one of the three exceptional ones, which are public values. For
  those, `public_point` falls back to the variable-time reference, which
  reveals nothing more.

The variable-time big integers that remain (the tables, `mul`,
`parse_public_key`, `public_key_vartime` for tests) only see public
values.

*Evidence.* `tests/secp256k1_ct.rs` checks the constant-time code against
the variable-time reference and `k256` on 200 keys and the edge cases, and
runs a dudect-style timing test (ignored by default: it needs a quiet
machine). It times a fixed sparse key against random keys, in random
order, and compares the two classes with Welch's t (|t| > 4.5 indicates a
leak). It reports t over every sample (raw) and with the slowest 10%
dropped at a threshold from both classes pooled (cropped: interrupts and
preemption land there), asserts on the cropped one and flags a large raw
one. Cropping each class separately, as a first version did, can hide a
slowdown confined to one class; a deterministic test pins that case.
Results on this project's 4-core build container:

| Function | Samples | Welch's t, cropped (raw) | Earlier runs (per-class crop) |
|---|---|---|---|
| `public_point` | 100,000 | −0.97 (0.08) | 2.84; −0.44 at 20,000 |
| `claim::generate_trace` (the compressed-key claim's whole witness) | 4,000 | −2.03 (−0.93) | 0.19; −1.10 |
| `public_key_vartime` (positive control: double-and-add) | 20,000 | −3,851 (−1,898) | −654; −514 |
| `public_point` with `invert_vartime` (mutation: a plausible regression) | 100,000 | **−68.2 (−15.7)** | −10.05; −4.01 at 20,000 |

The control shows the harness detects a gross leak, and the mutation that
it detects a subtle one in this code. With the earlier per-class crop, a
variable-time inversion stayed under the threshold at 20,000 samples, so
the test uses 100,000; the pooled crop now separates it far more clearly.
Only the control and the mutation exceed 4.5 raw. A low |t| is evidence
from one machine, build and input distribution, not a proof of
constant-time machine code.

*Not covered.*
* **The STARK prover's field arithmetic.** The trace (secret digits
  included) passes through Plonky3's Goldilocks addition and reduction,
  which branch on rare carries and borrows (about one operation in 2^32).
  That is a value-dependent branch, rare but not zero; removing it means
  changing or replacing the field implementation.
* **Key parsing in the claim tool** (WIF's base58 and hex decoding) is not
  constant-time. It runs once per key, locally.
* The test-only `force_doublings` path branches on secret equalities; it
  is never taken when proving.
* **Timing coverage.** Only `public_point` and the compressed-key claim's
  witness are timed. The P2SH-P2WPKH and uncompressed-key claims use the
  same gadget (`secp256k1::fill`) and constant-time encodings, but their
  own witnesses aren't timed separately.

**The claim** (`src/stark/claim.rs`) proves "I know a private key `k`
(0 < k < n) such that HASH160 of the compressed encoding of `k·G` is `h`".
This is the claim for compressed-key P2PKH and native P2WPKH outputs.
* One 128-row trace, 1,967 columns: HASH160 (678) next to the secp256k1
  gadget (1,289). Before proof system v2: 3,718 (870 and 2,848).
* On row 0, SHA-256's first nine message words are bound to the encoding's
  33 bytes (the prefix `2 + parity`, then x big-endian) and the first
  padding byte.
* Tests:
  * reference keys against `k256`, including k = 1 and n − 1;
  * out-of-range scalars are refused by the prover, while the AIR alone
    accepts any integer congruent to a key (`n + 1`, 2^256 − 1);
  * thirteen tamperings each break a constraint (slope, accumulator,
    inverse, quotient, carry, table choice, non-digit, start, and on the
    last row the canonical gap, its carry and the rest of y's lowest
    digit, plus parity);
  * HASH160 columns consistent for the *other* prefix byte fail only on
    row 0;
  * the forced-doubling tests above, at rows 1 and 0;
  * proofs bind hash, context, profile, statement (a HASH160-preimage
    proof doesn't verify as a claim) and height.

| Claim proof (release build) | `conjectured-128-r64` (default until v9) | `proven-128` (default since v9) |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~660 KB (was ~1.26 MB) | ~1.12 MB |
| Prove / verify | ~1.7 s / ~26 ms | ~1.7 s / ~27 ms |

*Compared with the HASH160-preimage relation.* Both rest on HASH160's
generic preimage resistance for `h`, but they are not equivalent:
* **The preimage relation** accepts any 33 bytes, including invalid
  prefixes and x-coordinates off the curve. Computing discrete logs gives
  no way to turn such a preimage into a valid key with the same hash.
* **The claim** pins a valid compressed key and a scalar for it. For
  adversary A, knowing a *valid* public key and knowing its scalar are
  interchangeable. So against A the claim adds the key's validity, not
  secrecy beyond the key's own.

While discrete logs remain hard in practice, the claim also protects
against anyone who saw the public key off chain (an xpub on a watch-only
service, a shared PSBT). The same scalar multiplication is required anyway
for the exposed-HD claim.

*Proof size* is ~1.12 MB under `proven-128` (v9), ~660 KB under
`conjectured-128-r64` (proof system v2; ~1.26 MB in v1). See "Smaller
proofs" below for where the bytes go and what remains.

**P2SH-P2WPKH** (`src/stark/p2sh_p2wpkh.rs`) proves "I know a private key
`k` such that HASH160(`0x00 0x14` ‖ HASH160(compress(k·G))) is `h`": the
output's script hash, over its BIP141 redeem script.

*Layout.* One 128-row trace, 2,685 columns (4,748 in v1):
* the compressed-key claim (1,967);
* 40 link digits (base 16, two per byte);
* a second HASH160 (678), its SHA-256 padding fixed for a 22-byte input.

HASH160 is parameterised by input length, and the key-hash claim is
composable.

*The link.* The inner hash and the outer message sit on different rows:
RIPEMD-160 finishes on row 80, and SHA-256 reads its message on row 0. So
the key hash crosses in link digits that are constant across rows:
* on row 80 they are the inner RIPEMD-160's five output words;
* on row 0 they are bytes 2–21 of the outer message, after `0x00 0x14` and
  before the 0x80 padding byte.

The public values are the script hash.

*Tests:*
* **BIP143's P2SH-P2WPKH example.** Private key → public key → redeem
  script → script hash, through this crate's own arithmetic and through
  the circuit. The vector was fetched from bitcoin/bips and checked to
  chain before use.
* **References** against `k256`, `sha2` and `ripemd`.
* **Honest traces** satisfy every constraint.
* **The link alone binds the hashes, at both ends:**
  * a substituted key hash in the link and the script fails only at the
    row-80 inner check;
  * honest key and link columns with the *script* columns replaced by a
    consistent HASH160 of a different redeem script fail only at the
    row-0 binding.
* **Range checks alone:** a paired edit of one link byte's digits
  (d₀ + 16, d₁ − 1) on every row keeps the byte's value, so the links and
  constancy still hold. It is rejected only by the digit range checks:
  d₀ + 16 on every row, and d₁ − 1 too where d₁ was 0. So one or two
  failures per row; the test derives which from the original digit.
* **Tampering** (a one-row link digit, the version bytes) breaks a
  constraint.
* **Statement binding:** neither direction verifies against the key-hash
  claim. Neither the private key, the public key nor the key hash appears
  in the proof.

| P2SH-P2WPKH proof (release build) | `conjectured-128-r64` (default until v9) | `proven-128` (default since v9) |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~850 KB (was ~1.58 MB) | ~1.43 MB |
| Prove / verify | ~2.2 s / ~33 ms | ~2.2 s / ~34 ms |

**Uncompressed-key P2PKH** (`src/stark/p2pkh_uncompressed.rs`) proves "I
know a private key `k` such that HASH160(`0x04` ‖ x ‖ y) is `h`", where
(x, y) = k·G. It is the last never-exposed format in the table.

*Two SHA-256 blocks.* The 65-byte encoding doesn't fit one block, so the
SHA-256 gadget is now general:
* its starting chaining value is an input (expressions), not fixed
  constants;
* its padding is a parameter: no padding (a full message block), or a
  final block holding the last bytes, the 0x80 marker and the length.

That covers every message length except 56–63 (mod 64): for those, the
marker falls in the penultimate block and the length in an extra last
block. That split padding is not supported, and no claim needs it (the
inputs are 22, 32, 33 and 65 bytes).

*Layout.* One 128-row trace, 2,353 columns (4,296 in v1), side by side:
* block 1 (from the standard IV, no padding);
* block 2 (padding fixed for a 65-byte message);
* 64 constant digits `h1` (base 16);
* RIPEMD-160 with its 64 link digits;
* the secp256k1 gadget.

*The seams.*
* **The chaining value `h1`.** Block 1's output appears on its row 64, but
  block 2 needs it on its row 0 (the starting state) and row 64 (the
  feed-forward). It crosses in digits held constant across rows. Being
  range-checked digits (bits in v1), they also range-check each
  chaining-value word. Without that, a wrong carry bit in block 1's
  feed-forward could hand block 2 a word that isn't 32-bit.
* **The message.** On row 0, block 1's sixteen message words are bound to
  `0x04 ‖ x ‖ y[0..31]` from the scalar multiplication's canonical
  coordinates. Block 2's first word is bound to `y[31]` and the 0x80
  padding byte.

*Tests:*
* **Private key 1:** uncompressed-P2PKH hash `91b24bf9…28a5` (address
  `1EHNa6Q4…`), checked from G's published coordinates with hashlib before
  use.
* **References** against `k256`, `sha2` and `ripemd`; honest traces
  including k = n − 1.
* **Each seam isolated:**
  * a block 2 that is consistent but starts from a different chaining
    value fails only at row 64;
  * the hash columns of another key's trace fail only at the row-0 link;
  * a paired digit edit on `h1`, or on the RIPEMD-160 link, fails only the
    range checks.
* **Binding:** in both directions against the compressed-key claim, plus
  hash, context, profile and height.

| Uncompressed-key P2PKH proof (release build) | `conjectured-128-r64` (default until v9) | `proven-128` (default since v9) |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~763 KB (was ~1.44 MB) | ~1.29 MB |
| Prove / verify | ~2.0 s / ~29 ms | ~2.0 s / ~31 ms |

With this, every format in the never-exposed rows has a claim:
compressed-key P2PKH, native P2WPKH, P2SH-P2WPKH and uncompressed-key
P2PKH. `snapshot::classify` decides which of a key's outputs are still
unexposed.

### Claims in consensus **[built]**

Consensus rules version 3; database format 3.

**The snapshot.** `Params::snapshot_root` commits to a Merkle tree (the
block Merkle construction, with domain-separated leaves) of
`SnapshotEntry { outpoint, kind, hash, value }`.
* The kind is the **script template**: P2PKH (`76 a9 14 <20> 88 ac`),
  P2WPKH (`00 14 <20>`) or P2SH (`a9 14 <20> 87`), parsed from the raw
  `scriptPubKey` by `SnapshotOutput::from_script`. A P2PKH script doesn't
  show whether its hash is of a compressed or an uncompressed key, so the
  snapshot doesn't claim to know.
* `snapshot::build_snapshot` builds it from `(BTC outpoint, script,
  value)` triples and every revealed public key. It keeps only
  *unexposed* outputs (`classify`), so membership is eligibility. It
  rejects a repeated outpoint, and sorts by outpoint, so the root
  doesn't depend on input order.
* An entry's **nullifier** is a tagged hash of its BTC outpoint alone. Two
  outputs with the same script and value (a reused address paid the same
  amount twice) are two entries, each claimable once.
* `None` (mainnet, until a snapshot is fixed) disables claims.
* `Params::max_claim_proof_bytes` (1.5 MiB since consensus rules v9; 1 MiB
  before) caps a proof.
* Both parameters are part of the consensus digest, and so of the network
  ID the handshake checks (§5).

**Claim transactions** (`tx.rs`, version 2) have no inputs and one
`Claim { entry, variant, path, proof }`.
* The **variant** is the statement the claimer proves:
  `CompressedKey` (P2PKH or P2WPKH), `UncompressedKey` (P2PKH) or
  `NestedP2wpkh` (P2SH). The claimer picks the P2PKH encoding; a proof
  for the wrong one proves a different hash and fails.
* The entry and variant are part of the txid. The inclusion path and the
  STARK proof are witness data, like signatures.
* The proof's context is `claim_context` = `H(chain_id ‖ snapshot_root ‖
  txid)`. So it commits to the snapshot, the entry, **every output and
  the lock time**: a relay or miner can't redirect the outputs or raise
  the fee without invalidating the proof, nor carry it to another network
  or to another snapshot that happens to contain the same entry.
* The fee is the entry's value minus the outputs, so a claimer needs no
  BQP up front.
* `claims::build_claim_tx` builds one. `claims::verify_claim_proof`
  dispatches by variant: `CompressedKey` to `stark::claim`,
  `NestedP2wpkh` to `stark::p2sh_p2wpkh`, and `UncompressedKey` to
  `stark::p2pkh_uncompressed`.

**Validation** (`chain.rs`). A claim must meet all of these, cheapest
first:
* claims are enabled;
* version 2, with a claim, no inputs, and a variant that fits the entry's
  kind (`MalformedClaim` otherwise);
* the proof is under the size cap;
* the entry's inclusion path checks against the root
  (`BadSnapshotProof`);
* the entry is not already claimed (`AlreadyClaimed`), nor claimed twice
  in one block (`DuplicateClaim`);
* the proof **decodes** (canonically), else `BadClaimProof` before any
  verification work is queued;
* the proof verifies for the variant, the entry's hash and the context
  (`BadClaimProof`).

Proofs are verified by a bounded pool of workers (one per available core,
each taking a slice of the block's claims), never one thread per claim.
They are cached by context and proof, like signatures, so a mempool claim
isn't re-verified when mined.

**The claimed set** is held in memory and persisted in the `nullifiers`
redb table, which also holds used one-time leaves (§2). Connecting a
block records each nullifier with an undo op (`UndoOp::Nullified`), so a
**reorg un-claims** the entry and the claim can be mined again.

**Mempool, miner and network.** Two pooled claims of one entry conflict
(first-seen), and a pooled claim is dropped once its entry is claimed on
chain. The miner counts claim values in fees, and caps its coinbase at
`MAX_MONEY`, so even a claim of a `MAX_MONEY` entry paying one base unit
gives a valid template. A peer that relays a claim whose proof fails, or
whose entry isn't in the snapshot, is **banned** like one relaying a
forged signature. Since peers on another snapshot can't complete the
handshake, neither can be an honest race, and each costs a verification.

*Tests* (`tests/claims.rs`, `tests/snapshot.rs`, plus P2P tests):
* outputs parse from raw scripts; the builder leaves out a revealed key's
  outputs (both parities, SEC1 or x-only), rejects a repeated outpoint, and gives an order-independent
  root;
* claim transactions round-trip, and the txid excludes proof and path but
  includes the variant;
* a claim is accepted, conflicts in the pool, is mined (the coinbase
  collects its fee), produces spendable outputs, and can't be repeated in
  the pool, in a later block, or twice in one block;
* twin outputs (same script and value) are claimed separately;
* **front-running:** redirecting an output, raising the fee, adding an
  output, replaying on another network, or moving the claim to another
  snapshot containing the same entry all fail the proof;
* an inflated value, a changed kind, a broken path, a variant that doesn't
  fit the kind, the wrong P2PKH encoding, another entry's proof, garbage,
  overpaying, wrong shapes, the size cap and claims-disabled are each
  rejected;
* a claim with an undecodable proof fails its block before any proof is
  verified, even a valid claim ahead of it (`Chain::claim_verification_stats`
  counts the work), and leaves tip, UTXOs and claimed set unchanged;
* a block of 64 claims with real proofs for other statements is verified
  by at most one worker per core, each stopping at its first failure;
* valid claims followed by one whose proof decodes but doesn't verify:
  the block fails and everything is rolled back (outputs, claimed set),
  in memory and on disk, and the valid claims are mined afterwards;
* a `MAX_MONEY` claim mined through the mempool and the template;
* a reorg un-claims, and the claim is mined again on the new branch;
* the claimed set survives a restart (`DiskStore`);
* **all four output shapes are claimed in one block**;
* relaying an invalid claim gets the peer banned (and the test fails
  without that rule); nodes with different snapshot roots don't connect;
* a repeated `GetTxs` ID is answered once, a peer that never reads holds
  at most its byte budget and is dropped, and a peer that reads is served
  beyond its budget.

**Open, for a real snapshot [decision]:**
* fixing mainnet's `snapshot_root` (from a chosen BTC block, through
  `build_snapshot`);
* the BTC→BQP value mapping and how snapshot value relates to the mined
  supply (`MAX_MONEY` only bounds each claim);
* the exposed-key policy below.

### Smaller proofs: proof system v2 **[built]**

**Where the bytes go.** Measured on a v1 compressed-key claim
(1,257,433 bytes, 3,718 columns): 864 KB were the 29 query
openings of the trace rows, 297 KB its out-of-domain values at two
points, and under 100 KB everything else (quotient, FRI layers, Merkle
paths). So a proof costs about `8·queries + 80` bytes per trace column,
and only fewer or cheaper columns make it much smaller.

**What v2 changes** (each step measured, every claim AIR still at 128
conjectured bits by Plonky3's estimator):

| Step | Compressed-key claim |
|---|---|
| v1: rate 1/16, 29 queries, 3,718 columns | 1,257 KB |
| Rate 1/64, 19 queries, 16 bits of grinding | 944 KB |
| secp256k1 digits base 16 (degree-16 range checks) instead of base 4 | 643 KB (with the canonicity move) |
| Row-0 canonicity checks moved into idle mulmod columns of the last row | (included above) |
| HASH160 link (and the other links) as base-16 digits instead of bits | 598 KB, 1,967 columns |
| 22 queries and no grinding, so 128 bits hold at half grinding credit (PR #11 review) | **660 KB** |

* P2SH-P2WPKH: 1.58 MB → 850 KB; uncompressed-key P2PKH: 1.44 MB →
  763 KB. Proving takes about 2–2.5 s (from about 1 s); verification is
  unchanged at about 30 ms.
* `Params::max_claim_proof_bytes` drops from 2 MiB to 1 MiB, about 19%
  above the largest proof.
* **`proven-128` needed a larger limit.** Its claim proofs are
  1.12–1.43 MB, all over 1 MiB, so switching profiles alone would have
  had every claim refused as too large before verification. Consensus
  rules v9 switched the profile and raised the limit to 1.5 MiB together.
  A test takes each circuit's claim through admission: accepted under the
  new limit, refused as too large under the old one, and a
  `conjectured-128-r64` proof refused as invalid, since consensus
  verifies under the default profile only.
* Each new range check has a test that isolates it (a value-preserving
  digit edit that only the range check rejects), and fails without it.

**Versioning.** The proof format is consensus-visible: the verifier
checks openings against the AIR's shape, so a v1 proof fails under v2
even when both fit the size ceiling. v2 is marked in the transcript
(`PROOF_SYSTEM_VERSION` = `BQPCoin/stark/v2`, ahead of the profile name
`conjectured-128-r64` and the statement), and `CONSENSUS_RULES_VERSION`
goes to 4, so nodes on v1 and v2 refuse each other's databases and
handshakes. Tests isolate each tag: a profile identical but for its name,
and a proof built with every input the same but the version tag set back
to `BQPCoin/stark/v1`, are both refused. v2 **replaces** v1 rather than activating at a height: no
network ever enabled claims (mainnet's snapshot root is `None`), so no
block holds a v1 claim. **Once a snapshot is active, any further change
must instead activate at a height and keep the old verifier for
historical blocks.**

**What remains.** The hash gadgets (SHA-256 322 columns, RIPEMD-160 292)
are now about a third of a claim, nearly all bits their boolean functions
need. Further cuts mean a different proof architecture:
* LogUp lookups (`p3-lookup` with `p3-batch-stark`, which supports zero
  knowledge) for 16-bit range checks and byte-wise boolean tables. Each
  lookup costs a base column plus a share of an extension-field
  auxiliary column (five base columns in openings), so the saving on the
  remaining digit columns is about 2× at best, more if the hashes move
  to byte tables;
* taller, narrower traces: one mulmod per row instead of four per
  addition, at four times the rows.

Either is a new proof system version, with the activation rule above.

**Deferred: the exposed-HD claim.** Direct key-possession proofs cover only
keys that were never revealed. For a revealed key, adversary A knows `k`,
so proving knowledge of `k` proves nothing. Those outputs (the P2PK,
reused, P2TR and revealed-key rows of the table above) can only be claimed
by proving a hardened BIP-32 derivation from a secret parent, which means
HMAC-SHA512 in the circuit. That circuit must also constrain the canonical
private-key bytes it hashes, since the scalar gadget alone accepts `K + n`.
It is not scheduled. Until it is, revealed-key outputs have no claim
path. That is a policy outcome for the snapshot **[decision]**.

[2025/2010]: https://eprint.iacr.org/2025/2010
[Don–Fehr–Majenz, arXiv:2003.05207]: https://arxiv.org/abs/2003.05207

## 7. Parameters, v0.1

| Subsystem | Primitive | Key / witness | Signature / proof / ciphertext | Assumption | Status |
|---|---|---|---|---|---|
| L1 signatures | SLH-DSA-SHAKE-256s / 192s (128s and 128f: regtest only) | 64 / 48 B pk | 29,792 / 16,224 B | Hash only | built |
| Hashes and commitments | SHAKE256-512, domain-separated | — | 64 B | Hash only | built |
| PoW | SeqMem-SHAKE, M = R = 2^17 | 8 MiB scratchpad | 64 B digest | Hash only | built |
| Difficulty | ASERT (aserti3-2d), 12-hour half-life, anchored at block 1; floor 16 evaluations a block (mainnet and testnet; regtest: 10-block window) | — | — | — | built (consensus rules version 8) |
| BTC claims | ZK FRI-STARK (Plonky3, hiding FRI, `proven-128`), Keccak-f / SHAKE256 | BIP-39 seed or *k* | ~1.12 MB (compressed-key P2PKH / P2WPKH), ~1.43 MB (P2SH-P2WPKH), ~1.29 MB (uncompressed-key P2PKH) | Hash only | claims for every never-exposed format built and enforced by consensus (claim transactions, snapshot root, claimed set); 128 bits by the proven estimate since v9; fixed-width (constant-time) secp256k1 witness arithmetic, with timing tests |
| P2P ephemeral KEM | FrodoKEM-976-SHAKE | 15.6 KB | 15.8 KB | Plain LWE | built (protocol 6; HQC-192 dropped) |
| P2P identity | SLH-DSA-SHAKE-192s | 48 B | 16,224 B per handshake | Hash only | built |
| P2P records | ChaCha20-Poly1305 | 2 × 32 B keys | +16 B per record | Symmetric | built |

## 8. Open problems

1. **Exposed raw keys** have no cryptographic claim path (§6).
2. **Zero knowledge and soundness of the claim prover** (§6):
   * Plonky3's hiding FRI is used and enforced, but it has not been
     independently reviewed.
   * Resolved in consensus rules v9: the default profile, `proven-128`,
     meets 128 bits by the proven estimate (it was the conjectured
     estimate only before).
   * An end-to-end soundness bound for multi-round Fiat–Shamir against a
     quantum adversary is open.
3. **Signature aggregation** for throughput (§3): measured, and not
   viable as a block-wide uni-STARK over SLH-DSA (hundreds of GB of
   prover memory to break even). A published prover for Keccak needs far
   less, but it doesn't use SHAKE256 alone, and a proof about SHAKE256 with
   SHAKE256 challenges needs its own soundness analysis. Throughput via
   signature size for now.
4. **Constant-time FO transforms** for the KEMs with decryption failures (§5).
5. **Concrete quantum resource estimates** for reversible Keccak and QRAM
   (§4): estimated from published figures (`bqpcoin pow-quantum`), and
   M = R = 2^17 kept (frozen for mainnet), now with a block race (competing
   arrivals, measurement timing, restarts; §4, "The block race"). Still
   open: difficulty feedback, several quantum miners racing each other,
   and propagation in that race; tighter reversible-Keccak
   circuits than the 2016 estimate; and fault-tolerant swap-network costs
   from a full layout rather than a gate-count floor.
6. **PoW verification cost vs. memory-hardness:** a light-verification mode
   would allow GiB-scale scratchpads (§4).
7. **Further eclipse resistance** (§5b): mainnet seed entries (at launch), Tor and I2P
   addresses, and protecting outbound slots against stale-tip peers.
8. **Storage scaling.** The UTXO set is on disk with a bounded cache in
   memory (§5a, "The UTXO set on disk"): memory no longer grows with it,
   and restart takes about a millisecond at ten million UTXOs. Wallet
   queries read a wallet index, and everything else about addresses the
   store's address index (§5a, "The wallet index"). What's left is disk:
   about 13 GiB a year at the mixed workload (§5a, "A mixed history"), a
   third of it encoded blocks. Block pruning isn't supported, and what it
   would save needs a prune-and-compact measurement; nothing compacts the
   database's free pages either. Blocks with many outputs to distinct
   addresses connect slowly at ten million UTXOs (about 19 µs an output,
   from the address index's random writes).
9. **Independent review of the cryptography,** prepared in docs/REVIEW.md
   (an inventory, known-answer tests for every primitive, findings, and
   what hasn't been checked): above all constant-time testing of the KEM
   (§5). (HQC-192, which couldn't be shown to match a published HQC, was
   dropped from the transport.)
10. **Side-channel hardening of the claim prover** (§6). Partly
    resolved (PR #42): the secp256k1 witness arithmetic (range check,
    public key, the claim witness) runs on fixed-width constant-time
    integers, and timing tests of `public_point` and the compressed-key
    claim's witness find no difference. Open: the STARK prover's own field
    arithmetic (Plonky3's Goldilocks) has rare value-dependent branches
    over the trace, private-key parsing (WIF, hex) in the claim tool is not
    constant-time, and the other two claims' witnesses share the gadget
    but aren't timed separately.
11. **Difficulty adjustment when miners leave** (§4, "Launch calibration
    and network growth" and "ASERT"). Resolved in consensus rules version
    8: ASERT with a 12-hour half-life, anchored at block 1, and a floor of
    16 evaluations on mainnet and the testnet, after a 99% drop in
    simulation back on schedule in about 4 days where the 2,016-block
    window took about 3.9 years. Open: strategic miners (timestamps at the
    edges of the rules, hash-rate hopping), and the marginal excursions a
    12-hour half-life leaves in 17% of simulated runs.
