# BQPCoin threat model: two adversaries

BQPCoin assumes **P = BQP** and, separately, the existence of **physical
quantum computers**. These are different adversaries with different
powers, and the design treats them separately. The architecture that
follows from them is in [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. The adversaries

### A. The classical P = BQP adversary (GPUs, clusters, AI-assisted cryptanalysis)

**P = BQP** means every problem a quantum computer solves in polynomial time
also has a classical polynomial-time algorithm. Most complexity theorists
believe this is false. We assume it anyway, because it is the most
aggressive version of "the quantum threat": no warning period, no hardware
to wait for, no "harvest now, decrypt later" window.

What this adversary gains:

* **Factoring and discrete logarithms in every finite abelian group, in
  classical polynomial time.** This follows from Shor's algorithm and the
  abelian hidden subgroup problem. It covers groups mod *p*, elliptic
  curves, RSA groups and class groups. Hallgren's algorithms also put unit
  groups and principal-ideal problems into P.

What this adversary does **not** gain:

* **Faster unstructured search.** Classical black-box search needs Ω(N)
  queries. That lower bound is *unconditional*: it holds whatever the
  answer to P vs BQP. P = BQP is a statement about polynomial-time
  decision problems and says nothing about exponential-time search, so it
  does not hand Grover's √N to classical machines.
* **One-way functions.** P = BQP does not imply P = NP, so secure hash
  functions can still exist. This is BQPCoin's floor.
* **Lattices and codes.** No polynomial-time quantum algorithm is known for
  LWE, SIS or syndrome decoding, so P = BQP does not break them. Ring and
  module variants (ML-KEM, ML-DSA, Falcon) and quasi-cyclic codes (HQC)
  add algebraic structure. Historically, structure is where cryptanalysis
  has made progress, whether it comes from people or from AI tools.

### B. The physical quantum adversary (CRQC)

A cryptographically relevant quantum computer gets:

* **Shor's algorithm.** This is the same break as adversary A, so nothing
  new for the design.
* **Grover's algorithm:** O(√N) search. Grover needs √N **sequential** oracle
  calls inside one coherent computation, and it parallelises poorly:
  P machines give only a √P speed-up.
* **Brassard–Høyer–Tapp:** O(N^(1/3)) collision search, in the query model.
  Its real cost is disputed once memory is priced in, but we budget for
  it anyway.

Grover matters for two things only: **key and preimage sizes** (handled by
choosing parameters) and **proof-of-work fairness** (handled by the PoW
design; see ARCHITECTURE.md §4).

## 2. Verdicts by primitive

| Primitive | Adversary A (classical, P = BQP) | Adversary B (CRQC) | BQPCoin |
|---|---|---|---|
| ECDSA / Schnorr / EdDSA | Broken: private keys computable from public keys | Broken (Shor) | **Excluded everywhere, including hybrid modes** |
| BLS, pairings, KZG, Groth16, PLONK-KZG | Broken: forgeable signatures, non-binding commitments, unsound proofs | Broken | Excluded |
| Pedersen commitments, ring signatures, ECDH | Broken binding (hidden inflation), forgeable rings, lost privacy | Broken | Excluded |
| RSA, RSA accumulators, class-group VDFs | Broken: group order is computable | Broken | Excluded |
| SIDH / SIKE | Already broken classically (2022) | — | Excluded |
| CSIDH-style group actions | Not known broken | Subexponential (Kuperberg) | Excluded on principle |
| ML-KEM / ML-DSA / Falcon (structured lattices) | Not known broken | Not known broken | **Kept out of consensus.** Not planned for transport either |
| FrodoKEM (plain LWE) | Not known broken | Not known broken | Transport: the ephemeral KEM (HQC was dropped from it, docs/MAINNET.md) |
| Classic McEliece (binary Goppa) | Not known broken (since 1978) | Not known broken | Not used: peer identities are SLH-DSA instead |
| ChaCha20-Poly1305 | No speed-up | Grover: 256-bit key → 128-bit | Transport record layer |
| SHAKE256 / SHA-3 | No speed-up | Grover on preimages, BHT on collisions | **The only consensus primitive** |
| SHA-2 (SHA-256, SHA-512) | No speed-up | Grover on preimages, BHT on collisions | **Not used**, by design: one hash family to trust, not two. The disabled BTC claims are the one accepted exception, since Bitcoin's addresses are made with SHA-256 (ARCHITECTURE.md §1) |
| SLH-DSA (SPHINCS+) | Secure if the hash is | Grover halves preimage security | **The consensus signature** |
| LMS (SP 800-208), stateful | Secure if the hash is, **and no one-time key signs twice** | Grover halves preimage security | Opt-in, with an SLH-DSA fallback key in the same address; consensus refuses a one-time key used before |
| Unstructured-search PoW | No speed-up | Grover √N | Sequential-memory PoW (ARCHITECTURE.md §4) |

For existing chains the important point is this: **an ECC signature
cannot authorise a migration**, because adversary A can produce it too.
See ARCHITECTURE.md §6 for claims based on seed knowledge instead.

## 3. Sizing against both adversaries

| Use | Size | vs A | vs B |
|---|---|---|---|
| txid, wtxid, block id, Merkle nodes, addresses, PoW digest | 512 bits | 256-bit collision | ≥ 170-bit collision (BHT), 256-bit preimage (Grover) |
| SLH-DSA-SHAKE-256s (mainnet default) | n = 32 B | Category 5 | Category 5 |
| SLH-DSA-SHAKE-192s (mainnet allowed) | n = 24 B | Category 3 | Category 3 |
| LMS-SHAKE-192 hybrid (mainnet allowed, opt-in) | n = 24 B, both paths | Category 3 | Category 3 |
| SLH-DSA-SHAKE-128s / 128f | n = 16 B | Category 1 | Category 1 (AES-128 equivalent). Not spendable on mainnet; see ARCHITECTURE.md §2 |

**On the BHT figure.** "≥ 170-bit" is the *query* bound for
Brassard–Høyer–Tapp collision search on a 512-bit digest: 2^(512/3) quantum
queries. It is a conservative floor, because BHT needs those queries made
against a table of about 2^(n/3) entries held in quantum-accessible memory
(QRAM). Under realistic cost models that charge for hardware as well as
time (time × area), BHT does not beat classical parallel collision search,
which costs about 2^(n/2) = 2^256 for a 512-bit digest (Bernstein, "Cost
analysis of hash collisions", 2009). The practical collision margin is
therefore well above 170 bits; the table quotes the conservative
query-model number.

## 4. What no design survives

* **P = NP.** One-way functions would not exist, and no cryptocurrency of
  any design survives.
* **A practical break of SHAKE256 itself.** BQPCoin has deliberately put
  all its eggs in this basket. In return it has exactly one assumption to
  audit.

## 5. What BQPCoin doesn't hide: payments are public

BQPCoin is a transparent ledger, like Bitcoin. Don't rely on it for payment
privacy:

* **Amounts, addresses and the links between them are public**, for good.
  Every output shows its value and address, and every input names the
  output it spends, so anyone can follow coins from block to block.
* **One wallet's payments are easy to link.** Inputs spent together most
  likely share an owner, and the wallet returns change to its primary
  address.
* **A spend reveals its public key and scheme.** A one-time (LMS)
  signature also shows its leaf number. The wallet uses leaves in order,
  so it tells roughly how many one-time signatures that key has made.
* **The transport hides traffic from eavesdroppers, not from peers.** A
  node announces its own transactions to its peers at once, so a peer that
  hears of one first can guess where it came from. Nothing hides the
  origin, and Tor and I2P addresses aren't supported (ARCHITECTURE.md §8).
* **The IP address of a node that accepts connections is public.** Its
  peers record it and pass it on, so anyone can collect such addresses.
  With `--seeds-only` a node accepts none and connects only to its seeds
  (and any `--connect` peer), so only they see its address, or whoever DNS
  names in the place of a seed given by name (ARCHITECTURE.md §5b, "Seeds
  only").
* **A BTC claim hides only the Bitcoin key.** The output claimed, the
  amount and the address it pays are public.

**Why.** With amounts in the clear, any node can check that no coins were
created beyond the schedule, with nothing but arithmetic and SHAKE256.
Hiding them without elliptic curves means proving every payment in zero
knowledge. The supply would then rest on a large circuit and its proof
system, and a bug there could create coins that nobody sees. Research on a
[post-quantum Zcash](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000012-pq-zcash/README.md)
builds such ledgers from hashes and lattices, but leaves both full privacy
and a quantum security level for a whole design open.
