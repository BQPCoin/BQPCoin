# Mainnet launch runbook

Every gate between the frozen mainnet parameters (docs/MAINNET.md) and a
published `v1.0.0`: what shows it's passed, who provides that, and where it
stands. The parameters, their rationale and what the launch does and
doesn't guarantee are in docs/MAINNET.md; this is the order of work and the
evidence.

## Where it stands

| Gate | Evidence | Who | Status |
|---|---|---|---|
| Parameters frozen (consensus rules v10) | `tests/mainnet.rs`, docs/MAINNET.md | Project | **Done** (PR #43) |
| Launch procedure rehearsed | `scripts/launch_dry_run.sh --full` passing: the launch commit made as below, the real tag check and a locked build on it, the whole release suite and the genesis-dependent CI entry points run on it | Project, CI | **Done**: CI's `launch` job runs it on every commit, and releases require that job |
| Full-block validation on the launch reference hardware | `bqpcoin qualify-block --json` from that machine, verdict `pass` | Launch node operators | Tool **done**; reference figures from the build container in docs/MAINNET.md; **the run on reference hardware is outstanding** |
| Independent review: cryptography (constant-time KEM testing included) and consensus | The reviewer's report, against the package in docs/REVIEW.md | An external reviewer | **Outstanding** |
| Hosted testnet rehearsal on the candidate | `scripts/evidence.py report --hosted --expect-commit C` passing (the commands from `scripts/hosted_plan.py`) | Five independently run hosts | Tooling **done**; **the run is outstanding** |
| Launch commit | `scripts/launch_commit.py`; `scripts/launch_commit.py check-diff C L` passing | Release managers | At launch |
| Release qualification of `v1.0.0` | QUALIFICATION.md on the draft release | CI, release managers | At launch |
| Independent rebuild | A matching SHA-256 from someone other than CI | Anyone, named in the sign-off | At launch |
| Publication | The report's sign-offs, then publish and announce | Release managers | At launch |

## The candidate and the launch commit

Release qualification treats `1.0.0` and its candidates (`1.0.0-rc.N`) as
the launch release: each needs mainnet's genesis final, and committed
before its genesis time. So the code the gates qualify isn't a `1.0.0-rc`
tag; it's a **candidate commit**:
* **Candidate commit C**: the commit the launch is built from. CI green
  (the `launch` job included). Tagged as a testnet release (`v0.N.0`,
  which needs no final genesis): its release workflow builds two
  reproducible binaries, qualifies them and opens a **draft**. The hosts
  and the reference machine run those draft binaries, whose `build_commit`
  is C. The draft is published only after its own sign-offs, the hosted
  rehearsal among them (below).
* **Launch commit L**: C plus `scripts/launch_commit.py`'s edits and
  nothing else. Check before pushing:

  ```bash
  scripts/launch_commit.py check-diff C L
  ```

  It passes only if exactly six files differ: `src/params.rs`,
  `tests/mainnet.rs`, `scripts/reference_vectors.py` and
  `tests/vectors.rs` (mainnet's genesis and seeds, and the values computed
  from them), and `Cargo.toml` and `Cargo.lock` (the version, `1.0.0`:
  the `v1.0.0` tag must match it). It checks their contents, not just
  their names: it reads L's launch inputs (genesis time and message,
  seeds, version), makes the launch edits to C's six files itself,
  formatted as `cargo fmt` leaves them, and requires L's files to be
  exactly those, byte for byte. A change to the testnet, or to anything
  else in those files, fails it. The candidate's genesis must be
  provisional and the launch's final. The
  testnet the rehearsal ran is untouched, and so is everything else the
  gates looked at.

## Before the launch commit

Each step names its evidence. Keep every file; the release sign-off links
them.

1. **Freeze C.** All CI green on C, the `launch` job included: it runs

   ```bash
   scripts/launch_dry_run.sh --full C
   ```

   which makes the launch commit in a scratch worktree exactly as step 7
   below does, and checks it: check-diff, the real tag check (refused at
   C, passing at L), a locked build, the reference values, the whole
   release suite on L, and qualification refusing C as a mainnet release,
   passing L's build and refusing a launch committed after its genesis.
2. **Tag C as a testnet release** (`v0.N.0`, docs/RELEASE.md). The
   workflow opens a draft with the binaries, SHA256SUMS, provenance and
   QUALIFICATION.md. A maintainer (drafts are visible only to them) hands
   those files to the hosts and the reference machine's operator. Each
   checks them before running anything: `sha256sum -c SHA256SUMS`, and
   `gh attestation verify` as QUALIFICATION.md shows. Don't publish the
   draft yet.
3. **Full-block validation on the reference hardware.** On the machine
   the launch nodes are sized by, with C's draft binary:

   ```bash
   bqpcoin qualify-block --json qualify-C.json
   ```

   It must end `PASS` (exit 0): every full block, including the worst mix
   of spend paths, validated within 60 s on one core. It takes about half
   an hour on four cores, most of it signing. Evidence: `qualify-C.json`
   and the printed table. See docs/MAINNET.md, "Block capacity", for what
   it measures.
4. **Hosted testnet rehearsal** on C's draft binaries, on the public
   testnet. Fill a roster (`scripts/hosted_plan.py --example`) with the
   five hosts, C's commit, the paths and, once known, the testnet's
   network ID, and generate the plan:

   ```bash
   scripts/hosted_plan.py roster.json --out plan.md
   ```

   Follow it host by host (ARCHITECTURE §5c says what each step shows).
   The plan refuses a network other than `test`, a missing host, two hosts
   on one address or IPv4 /16, or a malformed commit. Its reports are the
   gate's strict ones: the final `evidence.py report --hosted` requires the
   public testnet, C's commit on every node, captures of exactly A to D,
   and every checkpoint the runbook records, by exactly its nodes, at its
   height and on its branch. Evidence: that `report.md`, which must pass,
   plus the collected files.
5. **Sign off and publish C.** C's QUALIFICATION.md asks for the hosted
   rehearsal "on this build" (step 4, on its own binaries) and an
   independent rebuild of C. Check them, then publish C's draft: it is the
   testnet release the launch builds on.
6. **Independent review** of C (docs/REVIEW.md lists the package and
   what's in scope). Evidence: the reviewer's report, with every finding
   either fixed (a new C, and steps 1–5 again for what it changes) or
   accepted in writing.
7. **Choose the genesis inputs.** A time far enough ahead for the release
   pipeline (CI, the reproducible builds and qualification take about 1–2
   hours), and a dated message from a public event as close to the push as
   practical (docs/MAINNET.md, "What the launch does and doesn't
   guarantee"). Get the launch nodes' identities (`node id`) and stable
   addresses for the seeds.

## The launch

8. **Make the launch commit** on C.

   ```bash
   scripts/launch_commit.py --time T --message 'YYYY-MM-DD …' \
       --seed NODEID@HOST:9333 --seed …
   ```

   It also sets the version to 1.0.0. Commit, then check and test it:

   ```bash
   scripts/launch_commit.py check-diff C HEAD
   python3 scripts/qualification_report.py tag v1.0.0
   cargo test --release --locked
   python3 scripts/reference_vectors.py --check tests/vectors.rs
   ```

   Then push. **The push starts the public
   disclosure interval:** announce it at once (template below).
9. **Tag `v1.0.0`** at L. The tag push runs the release workflow: two
   reproducible binaries, qualification, a draft release with
   QUALIFICATION.md.
10. **Independent rebuild.** Someone other than CI rebuilds at least one
   binary from L and matches its SHA-256:

   ```bash
   git checkout L && scripts/reproducible_build.sh --check
   ```

11. **Sign off and publish.** Work through QUALIFICATION.md's sign-offs.
    For the launch release it asks for the hosted rehearsal on the
    **candidate**: name C, link its strict report (step 4), and link the
    reviewed C→L diff with `scripts/launch_commit.py check-diff C L`
    passing. The hosts ran C, not L; the check-diff is what carries their
    evidence over. Then the independent rebuild of L, the mainnet seeds,
    scope. Then publish the draft and announce it (template below), with
    its time.

## Announcements

**At the launch commit's push** (the inputs are public from now on):

> BQPCoin mainnet: genesis inputs published.
>
> Launch commit `L` (on `main`). Genesis time T (YYYY-MM-DD HH:MM:SS UTC);
> message "…". Genesis hash `…`, chain ID `…`, network ID `…` (as printed
> by `scripts/launch_commit.py`; anyone can recompute them with
> `python3 scripts/reference_vectors.py`). Launch seeds: ….
>
> Released binaries follow once qualified. No block made before the
> message's date can be part of this chain. Nodes accept a block up to two
> hours ahead of their clock, so the first blocks can appear before T.

**At publication:**

> BQPCoin v1.0.0 is published (YYYY-MM-DD HH:MM UTC).
>
> Tag `v1.0.0`, commit `L`. Binaries for x86-64 and AArch64 Linux, with
> SHA256SUMS, build provenance and the qualification report. Rebuilt
> independently by … (matching SHA-256 `…`). Hosted testnet rehearsal on
> the candidate: report …. Full-block validation on the reference
> hardware: …. Independent review: ….
>
> The genesis inputs were public from … (the launch commit's push).

## What isn't in this runbook

* **An equal start at one instant**: not built (docs/MAINNET.md, "What the
  launch does and doesn't guarantee").
* **BTC claims**: disabled at launch; enabling them is a later consensus
  upgrade with its own snapshot and review.
* **A long-term project signing key**: releases carry build provenance
  (GitHub attestations, docs/RELEASE.md) and are reproducible; signing
  them with a project key isn't part of this procedure.
