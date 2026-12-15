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
| Launch procedure rehearsed | `scripts/launch_dry_run.sh` passing | Project, CI | **Done**: CI runs it on every commit |
| Full-block validation on the launch reference hardware | `bqpcoin qualify-block --json` from that machine, verdict `pass` | Launch node operators | Tool **done**; reference figures from the build container below; **the run on reference hardware is outstanding** |
| Independent review: cryptography (constant-time KEM testing included) and consensus | The reviewer's report, against the package in docs/REVIEW.md | An external reviewer | **Outstanding** |
| Hosted testnet rehearsal on the candidate | `scripts/evidence.py report … --expect-commit CANDIDATE` passing; the plan from `scripts/hosted_plan.py` | Five independently run hosts | Tooling **done**; **the run is outstanding** |
| Launch commit | `scripts/launch_commit.py`, reviewed diff | Release managers | At launch |
| Release qualification of `v1.0.0` | QUALIFICATION.md on the draft release | CI, release managers | At launch |
| Independent rebuild | A matching SHA-256 from someone other than CI | Anyone, named in the sign-off | At launch |
| Publication | The report's sign-offs, then publish and announce | Release managers | At launch |

## The candidate and the launch commit

Release qualification treats `1.0.0` and its candidates (`1.0.0-rc.N`) as
the launch release: each needs mainnet's genesis final, and committed
before its genesis time. So the code the gates qualify isn't a `1.0.0-rc`
tag; it's a **candidate commit**:
* **Candidate commit C**: the commit the launch is built from. CI green,
  the dry run passing. Publish it as a testnet release (`v0.N.0`, which
  needs no final genesis) so the hosts and the reference machine run its
  reproducible binaries, whose `build_commit` is C.
* **Launch commit L**: C plus `scripts/launch_commit.py`'s edits and
  nothing else. Check before pushing:

  ```bash
  git diff --name-only C L
  ```

  It must list exactly `scripts/reference_vectors.py`, `src/params.rs`,
  `tests/mainnet.rs` and `tests/vectors.rs`. The edits change mainnet's
  genesis and seeds only; the testnet the rehearsal ran is untouched, and
  so is everything else the gates looked at.

## Before the launch commit

Each step names its evidence. Keep every file; the release sign-off links
them.

1. **Freeze C.** All CI green on C. Run the dry run on it:

   ```bash
   scripts/launch_dry_run.sh C
   ```

   It makes a launch commit in a scratch worktree and checks that
   qualification refuses C as a mainnet release, accepts the launch
   commit's build, and refuses a launch committed after its genesis
   (details in the script).
2. **Release C for the testnet** (`v0.N.0`, docs/RELEASE.md). Its draft's
   SHA256SUMS are what the hosts and the reference machine check.
3. **Full-block validation on the reference hardware.** On the machine
   the launch nodes are sized by, with C's release binary:

   ```bash
   bqpcoin qualify-block --json qualify-C.json
   ```

   It must end `PASS` (exit 0): every full block, including the worst mix
   of spend paths, validated within 60 s on one core. It takes about half
   an hour on four cores, most of it signing. Evidence: `qualify-C.json`
   and the printed table. See docs/MAINNET.md, "Block capacity", for what
   it measures.
4. **Hosted testnet rehearsal** on C's binaries. Fill a roster
   (`scripts/hosted_plan.py --example`) with the five hosts, C's commit and
   the paths, and generate the plan:

   ```bash
   scripts/hosted_plan.py roster.json --out plan.md
   ```

   Follow it host by host (ARCHITECTURE §5c says what each step shows).
   It refuses a roster with a missing host, two hosts on one address or
   IPv4 /16, or a malformed commit. Evidence: the final `report.md`, which
   must pass with `--expect-commit C`, plus the collected files.
5. **Independent review** of C (docs/REVIEW.md lists the package and
   what's in scope). Evidence: the reviewer's report, with every finding
   either fixed (a new C, and steps 1–4 again for what it changes) or
   accepted in writing.
6. **Choose the genesis inputs.** A time far enough ahead for the release
   pipeline (CI, the reproducible builds and qualification take about 1–2
   hours), and a dated message from a public event as close to the push as
   practical (docs/MAINNET.md, "What the launch does and doesn't
   guarantee"). Get the launch nodes' identities (`node id`) and stable
   addresses for the seeds.

## The launch

7. **Make the launch commit.**

   ```bash
   scripts/launch_commit.py --time T --message 'YYYY-MM-DD …' \
       --seed NODEID@HOST:9333 --seed …
   ```

   Review the diff (only the four files), run the tests (`cargo test
   --release`; `python3 scripts/reference_vectors.py --check
   tests/vectors.rs`), commit, and push. **The push starts the public
   disclosure interval:** announce it at once (template below).
8. **Tag `v1.0.0`** at L. The tag push runs the release workflow: two
   reproducible binaries, qualification, a draft release with
   QUALIFICATION.md.
9. **Independent rebuild.** Someone other than CI rebuilds at least one
   binary from L and matches its SHA-256:

   ```bash
   git checkout L && scripts/reproducible_build.sh --check
   ```

10. **Sign off and publish.** Work through QUALIFICATION.md's sign-offs:
    the hosted rehearsal (link `report.md`), the rebuild, the mainnet
    seeds, scope. Then publish the draft and announce it (template
    below), with its time.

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
