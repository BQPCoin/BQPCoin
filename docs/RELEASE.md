# Releasing a testnet build

How a BQPCoin release candidate is cut, built and signed off. Releases are
for the public testnet only (docs/OPERATING.md); mainnet is not launched.
Versions 0.x are testnet releases; 1.0.0 and later are mainnet releases,
which qualification refuses until mainnet's genesis is final
(docs/MAINNET.md).

## What CI does

`.github/workflows/release.yml` runs on a tag `vVERSION`, where `VERSION`
is Cargo.toml's version exactly (`v0.1.0`, or `v0.1.0-rc.1` for a
candidate; a tag with a `-` makes a pre-release). For each of Linux x86-64
(`ubuntu-24.04`) and ARM64 (`ubuntu-24.04-arm`) it:

1. checks the tag names the version (`scripts/qualification_report.py tag`);
2. builds the binary twice in differently named directories with the
   release toolchain (`RELEASE_TOOLCHAIN`, pinned in the workflow) and
   fails unless the two are identical (`scripts/reproducible_build.sh
   --check`);
3. runs the test suite in release mode with that toolchain;
4. attests the binary's build provenance (a signed statement that this
   workflow built it from this commit and ref; `gh attestation verify`
   with `--signer-workflow`, `--source-digest` and `--source-ref` checks
   it, and the report prints that command filled in).

Then it waits (up to about 90 minutes) for ordinary CI on the commit to
finish, since the tag push starts it too, and opens a **draft** release
with both binaries, their `.sha256` and `.buildinfo`, the license files
("License files", below), `SHA256SUMS` (from the binaries' own bytes) and
`QUALIFICATION.md` (`scripts/assemble_release.sh`, which runs
`scripts/qualification_report.py report`). The report checks
automatically:
* the release has exactly the tag's two binaries,
  `bqpcoin-VERSION-x86_64-linux` and `bqpcoin-VERSION-aarch64-linux` for
  tag `vVERSION`, with their sidecars, and the license files; any other
  file is a failure and is never attached;
* the license files are the same as in the tag's source;
* `bqpcoin params`, run on the x86-64 binary, gives the default seeds and
  the minimum chain work of the network the release is for: the public
  testnet, whatever its generation, or mainnet. The notes on joining and
  two of the gates below depend on them;
* each binary's own SHA-256 equals the digest its `.sha256` gives for that
  file name and its `.buildinfo` records, which also names a commit and
  the version;
* each was built twice and compared, all from the tag's commit and
  version;
* a mainnet release (version 1.0.0 or later, candidates included) has
  mainnet's genesis final (`bqpcoin params`; docs/MAINNET.md, "Genesis"):
  0.x releases are testnet releases and don't need it;
* CI's jobs `test`, `msrv`, `parallel`, `arm64`, `reproducible`,
  `supply-chain` and `launch` each ran on the commit and succeeded, and so did every
  other check run except the release job itself (anything unfinished
  counts as not green). Every page of check runs is fetched, each run counted once by
  its ID; a fetch whose pages overlap or whose total changes (CI starting
  jobs meanwhile) is retried. Malformed results, or fewer distinct runs
  than the response's total, are never certified.

It also lists the gates below. If the version has a notice of its own,
`docs/release-notes/VERSION.md`, the report starts with it: who the release
is for, say, or what was skipped. If the release itself can't be assembled
(listing its files, computing `SHA256SUMS` or writing the attach list
fails), no attach list is written, so nothing is drafted, and the report
says why. A missing or malformed file never stops the report: if an
automatic check fails, the draft still gets the report and the workflow
fails. Re-running the release job (after CI finishes, or after fixing an
artifact) refreshes the draft (`scripts/draft_release.sh`): it uploads
the new set and deletes the release's own files (`bqpcoin-*`, the
license files, `SHA256SUMS`, `QUALIFICATION.md`) that the new set lacks,
so a draft never mixes two builds; files attached by hand stay. If the
draft's files can't be listed, it stops without changing anything. A
published release is never touched. Nothing in CI publishes a release.

The ordinary CI also runs the reproducible build with the release
toolchain on every push and checks `THIRD-PARTY-LICENSES.txt` (the
`reproducible` job), and runs the report's self-test.

**Dry run.** Starting the workflow by hand (workflow_dispatch), on a
branch or even a tag, builds, tests and attests it and uploads the
binaries as workflow artifacts. It never opens a release. Its
attestations name the branch or tag and commit it ran on, which is why
verifying a download checks the ref and commit, not just the repository.

## Cutting a candidate

1. Choose a commit on `main` whose CI is green.
2. In a pull request, set Cargo.toml's `version`, run `cargo build` so
   Cargo.lock follows (CI builds with `--locked`), commit both, and say in
   the README's status what the release covers. If only some people should
   run it, or a gate is skipped, say so in `docs/release-notes/VERSION.md`,
   with whole links and each paragraph on one line. Add the version to
   `REQUIRED_NOTICES` in `scripts/qualification_report.py` too, with what
   the notice must say: the release then fails without it. A notice that
   says "For the private trial only" also makes the report give the
   trial's own way to join (`--seeds-only`, all three seeds). In the same pull
   request, bring `default_seeds` and `min_chain_work` in
   `Params::testnet()` up to date. Both stay empty until the testnet has
   nodes and a chain that are kept ("Gates a person signs off", below).
   Merge it.
3. Tag the merged commit and push the tag: `git tag v0.1.0-rc.1 && git push
   origin v0.1.0-rc.1`. The workflow does the rest.

## Gates a person signs off

These are in the report as unchecked boxes. Check each before publishing
the draft:

* **Hosted testnet rehearsal.** Five independently hosted nodes ran the
  runbook (ARCHITECTURE §5c) on this build, and `scripts/evidence.py
  report --hosted` passes on the evidence they collected, with
  `--expect-commit` naming the commit they ran. Link the report. The
  hosts run the **draft's** binaries: the draft is visible only to
  maintainers, who hand its files over, and each host checks them
  (`sha256sum -c SHA256SUMS`, `gh attestation verify`) before running
  them; the draft is published after this sign-off, not before. For the
  mainnet launch release the hosts ran the candidate commit the launch
  builds on, not this build: the report asks for the candidate's report
  and `scripts/launch_commit.py check-diff CANDIDATE COMMIT` passing
  (docs/LAUNCH.md). `v0.1.0-rc.2` alone is published without this
  rehearsal ([ROADMAP.md](ROADMAP.md), "Private trial"): its box stays
  unticked, and its [notice](release-notes/0.1.0-rc.2.md) says so.
* **Independent rebuild.** Someone other than CI ran
  `scripts/reproducible_build.sh --check` at the release commit with the
  release toolchain, on the same architecture, and got the same SHA-256.
* **Testnet seeds.** The report says how many default seeds the build has
  (`bqpcoin params`). Seed entries live in `Params::testnet()`
  (`default_seeds`, each `NODEID@HOST:PORT`; a unit test checks they parse,
  are pinned, and are different nodes at different addresses). List at
  least three, on different hosts and network groups, so that a new node
  doesn't depend on one operator, and only nodes that will stay up. A
  hosted rehearsal's usually won't: a node that starts again with an empty
  data directory has a new identity, so its entry stops working. With no
  seeds, the report, which is the release notes, tells operators to pass
  `--seed`.
* **Minimum chain work.** `Params::testnet()`'s `min_chain_work` keeps a
  new node from downloading a cheap chain that only its first peers know
  (ARCHITECTURE, "Minimum chain work"). It is only for a chain that is
  kept: until the testnet has one, leave it at 0. Then, in the version pull
  request, set it to that chain's `chain_work`: `bqpcoin rpc getinfo` on a
  synced node, compared with a second, independently run node at the same
  height and tip. An honest chain's work never falls, so the current value
  is safe. Never set more: new nodes would then download nothing. Set it
  back to 0 at a testnet reset, or the new chain can't be synced. The
  hosted rehearsal starts a new chain too, so its plan runs every node with
  `--min-chain-work 0`. `bqpcoin params` and the report give the build's
  value.
* **Scope.** A testnet release (0.x): mainnet's parameters are frozen but
  its genesis time and message are launch-day values (docs/MAINNET.md),
  and BTC claims stay disabled. A mainnet release (1.0.0 and later) asks
  for mainnet seeds instead; the launch release (1.0.0 and its
  candidates) also asks for its publication sign-offs (docs/MAINNET.md,
  "Launch gates").
* **Open problems** (ARCHITECTURE §8) reviewed for anything the release
  changes.

Then edit the draft's notes: tick the boxes and link the reports. Do that
after the release job's last run, since another run replaces the notes.
Check that the version's own notice, if it has one, is still at the top,
and publish the draft.

## License files

Every release attaches `LICENSE-MIT` and `LICENSE-APACHE`, BQPCoin's own,
and `THIRD-PARTY-LICENSES.txt`: the license and copyright notices of each
crate in the binaries, of Rust's standard library and of the crates inside
that, with every license text. It is generated from the packages
themselves: their license files, and the copyright notices in the comments
of their source files, since code copied from another project often keeps
its license only there (redb's copy of `xxh3`, for one). After changing a
dependency or the release toolchain, run this, and read what changed before
committing it (CI fails while the file is out of date):

```bash
python3 scripts/third_party_licenses.py
```

It needs the release toolchain and its `rust-src` component, and prints the
command to run if either is missing. Each package must have the text of a
license it offers in its license files, every word of it. A notice, a file
that only names the license, or a text cut short doesn't count. A package
without one is accepted only if it offers Apache-2.0 (today, Plonky3's
`p3-*` crates). The script stops at any other, and a person has to settle
its license first.

It also stops at a license, or a wording of one, that it doesn't know. Read
it. If it is acceptable, save its terms without the copyright lines as
`scripts/license_terms/NAME.txt`, where NAME is the license's SPDX
identifier, or as `NAME_something.txt` for another wording of a license
already there. A license new to the project also needs adding to
`deny.toml`.

## Changing the release toolchain

`RELEASE_TOOLCHAIN` in release.yml and the toolchain of the `reproducible`
job in ci.yml move together, and `THIRD-PARTY-LICENSES.txt` with them. A
new toolchain changes every binary's hash, so rebuilders need the new
version. Check the LLVM workaround in
`.cargo/config.toml` still applies (it was found on 1.97) by running the
release-mode suite.
