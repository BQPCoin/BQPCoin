# Releasing a testnet build

How a BQPCoin release candidate is cut, built and signed off. Releases are
for the public testnet only (docs/OPERATING.md); mainnet is not launched.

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
   workflow built it from this commit; `gh attestation verify` checks it).

Then it opens a **draft** release with both binaries, their `.sha256` and
`.buildinfo`, `SHA256SUMS`, and `QUALIFICATION.md`
(`scripts/qualification_report.py report`). The report lists each binary's
hash, glibc floor and reproduction result, every CI check run on the
release commit, and the gates below. If an automatic check fails (a binary
missing, not reproduced, checksums disagreeing, CI not green on the commit)
the draft is still created with the report, and the workflow fails. Nothing
in CI publishes a release.

The ordinary CI also runs the reproducible build with the release
toolchain on every push (the `reproducible` job), and the report's
self-test.

**Dry run.** Starting the workflow by hand (workflow_dispatch) builds,
tests and attests the branch, and uploads the binaries as workflow
artifacts, without a release.

## Cutting a candidate

1. Choose a commit on `main` whose CI is green.
2. In a pull request, set Cargo.toml's `version`, run `cargo build` so
   Cargo.lock follows (CI builds with `--locked`), commit both, and say in
   the README's status what the release covers. Merge it.
3. Tag the merged commit and push the tag: `git tag v0.1.0-rc.1 && git push
   origin v0.1.0-rc.1`. The workflow does the rest.

## Gates a person signs off

These are in the report as unchecked boxes. Check each before publishing
the draft:

* **Hosted testnet rehearsal.** Five independently hosted nodes ran the
  runbook (ARCHITECTURE §5c) on this build, and `scripts/evidence.py
  report` passes on the evidence they collected. Link the report.
* **Independent rebuild.** Someone other than CI ran
  `scripts/reproducible_build.sh --check` at the release commit with the
  release toolchain, on the same architecture, and got the same SHA-256.
* **Testnet seeds.** The report says how many default seeds the build has
  (`bqpcoin params`). Seed entries live in `Params::testnet()`
  (`default_seeds`, each `NODEID@HOST:PORT`; a unit test checks they parse
  and are pinned). With none, the release notes must tell operators to pass
  `--seed`.
* **Scope.** A testnet release: mainnet's retarget rule and genesis target
  are open (ARCHITECTURE §4, "Launch calibration and network growth"; §8),
  and BTC claims stay disabled.
* **Open problems** (ARCHITECTURE §8) reviewed for anything the release
  changes.

Then edit the draft's notes if needed and publish it.

## Changing the release toolchain

`RELEASE_TOOLCHAIN` in release.yml and the toolchain of the `reproducible`
job in ci.yml move together. A new toolchain changes every binary's hash,
so rebuilders need the new version. Check the LLVM workaround in
`.cargo/config.toml` still applies (it was found on 1.97) by running the
release-mode suite.
