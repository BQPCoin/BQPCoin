#!/usr/bin/env python3
"""Release qualification report for a BQPCoin release candidate.

Standard library only. Used by .github/workflows/release.yml (through
scripts/assemble_release.sh):

  qualification_report.py tag TAG
      Fails unless TAG is "v" followed by Cargo.toml's version.

  qualification_report.py ci-settled CHECKS.json COMMIT
      Exits 0 once every required CI job (REQUIRED_CI) has at least one
      check run on COMMIT and all of them have finished; the release
      workflow polls this before taking its snapshot.

  qualification_report.py report DIST [--checks CHECKS.json] [--params PARAMS.txt]
                                      [--repo OWNER/REPO] [--ignore NAME,...]
      Writes a Markdown report to stdout from the release directory DIST,
      the CI check runs on the release commit (the GitHub API's check-runs
      JSON) and `bqpcoin params` from one of the binaries. Exits 1 if an
      automatic check fails; the report is written either way, whatever is
      missing or malformed.

  qualification_report.py selftest
      Runs the report, the CI rules and scripts/assemble_release.sh
      against synthetic inputs, good and bad.

Automatic checks: each binary's own bytes hash to the digest its .sha256
names (for that file name) and its .buildinfo records, with a version and
commit, built twice and compared; both architectures; one commit and
version; the license files (LICENSES) as in the source; the default seeds
and minimum chain work of the release's network, as one of the binaries
states them; and every required CI job finished successfully on the commit
(any other check run, except those --ignore names, must also have
succeeded). The gates a person signs
off follow: the hosted testnet rehearsal, an independent rebuild, the
testnet seeds, scope and the open problems. A version's own notice
(NOTICES), if it has one, comes before all of them; a version in
REQUIRED_NOTICES must have it. One that is PRIVATE also changes how the
report says to join. A draft release is never published by CI.
"""

import filecmp
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARCHES = ("x86_64", "aarch64")
# Attached to every release: BQPCoin's own license, and those of the
# third-party code in the binaries (scripts/third_party_licenses.py).
LICENSES = ("LICENSE-MIT", "LICENSE-APACHE", "THIRD-PARTY-LICENSES.txt")
# What the notes of one version say first, such as who it is for: VERSION.md
# in this directory, if there is one (docs/RELEASE.md).
NOTICES = os.path.join(ROOT, "docs", "release-notes")
# A notice that says this is for a release whose nodes aren't public: its
# report then gives the command that keeps them, and who joins, to themselves.
PRIVATE = "For the private trial only"
PRIVATE_STEPS = "https://github.com/BQPCoin/testnet#the-private-trial"
# The versions that skip a gate or aren't for everyone, and what the notice of
# each has to say. Without that, their qualification fails.
REQUIRED_NOTICES = {
    "0.1.0-rc.2": (
        PRIVATE,
        "The hosted rehearsal was skipped for this candidate.",
    ),
}
# The jobs of .github/workflows/ci.yml, each of which must pass on the
# release commit.
REQUIRED_CI = ("test", "msrv", "parallel", "arm64", "reproducible", "supply-chain", "launch")
BINARY = re.compile(r"^bqpcoin-(?P<version>[0-9A-Za-z.+-]+?)-(?P<arch>x86_64|aarch64)-linux$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def cargo_version(root="."):
    with open(os.path.join(root, "Cargo.toml"), "rb") as f:
        return tomllib.load(f)["package"]["version"]


def check_tag(tag, version):
    """None if the tag names this version, else the reason it doesn't."""
    if tag != "v" + version:
        return f"tag {tag!r} does not match Cargo.toml version {version!r} (want 'v{version}')"
    return None


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def read_buildinfo(text):
    info = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip():
            info.setdefault(key.strip(), value.strip())
    return info


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def expected_names(version):
    """The release binaries a tag for VERSION ships, one per architecture."""
    return [f"bqpcoin-{version}-{arch}-linux" for arch in ARCHES]


def release_files(dist, version):
    """The files to attach for VERSION that exist in DIST: each expected
    binary and its .sha256 and .buildinfo, and the license files. Nothing
    else in DIST is attached (SHA256SUMS and QUALIFICATION.md are added by
    the caller)."""
    names = [name + ext for name in expected_names(version) for ext in ("", ".sha256", ".buildinfo")]
    return [os.path.join(dist, f) for f in (*names, *LICENSES) if os.path.isfile(os.path.join(dist, f))]


def unexpected_files(dist, version):
    """Files in DIST that a release of VERSION wouldn't attach."""
    allowed = {"SHA256SUMS", "QUALIFICATION.md", *LICENSES}
    for name in expected_names(version):
        allowed |= {name, name + ".sha256", name + ".buildinfo"}
    try:
        return sorted(e for e in os.listdir(dist) if e not in allowed)
    except OSError:
        return []


def license_problems(dist):
    """What is wrong with DIST's license files: each must be there, byte for
    byte as in the source tree this script is in (the release's tag)."""
    out = []
    for name in LICENSES:
        try:
            if not filecmp.cmp(os.path.join(dist, name), os.path.join(ROOT, name), shallow=False):
                out.append(f"{name}: not the same as in the source")
        except OSError:
            out.append(f"{name}: missing or unreadable")
    return out


def collect(dist, names=None):
    """Every binary named by a file in DIST (the binary, its .sha256 or its
    .buildinfo), or exactly NAMES if given: name -> {"arch", "version",
    "commit", "sha256", "glibc", "rustc", "files_ok", "reproduced",
    "problems"}. Never raises on missing or malformed files; they become
    problems."""
    wanted = names
    try:
        entries = os.listdir(dist)
    except OSError:
        entries = []
    names = set()
    for e in entries:
        stem = e
        for ext in (".sha256", ".buildinfo"):
            if e.endswith(ext):
                stem = e[: -len(ext)]
        if BINARY.match(stem):
            names.add(stem)
    if wanted is not None:
        names = set(wanted)
    out = {}
    for name in sorted(names):
        m = BINARY.match(name)
        problems = []
        path = os.path.join(dist, name)
        actual = None
        if not os.path.isfile(path):
            problems.append("binary missing")
        elif os.path.getsize(path) == 0:
            problems.append("binary is empty")
        else:
            actual = sha256_file(path)
        # The checksum file: one line, "<digest>  <name>".
        listed = None
        text = read_text(path + ".sha256")
        if text is None:
            problems.append(".sha256 missing or unreadable")
        else:
            lines = [ln for ln in text.splitlines() if ln.strip()]
            parts = lines[0].split() if len(lines) == 1 else []
            if len(parts) != 2:
                problems.append(".sha256 is not one '<digest>  <name>' line")
            elif not HEX64.match(parts[0]):
                problems.append(".sha256 digest is not 64 lowercase hex digits")
            elif parts[1].lstrip("*") != name:
                problems.append(f".sha256 names {parts[1]!r}, not {name!r}")
            else:
                listed = parts[0]
        # The build info.
        text = read_text(path + ".buildinfo")
        info = read_buildinfo(text) if text is not None else {}
        if text is None:
            problems.append(".buildinfo missing or unreadable")
        recorded = info.get("sha256", "")
        if text is not None and not HEX64.match(recorded):
            problems.append(".buildinfo has no valid sha256")
        if info.get("name") not in (None, name):
            problems.append(f".buildinfo names {info.get('name')!r}")
        commit = info.get("commit", "")
        if not HEX40.match(commit):
            problems.append(".buildinfo has no valid commit")
        version = info.get("version", "")
        if not version:
            problems.append(".buildinfo has no version")
        elif version != m.group("version"):
            problems.append(f".buildinfo version {version!r} differs from the file name's")
        # The bytes, the checksum file and the build info must agree.
        digests = {actual, listed, recorded if HEX64.match(recorded) else None}
        if actual and listed and HEX64.match(recorded) and len(digests) != 1:
            problems.append("the binary's SHA-256, its .sha256 and its .buildinfo disagree")
        files_ok = not problems
        reproduced = info.get("reproduced", "").startswith("yes")
        out[name] = {
            "arch": m.group("arch"),
            "version": version or None,
            "commit": commit or None,
            "sha256": actual,
            "glibc": info.get("glibc") or None,
            "rustc": info.get("rustc release") or None,
            "source_date_epoch": int(info["source_date_epoch"]) if info.get("source_date_epoch", "").isdigit() else None,
            "files_ok": files_ok,
            "reproduced": reproduced,
            "problems": problems,
        }
    return out


def ci_problem(checks):
    """None if CHECKS is a complete check-runs response, else why it can't
    be used: missing, malformed, or fewer runs than its total_count says."""
    if not isinstance(checks, dict):
        return "no CI results for the commit"
    runs = checks.get("check_runs")
    if not isinstance(runs, list):
        return "CI results are malformed (check_runs is not a list)"
    total = checks.get("total_count")
    # Distinct check runs: a run repeated across pages counts once (runs
    # without an ID can't be told apart, so each counts).
    ids = [c.get("id") for c in runs if isinstance(c, dict) and c.get("id") is not None]
    distinct = len(set(ids)) + sum(1 for c in runs if not (isinstance(c, dict) and c.get("id") is not None))
    if total is not None and (not isinstance(total, int) or isinstance(total, bool) or total > distinct):
        return f"CI results incomplete: {distinct} distinct check runs received of {total!r}"
    return None


def _runs(checks, commit, ignore=()):
    if ci_problem(checks):
        return []
    return [
        c
        for c in checks["check_runs"]
        if isinstance(c, dict) and c.get("head_sha") == commit and c.get("name") not in ignore
    ]


def _fetch_once(repo, sha, gh, max_pages):
    """One pass over the pages: the combined response, "retry" if the pages
    overlapped (a run on two pages) or the total changed between them, or
    None if a page can't be fetched or read."""
    runs, seen, total = [], set(), None
    for page in range(1, max_pages + 1):
        r = subprocess.run(
            [gh, "api", f"repos/{repo}/commits/{sha}/check-runs?per_page=100&page={page}"],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            return None
        try:
            data = json.loads(r.stdout)
        except ValueError:
            return None
        batch = data.get("check_runs") if isinstance(data, dict) else None
        if not isinstance(batch, list) or not all(isinstance(c, dict) and c.get("id") is not None for c in batch):
            return None
        count = data.get("total_count")
        if isinstance(count, int) and not isinstance(count, bool):
            if total is not None and count != total:
                return "retry"
            total = count
        for c in batch:
            if c["id"] in seen:
                return "retry"
            seen.add(c["id"])
        runs += batch
        if not batch or (total is not None and len(runs) >= total):
            break
    return {"total_count": total if total is not None else len(runs), "check_runs": runs}


def fetch_checks(repo, sha, gh="gh", max_pages=50, attempts=3):
    """Every page of the check runs on SHA, combined, each run once; None if
    a page can't be fetched or read, or the pages kept shifting (CI was
    starting or finishing jobs mid-fetch) for ATTEMPTS passes."""
    for _ in range(attempts):
        got = _fetch_once(repo, sha, gh, max_pages)
        if got != "retry":
            return got
    return None


def ci_settled(checks, commit, required=REQUIRED_CI):
    """Whether every required job has a check run on the commit and all of
    them have finished."""
    if ci_problem(checks):
        return False
    runs = _runs(checks, commit)
    for name in required:
        mine = [c for c in runs if c.get("name") == name]
        if not mine or any(c.get("status") != "completed" for c in mine):
            return False
    return True


def check_ci(checks, commit, required=REQUIRED_CI, ignore=()):
    """(ok, detail lines, problems)."""
    why = ci_problem(checks)
    if why:
        return False, [], [why]
    runs = _runs(checks, commit, ignore)
    problems, lines = [], []
    by_name = {}
    for c in runs:
        by_name.setdefault(c.get("name"), []).append(c)
    for name in required:
        if name not in by_name:
            problems.append(f"required CI job {name!r} has no run on the commit")
    for name in sorted(by_name, key=str):
        states = []
        for c in by_name[name]:
            done = c.get("status", "completed") == "completed" and c.get("conclusion") is not None
            states.append(c.get("conclusion") if done else "still running")
        lines.append(f"  - {name}{' (required)' if name in required else ''}: {', '.join(map(str, states))}")
        if any(s != "success" for s in states):
            problems.append(f"CI job {name!r} not successful: {', '.join(map(str, states))}")
    return not problems, lines, problems


def number_by_network(params_text, label):
    """Network name -> the whole number `bqpcoin params` gives as LABEL."""
    numbers, network = {}, None
    for line in (params_text or "").splitlines():
        if line and not line.startswith(" "):
            network = line.strip()
        m = re.match(rf"\s+{re.escape(label)}:\s+(\d+)$", line)
        if m and network:
            numbers[network] = int(m.group(1))
    return numbers


def release_network(params_text, mainnet):
    """(default seeds, minimum chain work) that `bqpcoin params` gives for
    the network a release is for: mainnet, or the public testnet of whatever
    generation (a reset raises it). None for what isn't given, or if there
    isn't exactly one such network."""
    network = re.compile("bqpcoin-main" if mainnet else r"bqpcoin-testnet-\d+")
    names = [ln for ln in (params_text or "").splitlines() if network.fullmatch(ln)]
    name = names[0] if len(names) == 1 else None
    return tuple(number_by_network(params_text, label).get(name) for label in ("default seeds", "min chain work"))


def mainnet_genesis(params_text):
    """Mainnet's genesis from `bqpcoin params`: (status, time), status
    "final" or "provisional" (time only when final), or (None, None) if it
    isn't stated."""
    network = None
    for line in (params_text or "").splitlines():
        if line and not line.startswith(" "):
            network = line.strip()
        m = re.match(r"\s+genesis:\s+(\w+)(?: \(time (\d+)\))?", line)
        if m and network == "bqpcoin-main":
            return m.group(1), int(m.group(2)) if m.group(2) else None
    return None, None


def is_mainnet_release(version):
    """Versions 1.0.0 and later (candidates included) are mainnet releases;
    0.x releases are for the testnet (docs/RELEASE.md)."""
    m = re.match(r"(\d+)\.", (version or "").partition("+")[0])
    return bool(m) and int(m.group(1)) >= 1


def is_launch_release(version):
    """The mainnet launch release itself: 1.0.0 and its candidates. Later
    mainnet releases (1.0.1, 1.1.0, 2.0.0) keep the launched genesis."""
    # Build metadata (`+…`) doesn't change which release it is; only the
    # classification ignores it (tag and artifact names stay exact).
    return bool(re.fullmatch(r"1\.0\.0(-[0-9A-Za-z.-]+)?", (version or "").partition("+")[0]))


def build_report(
    dist,
    checks=None,
    params_text=None,
    repo="BQPCoin/BQPCoin",
    ignore=(),
    required=REQUIRED_CI,
    expect_version=None,
    expect_commit=None,
    notices=NOTICES,
):
    """(markdown, failures). With EXPECT_VERSION (from the pushed tag) only
    that version's two binaries count, and any other file in DIST is a
    failure (and is never attached); with EXPECT_COMMIT the binaries must
    come from that commit."""
    failures = []
    if expect_version is not None:
        bins = collect(dist, expected_names(expect_version))
        failures += [f"unexpected file in the release directory: {e}" for e in unexpected_files(dist, expect_version)]
    else:
        bins = collect(dist)
    for name, b in bins.items():
        failures += [f"{name}: {p}" for p in b["problems"]]
        if not b["reproduced"]:
            failures.append(f"{name}: not built twice and compared")
    arches_present = {b["arch"] for b in bins.values() if b["files_ok"]}
    missing = [a for a in ARCHES if a not in arches_present]
    failures += [f"no valid {a} binary" for a in missing]
    commits = {b["commit"] for b in bins.values()}
    versions = {b["version"] for b in bins.values()}
    one = len(bins) > 0 and len(commits) == 1 and len(versions) == 1 and None not in commits | versions
    if bins and not one:
        failures.append(
            f"binaries disagree on commit or version: commits {sorted(map(str, commits))}, versions {sorted(map(str, versions))}"
        )
    commit = next(iter(commits)) if one else None
    version = next(iter(versions)) if one else None
    if expect_commit is not None and commit is not None and commit != expect_commit:
        failures.append(f"binaries built from {commit}, not the tag's commit {expect_commit}")
        one = False
    if expect_version is not None and version is not None and version != expect_version:
        failures.append(f"binaries are version {version}, not the tag's {expect_version}")
        one = False
    ci_ok, ci_lines, ci_problems = check_ci(checks, commit, required, ignore) if commit else (False, [], ["no single commit to check CI for"])
    failures += ci_problems
    license_fails = license_problems(dist)
    failures += license_fails
    genesis, genesis_time = mainnet_genesis(params_text)
    mainnet = is_mainnet_release(version)
    launch = is_launch_release(version)
    seeds, min_work = release_network(params_text, mainnet)
    network_ok = seeds is not None and min_work is not None
    network = "mainnet" if mainnet else "the public testnet"
    if not network_ok:
        failures.append(
            f"no default seeds and minimum chain work for {network} from `bqpcoin params`: "
            "this report can't say how to join it, or what to sign off"
        )
    # The release's own commit time (every binary records it): a launch
    # whose genesis isn't after it is stale, whenever this report runs.
    epochs = {b.get("source_date_epoch") for b in bins.values()}
    commit_time = next(iter(epochs)) if len(epochs) == 1 else None
    genesis_ok = not mainnet or genesis == "final"
    if not genesis_ok:
        failures.append(
            f"version {version} is a mainnet release (1.0.0 or later), but mainnet's genesis is "
            f"{genesis or 'not stated (params not read)'}: set its launch-day values first (docs/MAINNET.md)"
        )
    elif launch and (genesis_time is None or commit_time is None or genesis_time <= commit_time):
        genesis_ok = False
        failures.append(
            f"mainnet's final genesis time ({genesis_time}) must be after the release commit's time "
            f"({commit_time}): a stale launch (docs/MAINNET.md, \"Genesis\")"
        )

    files_ok = bool(bins) and not missing and all(b["files_ok"] for b in bins.values())
    reproduced = bool(bins) and all(b["reproduced"] for b in bins.values())
    lines = [f"# BQPCoin {('v' + version) if version else '(unknown version)'}: release qualification", ""]
    lines.append(f"Commit `{commit or 'unknown'}`.")
    toolchains = sorted({b["rustc"] or "unknown" for b in bins.values()}) or ["unknown"]
    lines.append(f"Rust {', '.join(toolchains)}; rustflags as in `.cargo/config.toml`, paths remapped.")
    # The version's own notice. It is in the source, so the notes still have
    # it after the release job has run again, which replaces edits made by hand.
    notice = os.path.join(notices, f"{expect_version or version}.md")
    needed = REQUIRED_NOTICES.get(expect_version or version, ())
    private = PRIVATE in needed
    if needed or os.path.exists(notice):
        text = (read_text(notice) or "").strip()
        where = os.path.relpath(notice, ROOT)
        if text:
            lines += ["", text]
            private = private or PRIVATE in text
            failures += [f"this version's notice doesn't say {p!r}: {where}" for p in needed if p not in text]
        else:
            failures.append(f"this version's notice is missing, is empty or can't be read: {where}")
    lines += ["", "## Binaries", "", "| File | SHA-256 of the file | glibc at least | Files agree | Built twice, identical |", "|---|---|---|---|---|"]
    for name, b in bins.items():
        lines.append(
            f"| `{name}` | `{b['sha256'] or 'none'}` | {b['glibc'] or 'unknown'} | "
            f"{'yes' if b['files_ok'] else 'no'} | {'yes' if b['reproduced'] else 'no'} |"
        )
    tag = f"refs/tags/v{version}" if version else "refs/tags/vVERSION"
    # This report is the release notes, so it tells operators what a build
    # without seeds needs.
    node = f"./bqpcoin-{version or 'VERSION'}-x86_64-linux node --network {'main' if mainnet else 'test'}"
    if private:
        lines += [
            "",
            "## Joining the network",
            "",
            f"Only those who take part in the [private trial]({PRIVATE_STEPS}) can join, by its steps. Start with a data directory that no node has used, and give all three of the trial's nodes, as you got them in private:",
            "",
            "```bash",
            f"{node} --datadir NEW_DIR --seeds-only \\",
            "  --seed NODEID@HOST:PORT --seed NODEID@HOST:PORT --seed NODEID@HOST:PORT",
            "```",
            "",
            "Keep `--seeds-only` every time you start it. Without it, a node also connects to others that it remembers or hears of, outside the trial too. Don't publish the three nodes' addresses or IDs, or a log that shows them.",
        ]
    elif seeds == 0:
        lines += [
            "",
            "## Joining the network",
            "",
            "This build has no default seeds: a new node connects to nobody until you give it at least one peer.",
            "",
            "```bash",
            f"{node} --datadir DIR --seed NODEID@HOST:PORT",
            "```",
            "",
            "`NODEID` is the `node id` the peer prints when it starts.",
        ]
    lines += [
        "",
        "## Verifying a download",
        "",
        "```bash",
        "sha256sum -c SHA256SUMS --ignore-missing",
        "```",
        "",
        "That the release workflow built it, from this commit and tag:",
        "",
        "```bash",
        f"gh attestation verify bqpcoin-{version or 'VERSION'}-x86_64-linux --repo {repo} \\",
        f"  --signer-workflow {repo}/.github/workflows/release.yml \\",
        f"  --source-digest {commit or 'COMMIT'} --source-ref {tag}",
        "```",
        "",
        "Rebuilding it yourself (same architecture, Rust toolchain above, Ubuntu 24.04) must give the same SHA-256:",
        "",
        "```bash",
        f"git checkout {commit or 'COMMIT'} && scripts/reproducible_build.sh --check",
        "```",
        "",
        "## License",
        "",
        "BQPCoin is licensed under MIT OR Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`). "
        "`THIRD-PARTY-LICENSES.txt` gives the licenses of the third-party code in the binaries. "
        "Keep these files with a binary you pass on.",
        "",
        "## Checked automatically",
        "",
    ]

    def item(ok, text):
        lines.append(f"- [{'x' if ok else ' '}] {text}")

    item(files_ok, f"Binaries for {' and '.join(ARCHES)}: each file's own SHA-256 matches its .sha256 and .buildinfo")
    item(reproduced, "Each binary built twice in different directories on its runner, byte-identical")
    item(
        one and not any(f.startswith("unexpected file") for f in failures),
        "One commit and one version across the binaries"
        + (f", the tag's ({expect_version}" + (f", {expect_commit[:12]}" if expect_commit else "") + "), and no other files"
           if expect_version else ""),
    )
    item(not license_fails, f"License files attached, the same as in the source: {', '.join(f'`{n}`' for n in LICENSES)}")
    item(network_ok, f"Default seeds and minimum chain work for {network}, as the x86-64 binary states them")
    item(ci_ok, f"CI on this commit: the required jobs ({', '.join(required)}) and every other check run successful")
    item(
        genesis_ok,
        f"Mainnet genesis: {genesis or 'not stated'}"
        + (f" (time {genesis_time})" if genesis_time else "")
        + ("; the launch release needs it final and after its commit's time" if launch
           else "; a mainnet release needs it final (the launched genesis)" if mainnet
           else "; this is a testnet release (0.x), which doesn't need it"),
    )
    lines += ci_lines
    lines += ["", "## Signed off by a person before publishing", ""]

    def seed_line(label, n):
        return (
            f"- [ ] **{label} seeds**: {n if n is not None else 'unknown (params not read)'} default seed(s) in this build"
            + (" (none: right only while no nodes are meant to stay up; \"Joining the network\" says what to do)." if n == 0 else ".")
        )

    def work_line(label, n):
        return (
            f"- [ ] **{label} minimum chain work**: {n if n is not None else 'unknown (params not read)'} in this build"
            + (
                " (off: a new node downloads whatever chain it meets first). Right only while no chain is meant to be kept."
                if n == 0
                else ". No more than the live chain's (`chain_work` in `bqpcoin rpc getinfo` on two independent nodes), or new nodes can't sync."
            )
        )

    if launch:
        # The launch release is a candidate commit plus the launch edits
        # (docs/LAUNCH.md): the hosts ran the candidate, not this build.
        lines.append(
            "- [ ] **Hosted testnet rehearsal** (ARCHITECTURE section 5c) on the **candidate commit** this launch builds "
            "on: name it and link its strict report (`scripts/evidence.py report --hosted --expect-commit "
            "CANDIDATE` passing). Then `scripts/launch_commit.py check-diff CANDIDATE "
            f"{commit or 'COMMIT'}` must pass: this commit is the candidate plus exactly the launch edits "
            "(docs/LAUNCH.md). Link the reviewed diff."
        )
    else:
        lines.append(
            "- [ ] **Hosted testnet rehearsal** (ARCHITECTURE section 5c): five independently hosted nodes on this build; "
            "`scripts/evidence.py report` passes on the collected evidence. Link the report here."
        )
    lines.append("- [ ] **Independent rebuild**: someone other than CI rebuilt at least one binary and matched its SHA-256.")
    if launch:
        lines.append(seed_line("Mainnet", seeds))
        lines.append(
            "- [ ] **Scope**: the mainnet launch release. Its publication sign-offs (docs/MAINNET.md, \"Launch "
            "gates\") are done, the public disclosure interval is announced, and BTC claims stay disabled."
        )
    elif mainnet:
        lines.append(seed_line("Mainnet", seeds))
        lines.append(work_line("Mainnet", min_work))
        lines.append(
            "- [ ] **Scope**: a mainnet release after launch. The launched genesis is unchanged "
            "(`LAUNCHED_GENESIS` in tests/mainnet.rs), and any consensus change is a documented upgrade."
        )
    else:
        lines.append(seed_line("Testnet", seeds))
        lines.append(work_line("Testnet", min_work))
        lines.append(
            "- [ ] **Scope**: a testnet release. Mainnet is not launched (its parameters are frozen but its genesis "
            "time and message are launch-day values, docs/MAINNET.md), and BTC claims stay disabled."
        )
    lines.append("- [ ] **Open problems** (ARCHITECTURE section 8) reviewed for anything this release changes.")
    if failures:
        lines += ["", "## Automatic checks that failed", ""] + [f"- {f}" for f in failures]
    return "\n".join(lines) + "\n", failures


def selftest():
    commit = "c" * 40

    def binary(arch):
        """A stand-in that answers `params`, which assembly asks the x86-64 one."""
        return f"#!/bin/sh\n# {arch}\ncat <<'END'\n{params}END\n".encode()

    def make(dist, arches=ARCHES, reproduced=True, commit=commit, version="0.1.0", epoch=1_765_000_000):
        os.makedirs(dist, exist_ok=True)
        for name in LICENSES:
            shutil.copy(os.path.join(ROOT, name), dist)
        for arch in arches:
            name = f"bqpcoin-{version}-{arch}-linux"
            body = binary(arch)
            open(os.path.join(dist, name), "wb").write(body)
            digest = hashlib.sha256(body).hexdigest()
            open(os.path.join(dist, name + ".sha256"), "w").write(f"{digest}  {name}\n")
            open(os.path.join(dist, name + ".buildinfo"), "w").write(
                f"name:              {name}\nsha256:            {digest}\ncommit:            {commit}\n"
                f"version:           {version}\nreproduced:        {'yes (two builds)' if reproduced else 'not checked'}\n"
                f"glibc:             2.34\nrustc release: 1.97.0\nsource_date_epoch: {epoch}\n"
            )
        return dist

    ids = iter(range(1, 1_000_000))

    def run(name, conclusion="success", status="completed", sha=commit):
        return {
            "id": next(ids),
            "name": name,
            "head_sha": sha,
            "status": status,
            "conclusion": conclusion if status == "completed" else None,
        }

    def write(path, data):
        with open(path, "wb") as f:
            f.write(data)

    green = {"check_runs": [run(n) for n in REQUIRED_CI] + [run("build (ubuntu-24.04)")]}
    params = (
        "bqpcoin-main\n  default seeds:     0\n  min chain work:    0\n  genesis:           provisional (launch-day value not set)\n"
        "bqpcoin-testnet-1\n  default seeds:     2\n  min chain work:    98765\n  genesis:           fixed\n"
    )
    arm = "bqpcoin-0.1.0-aarch64-linux"
    with tempfile.TemporaryDirectory() as t:
        good = make(os.path.join(t, "good"))
        md, fails = build_report(good, green, params)
        assert fails == [], fails
        assert md.count("- [x]") == 7 and "2 default seed(s)" in md and "Rust 1.97.0;" in md, md
        assert "Mainnet genesis: provisional; this is a testnet release" in md, md
        # A mainnet release (1.0.0 or later, candidates too) needs a final
        # mainnet genesis.
        assert mainnet_genesis(params) == ("provisional", None) and mainnet_genesis("") == (None, None)
        assert [is_mainnet_release(v) for v in ("0.9.9", "1.0.0", "1.0.0-rc.1", "2.3.0", None)] == [False, True, True, True, False]
        assert [is_launch_release(v) for v in ("1.0.0", "1.0.0-rc.2", "1.0.1", "1.1.0-rc.1", "10.0.0", None)] == [
            True, True, False, False, False, False]
        assert [is_launch_release(v) for v in ("1.0.0+build.1", "1.0.0-rc.1+build.1", "1.0.1+build.1")] == [True, True, False]
        assert is_mainnet_release("1.0.1+build.1") and not is_mainnet_release("0.9.0+build.1")
        # The release commit's time is 1,800,000,000; a final genesis must
        # come after it, whenever the report runs.
        final = lambda t: params.replace("provisional (launch-day value not set)", f"final (time {t})").replace(
            "default seeds:     0", "default seeds:     3")
        for version, stated, ok in (
            ("1.0.0", params, False),
            ("1.0.0-rc.1", params, False),
            ("1.0.0", final(1_800_000_100), True),
            ("1.0.0", final(1_800_000_000), False),  # not after the commit
            ("1.0.0", final(1_700_000_000), False),  # a stale launch
            ("1.0.0", "", False),
            # After launch: committed after the genesis, same identity.
            ("1.0.1", final(1_800_000_100), True),
            ("1.1.0-rc.1", final(1_800_000_100), True),
            ("2.0.0", final(1_800_000_100), True),
            ("1.0.1", params, False),  # still needs a final genesis
            # Build metadata doesn't change the kind of release.
            ("1.0.0+build.1", final(1_800_000_000), False),
            ("1.0.0-rc.1+build.1", final(1_700_000_000), False),
            ("1.0.0+build.1", final(1_800_000_100), True),
            ("1.0.1+build.1", final(1_800_000_100), True),
        ):
            launch_release = is_launch_release(version)
            epoch = 1_800_000_000 if launch_release else 1_800_000_200
            d = make(os.path.join(t, f"main-{version}-{ok}-{len(stated)}-{stated[-40:].count('1')}"), version=version, epoch=epoch)
            md_m, fails_m = build_report(d, green, stated)
            genesis_fail = [f for f in fails_m if "mainnet release" in f or "genesis time" in f]
            assert bool(genesis_fail) != ok, (version, stated, fails_m)
            assert ("- [x] Mainnet genesis: final" in md_m) == ok, md_m
            if ok:
                # A mainnet release asks for mainnet's seeds and still the
                # hosted rehearsal, never the testnet's sign-off; only the
                # launch release asks for the launch scope.
                assert "**Mainnet seeds**: 3 default seed(s)" in md_m, md_m
                assert "a testnet release" not in md_m, md_m
                # There is no chain to take a minimum from at launch.
                assert ("**Mainnet minimum chain work**: 0 in this build (off" in md_m) == (not launch_release), md_m
                assert "**Testnet minimum chain work**" not in md_m, md_m
                assert "**Testnet seeds**" not in md_m and "Hosted testnet rehearsal" in md_m, md_m
                assert ("the mainnet launch release" in md_m) == launch_release, md_m
                assert ("a mainnet release after launch" in md_m) == (not launch_release), md_m
                # The launch release's hosts ran the candidate, not this
                # build: it asks for the candidate and the checked diff.
                assert ("on the **candidate commit**" in md_m) == launch_release, md_m
                assert (f"check-diff CANDIDATE {commit}" in md_m) == launch_release, md_m
                assert ("nodes on this build" in md_m) == (not launch_release), md_m
        # A testnet release keeps the testnet sign-off.
        assert "**Testnet minimum chain work**: 98765 in this build. No more than the live chain's" in md, md
        assert "**Testnet seeds**: 2 default seed(s)" in md and "a testnet release" in md, md
        assert "nodes on this build" in md and "candidate commit" not in md, md
        assert hashlib.sha256(binary("x86_64")).hexdigest() in md
        assert f"--source-digest {commit} --source-ref refs/tags/v0.1.0" in md

        # How to join, as the report's commands say it. They take only options
        # that the node has.
        def joins(report):
            commands = [b for b in re.findall(r"(?s)```bash\n(.*?)```", report) if " node --network " in b]
            for option in re.findall(r"--[a-z-]+", " ".join(commands)):
                assert f'"{option}" =>' in node_options, option
            return [b.replace("\\\n", "").split() for b in commands]

        node_options = read_text(os.path.join(ROOT, "src", "main.rs"))

        def private_join(v):
            return [f"./bqpcoin-{v}-x86_64-linux", *"node --network test --datadir NEW_DIR --seeds-only".split()] + ["--seed", "NODEID@HOST:PORT"] * 3

        # A version's own notice comes first and changes nothing else, so the
        # boxes stay as they are. Another version's isn't used.
        notices = os.path.join(t, "notices")
        os.makedirs(notices)
        notice = os.path.join(notices, "0.1.0.md")
        write(os.path.join(notices, "0.1.0-rc.1.md"), b"Not this one.\n")
        assert build_report(good, green, params, notices=notices) == (md, [])
        write(notice, b"## For a trial only\n\nThe rehearsal was skipped.\n")
        md_n, fails = build_report(good, green, params, notices=notices, expect_version="0.1.0")
        text = "## For a trial only\n\nThe rehearsal was skipped.\n\n"
        before, after = md_n.split(text)
        assert fails == [] and after.startswith("## Binaries\n"), (fails, md_n)
        assert before + after == build_report(good, green, params, notices=t, expect_version="0.1.0")[0], md_n
        assert "- [ ] **Hosted testnet rehearsal**" in after, md_n
        # Only one for a private trial changes how to join, seeds or not.
        for stated in (params, params.replace("     2", "     0").replace("98765", "0")):
            write(notice, f"## {PRIVATE}\n\nNot for general use.\n".encode())
            md_n, fails = build_report(good, green, stated, notices=notices)
            assert fails == [] and joins(md_n) == [private_join("0.1.0")] and PRIVATE_STEPS in md_n, md_n
        for unreadable in (b"", b" \n", b"\xff\xfe"):
            write(notice, unreadable)
            md_n, fails = build_report(good, green, params, notices=notices)
            assert len(fails) == 1 and "notice is missing, is empty or can't be read" in fails[0], (unreadable, fails)
            assert fails[0] in md_n, md_n

        # This source has the notice of each version that needs one, and its
        # notes start with it and leave the rehearsal's box unticked. Without
        # the notice, or a part that it must have, qualification fails.
        for v, needed in REQUIRED_NOTICES.items():
            d = make(os.path.join(t, "needs-notice-" + v), version=v)
            own = (read_text(os.path.join(NOTICES, v + ".md")) or "").strip()
            md_n, fails = build_report(d, green, params, expect_version=v)
            assert fails == [] and own and all(p in own for p in needed), (v, fails)
            before, after = md_n.split(f"\n\n{own}\n\n## Binaries\n")
            assert "##" not in before and "- [ ] **Hosted testnet rehearsal**" in after, md_n
            if PRIVATE in needed:
                assert joins(md_n) == [private_join(v)], md_n
            changed = {repr(p): own.replace(p, "") for p in needed}
            for why, text in [("notice is missing", None), *changed.items()]:
                if text:
                    write(os.path.join(notices, v + ".md"), text.encode())
                md_n, fails = build_report(d, green, params, notices=notices, expect_version=v)
                assert len(fails) == 1 and why in fails[0] and fails[0] in md_n, (v, why, fails)
                assert PRIVATE not in needed or joins(md_n) == [private_join(v)], (v, why, md_n)

        def mutated(label, change):
            d = make(os.path.join(t, label))
            change(d)
            return d

        bad_dists = {
            "zero-byte binary": lambda d: write(os.path.join(d, arm), b""),
            "binary changed only": lambda d: write(os.path.join(d, arm), b"something else"),
            "binary missing": lambda d: os.remove(os.path.join(d, arm)),
            "empty checksum": lambda d: write(os.path.join(d, arm + ".sha256"), b""),
            "checksum for another file": lambda d: write(
                os.path.join(d, arm + ".sha256"),
                f"{hashlib.sha256(binary('aarch64')).hexdigest()}  other\n".encode(),
            ),
            "malformed digest": lambda d: write(os.path.join(d, arm + ".sha256"), f"xyz  {arm}\n".encode()),
            "no build info": lambda d: os.remove(os.path.join(d, arm + ".buildinfo")),
            "no version or commit": lambda d: write(
                os.path.join(d, arm + ".buildinfo"),
                re.sub(
                    rb"(commit|version):[^\n]*\n",
                    b"",
                    open(os.path.join(d, arm + ".buildinfo"), "rb").read(),
                ),
            ),
            "no version": lambda d: write(
                os.path.join(d, arm + ".buildinfo"),
                re.sub(rb"version:[^\n]*\n", b"", open(os.path.join(d, arm + ".buildinfo"), "rb").read()),
            ),
            "no commit": lambda d: write(
                os.path.join(d, arm + ".buildinfo"),
                re.sub(rb"commit:[^\n]*\n", b"", open(os.path.join(d, arm + ".buildinfo"), "rb").read()),
            ),
            "one architecture": lambda d: [os.remove(os.path.join(d, arm + s)) for s in ("", ".sha256", ".buildinfo")],
        }
        for label, change in bad_dists.items():
            d = mutated(label.replace(" ", "_"), change)
            md, fails = build_report(d, green, params)
            assert fails, label
            assert "- [ ] Binaries for" in md, (label, md)
        # The license files: missing, cut short, or another tree's.
        for label, change in {
            "missing": lambda path: os.remove(path),
            "empty": lambda path: write(path, b""),
            "changed": lambda path: write(path, b"All rights reserved.\n"),
        }.items():
            for name in LICENSES:
                d = mutated(f"license_{label}_{name}", lambda d: change(os.path.join(d, name)))
                md, fails = build_report(d, green, params, expect_version="0.1.0", expect_commit=commit)
                assert len(fails) == 1 and fails[0].startswith(name + ": "), (label, fails)
                assert "- [ ] License files attached" in md and "- [x] One commit" in md, md
        d = make(os.path.join(t, "unreproduced"), reproduced=False)
        md, fails = build_report(d, green, params)
        assert any("not built twice" in f for f in fails) and "- [ ] Each binary built twice" in md
        d = make(os.path.join(t, "mixed"), arches=("x86_64",))
        make(d, arches=("aarch64",), commit="e" * 40)
        md, fails = build_report(d, green, params)
        assert any("disagree on commit" in f for f in fails) and "- [ ] One commit" in md
        assert build_report(os.path.join(t, "nonexistent"), green, params)[1]

        # CI: the release builds alone, a required job missing, running or
        # red, another commit's runs, another job failing, no results.
        release_only = {"check_runs": [run("build (ubuntu-24.04)"), run("build (ubuntu-24.04-arm)"), run("release", status="in_progress")]}
        ci_cases = {
            "release builds only": release_only,
            "one required missing": {"check_runs": [run(n) for n in REQUIRED_CI if n != "msrv"]},
            "required still running": {"check_runs": green["check_runs"] + [run("test", status="in_progress")]},
            "required failed": {"check_runs": green["check_runs"] + [run("parallel", "failure")]},
            "another commit": {"check_runs": [run(n, sha="d" * 40) for n in REQUIRED_CI]},
            "another job failed": {"check_runs": green["check_runs"] + [run("lint", "failure")]},
            "no results": None,
            "not check runs": {"message": "Not Found"},
        }
        for label, checks in ci_cases.items():
            md, fails = build_report(good, checks, params, ignore=("release",))
            assert fails and "- [ ] CI on this commit" in md, (label, fails)
        running_release = {"check_runs": green["check_runs"] + [run("release", status="in_progress")]}
        assert build_report(good, running_release, params, ignore=("release",))[1] == []
        assert build_report(good, running_release, params)[1]
        # ci-settled: every required job present and finished.
        assert ci_settled(green, commit)
        assert ci_settled(running_release, commit)
        assert not ci_settled(ci_cases["required still running"], commit)
        assert not ci_settled(ci_cases["one required missing"], commit)
        assert not ci_settled(release_only, commit)
        # No seeds: the notes say how to connect.
        join = "-x86_64-linux node --network test --datadir DIR --seed NODEID@HOST:PORT\n"
        assert "Joining the network" not in md and join not in md, md
        # The same after a testnet reset, which raises the generation.
        zeros = params.replace("     2", "     0").replace("98765", "0")
        for stated in (zeros, zeros.replace("testnet-1", "testnet-2"), zeros.replace("testnet-1", "testnet-10")):
            md, fails = build_report(good, green, stated, expect_version="0.1.0", expect_commit=commit)
            assert fails == [] and "\n## Joining the network\n" in md and f"./bqpcoin-0.1.0{join}" in md, md
            assert "**Testnet seeds**: 0 default seed(s) in this build (none" in md, md
            # Some terminals garble anything else when the notes pass
            # through them on their way to being published.
            assert md.isascii(), md
            assert "**Testnet minimum chain work**: 0 in this build (off" in md, md
        # No parameters, not both numbers, or not one public testnet: a
        # failure that says so, in a report that is otherwise whole.
        testnet = zeros[zeros.index("bqpcoin-testnet-1") :]
        for label, stated, unknown in (
            ("not read", None, 2),
            ("empty", "", 2),
            ("no seeds line", params.replace("default seeds:     2", ""), 1),
            ("no minimum line", params.replace("min chain work:    98765", ""), 1),
            ("mainnet only", zeros.replace(testnet, ""), 2),
            ("another testnet", zeros.replace("testnet-1", "testnet-local"), 2),
            ("two generations", zeros + testnet.replace("testnet-1", "testnet-2"), 2),
            ("one twice", zeros + testnet, 2),
        ):
            md, fails = build_report(good, green, stated, expect_version="0.1.0", expect_commit=commit)
            assert len(fails) == 1 and "for the public testnet from `bqpcoin params`" in fails[0], (label, fails)
            assert "- [ ] Default seeds and minimum chain work" in md and md.count("- [x]") == 6, (label, md)
            assert md.count("unknown (params not read)") == unknown and "## Verifying a download" in md, (label, md)
        # A mainnet release needs mainnet's, whatever the testnet's are.
        d = make(os.path.join(t, "main_network"), version="1.0.1", epoch=1_800_000_200)
        stated = final(1_800_000_100).replace("min chain work:    0\n", "", 1)
        assert [f for f in build_report(d, green, stated)[1] if "for mainnet from" in f], stated

        # CI data that is malformed, or incomplete by its own total_count.
        for label, checks in {
            "check_runs null": {"check_runs": None},
            "check_runs a dict": {"check_runs": {"name": "test"}},
            "a page missing": {"total_count": len(green["check_runs"]) + 1, "check_runs": green["check_runs"]},
        }.items():
            md, fails = build_report(good, checks, params, ignore=("release",))
            assert fails and "- [ ] CI on this commit" in md, (label, fails)
            assert not ci_settled(checks, commit), label

        here = os.path.dirname(os.path.abspath(__file__))
        stub_dir = os.path.join(t, "bin")
        os.makedirs(stub_dir)

        def stub(body):
            path = os.path.join(stub_dir, "gh")
            with open(path, "w") as f:
                f.write("#!/usr/bin/env bash\n" + body)
            os.chmod(path, 0o755)
            return path

        # fetch_checks: every page, combined. Page 2 holds a failed job.
        # 101 runs: a full first page and one more.
        many = [run(n) for n in REQUIRED_CI] + [run(f"job {i}") for i in range(100 - len(REQUIRED_CI))]
        many.append(run("extra", "failure"))
        pages = os.path.join(t, "pages")
        os.makedirs(pages)
        for i in (1, 2):
            json.dump({"total_count": len(many), "check_runs": many[(i - 1) * 100 : i * 100]}, open(os.path.join(pages, f"{i}.json"), "w"))
        gh = stub(f'page=$(sed -n "s/.*page=\\([0-9]*\\)$/\\1/p" <<< "$2")\ncat "{pages}/$page.json"\n')
        got = fetch_checks("o/r", commit, gh=gh)
        assert got is not None and len(got["check_runs"]) == 101, got and len(got["check_runs"])
        # Overlapping pages: page 2 repeats run 100 (CI added a run between
        # requests). Fetching retries, and gives up if it keeps happening;
        # combined data like that counts 100 distinct runs, not 101.
        repeat = os.path.join(t, "repeat.json")
        json.dump({"total_count": len(many), "check_runs": [many[99]]}, open(repeat, "w"))
        gh = stub(f'page=$(sed -n "s/.*page=\\([0-9]*\\)$/\\1/p" <<< "$2")\n'
                  f'if [ "$page" = 2 ]; then cat "{repeat}"; else cat "{pages}/$page.json"; fi\n')
        assert fetch_checks("o/r", commit, gh=gh) is None
        overlapping = {"total_count": len(many), "check_runs": many[:100] + [many[99]]}
        md, fails = build_report(good, overlapping, params, ignore=("release",))
        assert any("incomplete: 100 distinct" in f for f in fails), fails
        assert not ci_settled(overlapping, commit)
        # Overlap on the first pass only: the retry sees every run once.
        mark = os.path.join(t, "overlapped-once")
        gh = stub(f'page=$(sed -n "s/.*page=\\([0-9]*\\)$/\\1/p" <<< "$2")\n'
                  f'if [ "$page" = 2 ] && [ ! -e "{mark}" ]; then touch "{mark}"; cat "{repeat}"; else cat "{pages}/$page.json"; fi\n')
        got = fetch_checks("o/r", commit, gh=gh)
        assert got is not None and len({c["id"] for c in got["check_runs"]}) == 101, got
        # The total changing between pages is retried the same way.
        moved = os.path.join(t, "moved.json")
        json.dump({"total_count": len(many) + 1, "check_runs": many[100:]}, open(moved, "w"))
        gh = stub(f'page=$(sed -n "s/.*page=\\([0-9]*\\)$/\\1/p" <<< "$2")\n'
                  f'if [ "$page" = 2 ]; then cat "{moved}"; else cat "{pages}/$page.json"; fi\n')
        assert fetch_checks("o/r", commit, gh=gh) is None
        md, fails = build_report(good, got, params, ignore=("release",))
        assert any("'extra'" in f for f in fails), fails
        # Only the first page: incomplete, so not certified.
        md, fails = build_report(good, json.load(open(os.path.join(pages, "1.json"))), params, ignore=("release",))
        assert any("incomplete" in f for f in fails), fails
        assert fetch_checks("o/r", commit, gh=stub("exit 1\n")) is None
        assert fetch_checks("o/r", commit, gh=stub('echo \'{"check_runs": null}\'\n')) is None

        # The tag's expected files: anything else fails and isn't attached;
        # another version or commit fails.
        d = make(os.path.join(t, "extra"))
        write(os.path.join(d, "bqpcoin-old-linux"), b"old")
        md, fails = build_report(d, green, params, expect_version="0.1.0", expect_commit=commit)
        assert any("unexpected file" in f and "bqpcoin-old-linux" in f for f in fails), fails
        assert "- [ ] One commit" in md
        assert not any("bqpcoin-old-linux" in f for f in release_files(d, "0.1.0"))
        d = make(os.path.join(t, "older"), version="0.0.9")
        md, fails = build_report(d, green, params, expect_version="0.1.0", expect_commit=commit)
        assert any("no valid x86_64" in f for f in fails) and any("unexpected file" in f for f in fails), fails
        assert release_files(d, "0.1.0") == [os.path.join(d, n) for n in LICENSES]
        md, fails = build_report(good, green, params, expect_version="0.1.0", expect_commit="e" * 40)
        assert any("not the tag's commit" in f for f in fails), fails
        assert build_report(good, green, params, expect_version="0.1.0", expect_commit=commit)[1] == []

        # scripts/assemble_release.sh: a report however broken the inputs,
        # and the attach list holds only the tag's files.
        script = os.path.join(here, "assemble_release.sh")

        def assemble(d, checks, env=None, listing=None, script=script, tag="v0.1.0"):
            checks_file = os.path.join(t, "checks.json")
            with open(checks_file, "w") as f:
                f.write(checks if isinstance(checks, str) else json.dumps(checks))
            listing = listing or os.path.join(t, "attach.txt")
            r = subprocess.run(
                ["bash", script, d, checks_file, tag, commit, listing],
                capture_output=True,
                text=True,
                env=dict(os.environ, **(env or {})),
            )
            return r, read_text(os.path.join(d, "QUALIFICATION.md")) or "", read_text(listing)

        for label, change, checks, ok in [
            ("good", lambda d: None, green, True),
            ("no x86-64 binary, empty checksum", lambda d: (
                os.remove(os.path.join(d, "bqpcoin-0.1.0-x86_64-linux")),
                write(os.path.join(d, arm + ".sha256"), b""),
            ), green, False),
            ("an extra binary", lambda d: write(os.path.join(d, "bqpcoin-old-linux"), b"old"), green, False),
            ("an x86-64 binary that doesn't run", lambda d: write(os.path.join(d, "bqpcoin-0.1.0-x86_64-linux"), b"\x7fELF"), green, False),
            ("check_runs null", lambda d: None, {"check_runs": None}, False),
            ("checks not JSON", lambda d: None, "not json", False),
        ]:
            d = mutated("assemble_" + re.sub(r"\W+", "_", label), change)
            for name in LICENSES:
                os.remove(os.path.join(d, name))
            r, report, listing = assemble(d, checks)
            assert report.startswith("# BQPCoin v0.1.0: release qualification"), (label, r.stderr, report)
            assert (r.returncode == 0) == ok, (label, r.returncode, r.stderr, report)
            assert ("## Automatic checks that failed" in report) == (not ok), (label, report)
            sums = read_text(os.path.join(d, "SHA256SUMS")) or ""
            attached = [os.path.basename(x) for x in (listing or "").split()]
            assert attached[-2:] == ["SHA256SUMS", "QUALIFICATION.md"], (label, attached)
            assert "bqpcoin-old-linux" not in sums and "bqpcoin-old-linux" not in attached, label
            # Assembly itself brings the license files from the source.
            assert set(LICENSES) <= set(attached) and "- [x] License files attached" in report, (label, report)
            # So does the binary's own statement of its network.
            assert ("- [x] Default seeds and minimum chain work" in report) == ("x86-64" not in label), (label, report)
            if ok:
                assert hashlib.sha256(binary("aarch64")).hexdigest() + "  " + arm in sums, sums
                assert len(attached) == 11, attached

        # A version that needs a notice, assembled from this source and from
        # one that has lost it.
        for v in REQUIRED_NOTICES:
            tree = os.path.join(t, "tree-" + v)
            notice = os.path.join("docs", "release-notes", v + ".md")
            tools = [os.path.join("scripts", n) for n in ("assemble_release.sh", "qualification_report.py")]
            for name in (*LICENSES, *tools, notice):
                os.makedirs(os.path.dirname(os.path.join(tree, name)), exist_ok=True)
                shutil.copy(os.path.join(ROOT, name), os.path.join(tree, name))
            for has_it in (True, False):
                if not has_it:
                    os.remove(os.path.join(tree, notice))
                d = make(os.path.join(t, f"assemble-{v}-{has_it}"), version=v)
                r, report, _ = assemble(d, green, script=os.path.join(tree, tools[0]), tag="v" + v)
                assert r.returncode == (0 if has_it else 1), (v, has_it, r.stderr, report)
                assert ("notice is missing" in report) == (not has_it), (v, has_it, report)

        # A producer failing (listing the files, SHA256SUMS, writing the
        # list): no attach list at all, so nothing can be drafted; the report
        # says why; exit 2. Checks are green and the files valid otherwise.
        failing_files = os.path.join(t, "failing_files.py")
        with open(failing_files, "w") as f:
            f.write(
                "import runpy, sys\n"
                "if sys.argv[1] == 'files':\n"
                "    sys.exit(1)\n"
                f"sys.argv[0] = {os.path.abspath(__file__)!r}\n"
                f"runpy.run_path({os.path.abspath(__file__)!r}, run_name='__main__')\n"
            )
        bad_tools = os.path.join(t, "badtools")
        os.makedirs(bad_tools)
        with open(os.path.join(bad_tools, "sha256sum"), "w") as f:
            f.write("#!/usr/bin/env bash\nexit 1\n")
        os.chmod(os.path.join(bad_tools, "sha256sum"), 0o755)
        for label, env, listing, why in [
            ("listing fails", {"QUALIFICATION_REPORT": failing_files}, None, "listing the release files failed"),
            ("sha256sum fails", {"PATH": bad_tools + os.pathsep + os.environ["PATH"]}, None, "computing SHA256SUMS failed"),
            ("list unwritable", {}, os.path.join(t, "no-such-dir", "attach.txt"), "writing the attach list failed"),
        ]:
            d = mutated("producer_" + re.sub(r"\W+", "_", label), lambda d: None)
            stale = listing or os.path.join(t, "attach.txt")
            if not listing:
                write(stale, b"dist/stale\n")
            r, report, got_list = assemble(d, green, env=env, listing=listing)
            assert r.returncode == 2, (label, r.returncode, r.stderr)
            assert got_list is None, (label, got_list)
            assert "## The release could not be assembled" in report and why in report, (label, report)

        # scripts/draft_release.sh against a stub gh: create, refresh a full
        # draft with a partial set (the old ARM64 and license files go, a
        # hand-attached file stays), and refuse a published release.
        draft = os.path.join(here, "draft_release.sh")
        log = os.path.join(t, "gh.log")
        stub(
            'echo "$*" >> "$GHLOG"\n'
            'if [ "$1 $2 $5" = "release view isDraft" ]; then\n'
            '  case "$STATE" in none) exit 1 ;; draft | draft-unlisted) echo true ;; published) echo false ;; esac\n'
            'elif [ "$1 $2 $5" = "release view assets" ]; then\n'
            '  [ "$STATE" = draft-unlisted ] && exit 1\n'
            '  printf "%s\\n" $ASSETS\n'
            'fi\n'
        )
        full = [f"{n}{s}" for n in expected_names("0.1.0") for s in ("", ".sha256", ".buildinfo")] + [*LICENSES, "SHA256SUMS", "QUALIFICATION.md"]
        partial = os.path.join(t, "partial.txt")
        with open(partial, "w") as f:
            f.write("\n".join(f"dist/{n}" for n in full if "aarch64" not in n and n not in LICENSES) + "\n")

        def draft_run(state, assets=(), listing=partial):
            open(log, "w").close()
            env = dict(os.environ, PATH=stub_dir + os.pathsep + os.environ["PATH"], GHLOG=log, STATE=state, ASSETS=" ".join(assets))
            r = subprocess.run(["bash", draft, "v0.1.0-rc.1", listing], capture_output=True, text=True, env=env)
            return r, open(log).read().splitlines()

        writes = ("upload", "edit", "create", "delete-asset")

        r, calls = draft_run("none")
        assert r.returncode == 0 and any(c.startswith("release create v0.1.0-rc.1 --draft --verify-tag --prerelease") for c in calls), calls
        r, calls = draft_run("draft", full + ["notes.pdf"])
        deleted = sorted(c.split()[3] for c in calls if c.startswith("release delete-asset"))
        assert r.returncode == 0 and deleted == sorted(n for n in full if "aarch64" in n or n in LICENSES), calls
        assert not any("notes.pdf" in c for c in calls if "delete-asset" in c)
        assert any(c.startswith("release upload v0.1.0-rc.1 --clobber") for c in calls), calls
        assert any(c.startswith("release edit v0.1.0-rc.1 --notes-file dist/QUALIFICATION.md") for c in calls), calls
        r, calls = draft_run("published", full)
        assert r.returncode != 0 and not any(c.split()[1] in writes for c in calls), calls
        # The draft's assets can't be listed: stop, changing nothing.
        r, calls = draft_run("draft-unlisted", full)
        assert r.returncode != 0 and not any(c.split()[1] in writes for c in calls), calls
        # No attach list (assembly failed): nothing drafted, gh not called.
        r, calls = draft_run("none", listing=os.path.join(t, "absent.txt"))
        assert r.returncode != 0 and calls == [], calls
    assert check_tag("v0.1.0", "0.1.0") is None
    for bad in ("0.1.0", "v0.1.0-rc.1", "v0.1", "v0.1.0 "):
        assert check_tag(bad, "0.1.0"), bad
    assert check_tag("v0.1.0-rc.1", "0.1.0-rc.1") is None
    # The links in this source's own notice, if it has one, work from a
    # release page: they are whole, and those into this repository go to a
    # file and a heading that the version's tag has.
    current = cargo_version(ROOT)
    tree = f"https://github.com/BQPCoin/BQPCoin/blob/v{current}/"
    for link in re.findall(r"\]\(([^)]*)\)", read_text(os.path.join(NOTICES, f"{current}.md")) or ""):
        assert link.startswith("https://"), link
        if "/BQPCoin/BQPCoin/blob/" in link:
            assert link.startswith(tree), link
            path, _, anchor = link[len(tree) :].partition("#")
            headings = re.findall(r"(?m)^#+ (.*)$", read_text(os.path.join(ROOT, path)) or "")
            anchors = [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings]
            assert headings and (not anchor or anchor in anchors), (link, anchors)
    print("qualification_report selftest: OK")


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def main(argv):
    if len(argv) >= 2 and argv[1] == "selftest":
        selftest()
        return 0
    if len(argv) == 3 and argv[1] == "tag":
        why = check_tag(argv[2], cargo_version())
        if why:
            print(f"qualification_report: {why}", file=sys.stderr)
            return 1
        return 0
    if len(argv) == 4 and argv[1] == "ci-settled":
        return 0 if ci_settled(load_json(argv[2]), argv[3]) else 1
    if len(argv) == 5 and argv[1] == "fetch-checks":
        data = fetch_checks(argv[2], argv[3])
        with open(argv[4], "w") as f:
            json.dump(data if data is not None else {"error": "could not fetch every page of check runs"}, f)
        return 0 if data is not None else 1
    if len(argv) == 4 and argv[1] == "files":
        for f in release_files(argv[2], argv[3]):
            print(f)
        return 0
    if len(argv) >= 3 and argv[1] == "report":
        dist, rest = argv[2], argv[3:]
        opts = {}
        while rest:
            if len(rest) < 2 or rest[0] not in ("--checks", "--params", "--repo", "--ignore", "--expect-version", "--expect-commit"):
                print(__doc__, file=sys.stderr)
                return 2
            opts[rest[0]] = rest[1]
            rest = rest[2:]
        checks = load_json(opts["--checks"]) if "--checks" in opts else None
        params = read_text(opts["--params"]) if "--params" in opts else None
        ignore = tuple(n for n in opts.get("--ignore", "").split(",") if n)
        md, failures = build_report(
            dist,
            checks,
            params,
            opts.get("--repo", "BQPCoin/BQPCoin"),
            ignore,
            expect_version=opts.get("--expect-version"),
            expect_commit=opts.get("--expect-commit"),
        )
        sys.stdout.write(md)
        return 1 if failures else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
