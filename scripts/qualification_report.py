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
version; and every required CI job finished successfully on the commit
(any other check run, except those --ignore names, must also have
succeeded). The gates a person signs off follow: the hosted testnet
rehearsal, an independent rebuild, the testnet seeds, scope and the open
problems. A draft release is never published by CI.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

ARCHES = ("x86_64", "aarch64")
# The jobs of .github/workflows/ci.yml, each of which must pass on the
# release commit.
REQUIRED_CI = ("test", "msrv", "parallel", "arm64", "reproducible")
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


def collect(dist):
    """Every binary named by a file in DIST (the binary, its .sha256 or its
    .buildinfo): name -> {"arch", "version", "commit", "sha256", "glibc",
    "rustc", "files_ok", "reproduced", "problems"}. Never raises on missing
    or malformed files; they become problems."""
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
            "files_ok": files_ok,
            "reproduced": reproduced,
            "problems": problems,
        }
    return out


def _runs(checks, commit, ignore=()):
    if not isinstance(checks, dict):
        return []
    return [
        c
        for c in checks.get("check_runs", [])
        if isinstance(c, dict) and c.get("head_sha") == commit and c.get("name") not in ignore
    ]


def ci_settled(checks, commit, required=REQUIRED_CI):
    """Whether every required job has a check run on the commit and all of
    them have finished."""
    runs = _runs(checks, commit)
    for name in required:
        mine = [c for c in runs if c.get("name") == name]
        if not mine or any(c.get("status") != "completed" for c in mine):
            return False
    return True


def check_ci(checks, commit, required=REQUIRED_CI, ignore=()):
    """(ok, detail lines, problems)."""
    if not isinstance(checks, dict) or "check_runs" not in checks:
        return False, [], ["no CI results for the commit"]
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


def seeds_by_network(params_text):
    """Network name -> default seed count, from `bqpcoin params`."""
    seeds, network = {}, None
    for line in (params_text or "").splitlines():
        if line and not line.startswith(" "):
            network = line.strip()
        m = re.match(r"\s+default seeds:\s+(\d+)", line)
        if m and network:
            seeds[network] = int(m.group(1))
    return seeds


def build_report(dist, checks=None, params_text=None, repo="davidmdrpi/BQPCoin", ignore=(), required=REQUIRED_CI):
    """(markdown, failures)."""
    bins = collect(dist)
    failures = []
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
    ci_ok, ci_lines, ci_problems = check_ci(checks, commit, required, ignore) if commit else (False, [], ["no single commit to check CI for"])
    failures += ci_problems

    files_ok = bool(bins) and not missing and all(b["files_ok"] for b in bins.values())
    reproduced = bool(bins) and all(b["reproduced"] for b in bins.values())
    lines = [f"# BQPCoin {('v' + version) if version else '(unknown version)'}: release qualification", ""]
    lines.append(f"Commit `{commit or 'unknown'}`.")
    toolchains = sorted({b["rustc"] or "unknown" for b in bins.values()}) or ["unknown"]
    lines.append(f"Rust {', '.join(toolchains)}; rustflags as in `.cargo/config.toml`, paths remapped.")
    lines += ["", "## Binaries", "", "| File | SHA-256 of the file | glibc at least | Files agree | Built twice, identical |", "|---|---|---|---|---|"]
    for name, b in bins.items():
        lines.append(
            f"| `{name}` | `{b['sha256'] or 'none'}` | {b['glibc'] or 'unknown'} | "
            f"{'yes' if b['files_ok'] else 'no'} | {'yes' if b['reproduced'] else 'no'} |"
        )
    tag = f"refs/tags/v{version}" if version else "refs/tags/vVERSION"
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
        "## Checked automatically",
        "",
    ]

    def item(ok, text):
        lines.append(f"- [{'x' if ok else ' '}] {text}")

    item(files_ok, f"Binaries for {' and '.join(ARCHES)}: each file's own SHA-256 matches its .sha256 and .buildinfo")
    item(reproduced, "Each binary built twice in different directories on its runner, byte-identical")
    item(one, "One commit and one version across all binaries")
    item(ci_ok, f"CI on this commit: the required jobs ({', '.join(required)}) and every other check run successful")
    lines += ci_lines
    lines += ["", "## Signed off by a person before publishing", ""]
    test_seeds = seeds_by_network(params_text).get("bqpcoin-testnet-1")
    lines.append(
        "- [ ] **Hosted testnet rehearsal** (ARCHITECTURE §5c): five independently hosted nodes on this build; "
        "`scripts/evidence.py report` passes on the collected evidence. Link the report here."
    )
    lines.append("- [ ] **Independent rebuild**: someone other than CI rebuilt at least one binary and matched its SHA-256.")
    lines.append(
        f"- [ ] **Testnet seeds**: {test_seeds if test_seeds is not None else 'unknown (params not read)'} default seed(s) in this build"
        + (" (none: nodes need `--seed NODEID@HOST:PORT`; say so in the release notes)." if test_seeds == 0 else ".")
    )
    lines.append(
        "- [ ] **Scope**: a testnet release. Mainnet is not launched (its retarget rule and genesis target are open, "
        "ARCHITECTURE §4 and §8), and BTC claims stay disabled."
    )
    lines.append("- [ ] **Open problems** (ARCHITECTURE §8) reviewed for anything this release changes.")
    if failures:
        lines += ["", "## Automatic checks that failed", ""] + [f"- {f}" for f in failures]
    return "\n".join(lines) + "\n", failures


def selftest():
    commit = "c" * 40

    def make(dist, arches=ARCHES, reproduced=True, commit=commit, version="0.1.0"):
        os.makedirs(dist, exist_ok=True)
        for arch in arches:
            name = f"bqpcoin-{version}-{arch}-linux"
            body = f"binary for {arch}".encode()
            open(os.path.join(dist, name), "wb").write(body)
            digest = hashlib.sha256(body).hexdigest()
            open(os.path.join(dist, name + ".sha256"), "w").write(f"{digest}  {name}\n")
            open(os.path.join(dist, name + ".buildinfo"), "w").write(
                f"name:              {name}\nsha256:            {digest}\ncommit:            {commit}\n"
                f"version:           {version}\nreproduced:        {'yes (two builds)' if reproduced else 'not checked'}\n"
                f"glibc:             2.34\nrustc release: 1.97.0\n"
            )
        return dist

    def run(name, conclusion="success", status="completed", sha=commit):
        return {"name": name, "head_sha": sha, "status": status, "conclusion": conclusion if status == "completed" else None}

    green = {"check_runs": [run(n) for n in REQUIRED_CI] + [run("build (ubuntu-24.04)")]}
    params = "bqpcoin-main\n  default seeds:     0\nbqpcoin-testnet-1\n  default seeds:     2\n"
    arm = "bqpcoin-0.1.0-aarch64-linux"
    with tempfile.TemporaryDirectory() as t:
        good = make(os.path.join(t, "good"))
        md, fails = build_report(good, green, params)
        assert fails == [], fails
        assert md.count("- [x]") == 4 and "2 default seed(s)" in md and "Rust 1.97.0;" in md, md
        assert hashlib.sha256(b"binary for x86_64").hexdigest() in md
        assert f"--source-digest {commit} --source-ref refs/tags/v0.1.0" in md

        def mutated(label, change):
            d = make(os.path.join(t, label))
            change(d)
            return d

        def write(path, data):
            with open(path, "wb") as f:
                f.write(data)

        bad_dists = {
            "zero-byte binary": lambda d: write(os.path.join(d, arm), b""),
            "binary changed only": lambda d: write(os.path.join(d, arm), b"something else"),
            "binary missing": lambda d: os.remove(os.path.join(d, arm)),
            "empty checksum": lambda d: write(os.path.join(d, arm + ".sha256"), b""),
            "checksum for another file": lambda d: write(
                os.path.join(d, arm + ".sha256"),
                f"{hashlib.sha256(b'binary for aarch64').hexdigest()}  other\n".encode(),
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
        # No seeds: the gate says how to connect.
        md, _ = build_report(good, green, params.replace("     2", "     0"))
        assert "`--seed NODEID@HOST:PORT`" in md

        # scripts/assemble_release.sh: a report however broken the inputs.
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assemble_release.sh")
        checks_file = os.path.join(t, "checks.json")
        json.dump(green, open(checks_file, "w"))
        for label, change, ok in [
            ("good", lambda d: None, True),
            ("no x86-64 binary, empty checksum", lambda d: (
                os.remove(os.path.join(d, "bqpcoin-0.1.0-x86_64-linux")),
                write(os.path.join(d, arm + ".sha256"), b""),
            ), False),
        ]:
            d = mutated("assemble_" + label.replace(" ", "_").replace(",", ""), change)
            r = subprocess.run(["bash", script, d, checks_file, "davidmdrpi/BQPCoin"], capture_output=True, text=True)
            report = read_text(os.path.join(d, "QUALIFICATION.md")) or ""
            assert report.startswith("# BQPCoin v0.1.0: release qualification"), (label, r.stderr, report)
            assert (r.returncode == 0) == ok, (label, r.returncode, r.stderr, report)
            assert ("## Automatic checks that failed" in report) == (not ok), (label, report)
            sums = read_text(os.path.join(d, "SHA256SUMS"))
            assert sums is not None, label
            if ok:
                assert hashlib.sha256(b"binary for aarch64").hexdigest() + "  " + arm in sums, sums
    assert check_tag("v0.1.0", "0.1.0") is None
    for bad in ("0.1.0", "v0.1.0-rc.1", "v0.1", "v0.1.0 "):
        assert check_tag(bad, "0.1.0"), bad
    assert check_tag("v0.1.0-rc.1", "0.1.0-rc.1") is None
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
    if len(argv) >= 3 and argv[1] == "report":
        dist, rest = argv[2], argv[3:]
        opts = {}
        while rest:
            if len(rest) < 2 or rest[0] not in ("--checks", "--params", "--repo", "--ignore"):
                print(__doc__, file=sys.stderr)
                return 2
            opts[rest[0]] = rest[1]
            rest = rest[2:]
        checks = load_json(opts["--checks"]) if "--checks" in opts else None
        params = read_text(opts["--params"]) if "--params" in opts else None
        ignore = tuple(n for n in opts.get("--ignore", "").split(",") if n)
        md, failures = build_report(dist, checks, params, opts.get("--repo", "davidmdrpi/BQPCoin"), ignore)
        sys.stdout.write(md)
        return 1 if failures else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
