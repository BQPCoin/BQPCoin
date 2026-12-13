#!/usr/bin/env python3
"""Release qualification report for a BQPCoin release candidate.

Standard library only. Used by .github/workflows/release.yml:

  qualification_report.py tag TAG
      Fails unless TAG is "v" followed by Cargo.toml's version.

  qualification_report.py report DIST [--checks CHECKS.json] [--params PARAMS.txt]
                                      [--repo OWNER/REPO] [--ignore NAME,...]
      Writes a Markdown report to stdout from the release directory DIST
      (each binary's .sha256 and .buildinfo, as scripts/reproducible_build.sh
      writes them), the CI check runs on the release commit (the GitHub
      API's check-runs JSON) and `bqpcoin params` from one of the binaries.
      Check runs named in --ignore (the release job itself, still running)
      are left out; any other check run that isn't a success, including
      one still running, fails the CI check. Exits 1 if an automatic check
      fails; the report is written either way.

  qualification_report.py selftest
      Runs the report against synthetic inputs, good and bad.

The report separates what is checked automatically from the gates a person
signs off: the hosted testnet rehearsal, independent rebuilds, the testnet
seeds and the open problems. A draft release is never published by CI.
"""

import json
import os
import re
import sys
import tempfile
import tomllib

ARCHES = ("x86_64", "aarch64")


def cargo_version(root="."):
    with open(os.path.join(root, "Cargo.toml"), "rb") as f:
        return tomllib.load(f)["package"]["version"]


def check_tag(tag, version):
    """None if the tag names this version, else the reason it doesn't."""
    if tag != "v" + version:
        return f"tag {tag!r} does not match Cargo.toml version {version!r} (want 'v{version}')"
    return None


def read_buildinfo(path):
    info = {}
    with open(path) as f:
        for line in f:
            key, sep, value = line.partition(":")
            if sep and key.strip():
                info.setdefault(key.strip(), value.strip())
    return info


def collect(dist):
    """The binaries in DIST: name -> buildinfo, with the checksum file's
    hash under 'sha256_file'."""
    out = {}
    for entry in sorted(os.listdir(dist)):
        if not entry.endswith(".buildinfo"):
            continue
        name = entry[: -len(".buildinfo")]
        info = read_buildinfo(os.path.join(dist, entry))
        sums = os.path.join(dist, name + ".sha256")
        if os.path.exists(sums):
            with open(sums) as f:
                info["sha256_file"] = f.read().split()[0]
        info["present"] = os.path.exists(os.path.join(dist, name))
        out[name] = info
    return out


def seeds_by_network(params_text):
    """Network name -> default seed count, from `bqpcoin params`."""
    seeds, network = {}, None
    for line in params_text.splitlines():
        if line and not line.startswith(" "):
            network = line.strip()
        m = re.match(r"\s+default seeds:\s+(\d+)", line)
        if m and network:
            seeds[network] = int(m.group(1))
    return seeds


def build_report(dist, checks=None, params_text=None, repo="davidmdrpi/BQPCoin", ignore=()):
    """(markdown, failures)."""
    bins = collect(dist)
    failures = []
    commits = {b.get("commit") for b in bins.values()}
    versions = {b.get("version") for b in bins.values()}
    commit = next(iter(commits)) if len(commits) == 1 else None
    version = next(iter(versions)) if len(versions) == 1 else None
    if not bins:
        failures.append("no binaries in the release directory")
    if len(commits) > 1:
        failures.append(f"binaries from different commits: {sorted(map(str, commits))}")
    if len(versions) > 1:
        failures.append(f"binaries of different versions: {sorted(map(str, versions))}")
    for arch in ARCHES:
        if not any(n.endswith(f"-{arch}-linux") for n in bins):
            failures.append(f"no {arch} binary")
    for name, b in bins.items():
        if not b["present"]:
            failures.append(f"{name}: binary missing")
        if b.get("sha256_file") != b.get("sha256"):
            failures.append(f"{name}: .sha256 and .buildinfo disagree")
        if not b.get("reproduced", "").startswith("yes"):
            failures.append(f"{name}: not built twice and compared")
        if b.get("commit") != commit:
            failures.append(f"{name}: commit differs")

    lines = [f"# BQPCoin {('v' + version) if version else '(unknown version)'}: release qualification", ""]
    lines.append(f"Commit `{commit or 'unknown'}`.")
    toolchains = sorted({b.get("rustc release", "unknown") for b in bins.values()})
    lines.append(f"Rust {', '.join(toolchains)}; rustflags as in `.cargo/config.toml`, paths remapped.")
    lines += ["", "## Binaries", "", "| File | SHA-256 | glibc at least | Built twice, identical |", "|---|---|---|---|"]
    for name, b in bins.items():
        lines.append(
            f"| `{name}` | `{b.get('sha256', '?')}` | {b.get('glibc') or 'unknown'} | "
            f"{'yes' if b.get('reproduced', '').startswith('yes') else 'no'} |"
        )
    lines += [
        "",
        "## Verifying a download",
        "",
        "```bash",
        "sha256sum -c SHA256SUMS --ignore-missing",
        "```",
        "",
        "```bash",
        f"gh attestation verify bqpcoin-{version or 'VERSION'}-x86_64-linux --repo {repo}",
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

    item(not any("binary" in f for f in failures), f"Binaries for {' and '.join(ARCHES)}, each with matching checksum and build info")
    item(not any("built twice" in f for f in failures), "Each binary built twice in different directories on its runner, byte-identical")
    item(len(commits) == 1 and len(versions) == 1, "One commit and one version across all binaries")
    if checks is None:
        failures.append("no CI results for the commit")
        item(False, "CI on this commit: not recorded")
    else:
        runs = [
            c
            for c in checks.get("check_runs", [])
            if c.get("head_sha", commit) == commit and c.get("name") not in ignore
        ]
        names = {}
        for c in runs:
            names.setdefault(c.get("name"), []).append(c.get("conclusion"))
        bad = sorted(n for n, cs in names.items() if any(x != "success" for x in cs))
        if not runs:
            failures.append("no CI check runs for the commit")
        if bad:
            failures.append(f"CI not green: {', '.join(bad)}")
        item(bool(runs) and not bad, f"CI on this commit: {len(runs)} check run{'' if len(runs) == 1 else 's'}, all successful" if runs and not bad
             else f"CI on this commit: {'none recorded' if not runs else 'not green: ' + ', '.join(bad)}")
        for n in sorted(names):
            lines.append(f"  - {n}: {', '.join(str(x) for x in names[n])}")
    lines += ["", "## Signed off by a person before publishing", ""]
    seeds = seeds_by_network(params_text) if params_text else {}
    test_seeds = seeds.get("bqpcoin-testnet-1")
    lines.append(
        "- [ ] **Hosted testnet rehearsal** (ARCHITECTURE §5c): five independently hosted nodes on this build; "
        "`scripts/evidence.py report` passes on the collected evidence. Link the report here."
    )
    lines.append("- [ ] **Independent rebuild**: someone other than CI rebuilt at least one binary and matched its SHA-256.")
    lines.append(
        f"- [ ] **Testnet seeds**: {test_seeds if test_seeds is not None else 'unknown'} default seed(s) in this build"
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
    def make(dist, arches=ARCHES, reproduced=True, commit="c" * 40, tamper=None):
        os.makedirs(dist, exist_ok=True)
        for arch in arches:
            name = f"bqpcoin-0.1.0-{arch}-linux"
            open(os.path.join(dist, name), "wb").write(arch.encode())
            digest = ("a" if arch == "x86_64" else "b") * 64
            open(os.path.join(dist, name + ".sha256"), "w").write(f"{digest}  {name}\n")
            sha = "f" * 64 if tamper == arch else digest
            open(os.path.join(dist, name + ".buildinfo"), "w").write(
                f"name:              {name}\nsha256:            {sha}\ncommit:            {commit}\n"
                f"version:           0.1.0\nreproduced:        {'yes (two builds)' if reproduced else 'not checked'}\n"
                f"glibc:             2.34\nrustc release: 1.97.0\n"
            )

    green = {"check_runs": [{"name": n, "head_sha": "c" * 40, "conclusion": "success"} for n in ("test", "arm64")]}
    params = "bqpcoin-main\n  default seeds:     0\nbqpcoin-testnet-1\n  default seeds:     2\n"
    with tempfile.TemporaryDirectory() as t:
        good = os.path.join(t, "good")
        make(good)
        md, fails = build_report(good, green, params)
        assert fails == [], fails
        assert "- [x] CI on this commit: 2 check runs" in md and "2 default seed(s)" in md, md
        assert "aaaaaaaa" in md and "glibc" in md
        assert "Rust 1.97.0;" in md, md

        cases = {
            "one arch": (dict(arches=("x86_64",)), green, "no aarch64 binary"),
            "not reproduced": (dict(reproduced=False), green, "not built twice"),
            "sha mismatch": (dict(tamper="aarch64"), green, "disagree"),
            "red CI": ({}, {"check_runs": green["check_runs"] + [{"name": "msrv", "head_sha": "c" * 40, "conclusion": "failure"}]}, "CI not green: msrv"),
            "no CI": ({}, None, "no CI results"),
            "CI for another commit": ({}, {"check_runs": [{"name": "test", "head_sha": "d" * 40, "conclusion": "success"}]}, "no CI check runs"),
            "CI still running": ({}, {"check_runs": green["check_runs"] + [{"name": "msrv", "head_sha": "c" * 40, "conclusion": None}]}, "CI not green: msrv"),
        }
        for label, (kw, checks, want) in cases.items():
            d = os.path.join(t, label.replace(" ", "_"))
            make(d, **kw)
            _, fails = build_report(d, checks, params)
            assert any(want in f for f in fails), (label, fails)
        # Two commits.
        d = os.path.join(t, "mixed")
        make(d, arches=("x86_64",))
        make(d, arches=("aarch64",), commit="e" * 40)
        _, fails = build_report(d, green, params)
        assert any("different commits" in f for f in fails), fails
        # The release job itself, still running, is ignored when named.
        running = {"check_runs": green["check_runs"] + [{"name": "release", "head_sha": "c" * 40, "conclusion": None}]}
        assert build_report(good, running, params, ignore=("release",))[1] == []
        assert any("CI not green: release" in f for f in build_report(good, running, params)[1])
        # No seeds: the gate says how to connect.
        md, _ = build_report(good, green, params.replace("     2", "     0"))
        assert "`--seed NODEID@HOST:PORT`" in md
    assert check_tag("v0.1.0", "0.1.0") is None
    for bad in ("0.1.0", "v0.1.0-rc.1", "v0.1", "v0.1.0 "):
        assert check_tag(bad, "0.1.0"), bad
    assert check_tag("v0.1.0-rc.1", "0.1.0-rc.1") is None
    print("qualification_report selftest: OK")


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
    if len(argv) >= 3 and argv[1] == "report":
        dist, rest = argv[2], argv[3:]
        opts = {}
        while rest:
            if len(rest) < 2 or rest[0] not in ("--checks", "--params", "--repo", "--ignore"):
                print(__doc__, file=sys.stderr)
                return 2
            opts[rest[0]] = rest[1]
            rest = rest[2:]
        checks = json.load(open(opts["--checks"])) if "--checks" in opts else None
        params = open(opts["--params"]).read() if "--params" in opts else None
        ignore = tuple(n for n in opts.get("--ignore", "").split(",") if n)
        md, failures = build_report(dist, checks, params, opts.get("--repo", "davidmdrpi/BQPCoin"), ignore)
        sys.stdout.write(md)
        return 1 if failures else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
