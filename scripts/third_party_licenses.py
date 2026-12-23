#!/usr/bin/env python3
"""THIRD-PARTY-LICENSES.txt: the licenses of the third-party code in the
release binaries. Every release attaches it (scripts/assemble_release.sh).

    python3 scripts/third_party_licenses.py            # write the file
    python3 scripts/third_party_licenses.py --check    # fail if it is stale
    python3 scripts/third_party_licenses.py selftest

It covers every crate the release binaries are built from, on both release
architectures (normal dependencies; procedural macros count, since they
write code into the binary; dev- and build-dependencies don't), and Rust's
standard library with the crates inside it, which Cargo.lock doesn't show.

The texts come from the packages themselves: every license, notice and
copyright file each one ships, and every comment in its source files that
holds a copyright notice, since code copied from elsewhere often keeps its
license there and nowhere else.

The files must hold every word of a license the package offers: a notice, a
file that only names a license, or part of a text isn't enough. A package
without that is accepted only if it offers Apache-2.0, whose text names no
copyright holder; anything else stops here, for a person to look at.

Needs the release toolchain (RELEASE_TOOLCHAIN in .github/workflows/
release.yml) with its rust-src component, and the crates' sources (cargo
downloads any it lacks). Regenerate it after changing a dependency or the
toolchain; CI's `reproducible` job runs --check.
"""

import difflib
import html
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = "THIRD-PARTY-LICENSES.txt"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
# The terms of each license a package may rely on, besides MIT's and
# Apache-2.0's: NAME.txt, or NAME_*.txt for another wording. A dependency
# with any other stops here until a person has read its terms and added them.
TERMS = os.path.join(ROOT, "scripts", "license_terms")
LICENSE_FILE = re.compile(r"((un)?licen[cs]e|copying|copyright|notice)s?([-_.].*)?", re.I)
APACHE_URL = re.compile(r"https?://www\.apache\.org/licenses/(LICENSE-2\.0)?")
# A copy of a standard license may add a copyright notice. More than this
# many characters is something else, so the whole text is printed.
MAX_NOTICE = 600

SOURCE_FILE = re.compile(r".*\.(rs|c|h|s|asm|inc)", re.I)
# Directories of a package whose files aren't part of its library.
NOT_LIBRARY = ("benches", "examples", "tests")
# A module kept outside the directory of the file that names it.
ELSEWHERE = re.compile(r'#\[[^\]]*\bpath\s*=\s*"(\.\./[^"\n]+)"')
# A comment that starts a line, /* to */ or a run of //, # or ; lines, and
# what marks each of its lines as one.
COMMENT = re.compile(r"^[ \t]*(?:/\*.*?\*/|(?://|#(?=\s)|;)[^\n]*(?:\n[ \t]*(?://|#(?=\s)|;)[^\n]*)*)", re.M | re.S)
MARK = re.compile(r"^[ \t]*(?://[/!]?|/\*+!?|\*+/|\*+|#+|;+)? ?|[ \t]*\*+/[ \t]*$", re.M)
COPYRIGHT = re.compile(r"(?<![\w/])copyrights?(?![\w/])|SPDX-FileCopyrightText|\(c\)\s*\d{4}|©", re.I)
LEGAL = re.compile(COPYRIGHT.pattern + r"|licen[cs]", re.I)
# The header with which a file offers a choice of licenses that includes MIT
# and Apache-2.0, whose texts are always printed.
POINTER = re.compile(
    r"(See the COPYRIGHT file at the top-level directory of this distribution and at \S+/COPYRIGHT>?\. )?"
    r"Licensed under .{,200}?Apache License, Version 2\.0.{,200}? MIT license .{,100}?, at your option\. "
    r"This file may not be copied, modified, or distributed except according to those terms\.".replace(" ", r"\s+"),
    re.S,
)


def fail(why):
    sys.exit(f"third_party_licenses: {why}")


def read(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return f.read()


# --- License texts -------------------------------------------------------


def words(text):
    """(word, start, end) for each word of TEXT, evening out the ways copies
    of one license differ without differing in meaning."""
    out = []
    for m in re.finditer(r"\S+", text):
        w = APACHE_URL.sub("apache.org/licenses", m.group())
        out.append((w.translate(str.maketrans("{}“”", '[]""')), m.start(), m.end()))
    return out


def plain(text):
    return [w for w, _, _ in words(text)]


def find(needle, haystack):
    """Where the list NEEDLE starts in HAYSTACK, or None."""
    n = len(needle)
    return next((i for i in range(len(haystack) - n + 1) if haystack[i : i + n] == needle), None)


class Standard:
    """The two licenses most crates use. Their texts are printed once; each
    crate keeps only what its own copies add: the copyright notice."""

    TITLE = re.compile(r"\W*(the )?mit license( \(mit\))?\W*", re.I)
    BLANK = "Copyright [yyyy] [name of copyright owner]".split()

    def __init__(self, mit, apache):
        self.mit = mit[mit.index("Permission is hereby granted") :].strip()
        end = "END OF TERMS AND CONDITIONS"
        cut = apache.index(end) + len(end)
        self.apache, self.appendix = apache[:cut].strip("\n"), plain(apache[cut:])
        self.blank = find(self.BLANK, self.appendix)

    def notice(self, text):
        """(license, notice lines) if TEXT is a copy of MIT or Apache-2.0,
        (None, notice lines) if it only offers a choice of them, else None."""
        have = words(text)
        only = [w for w, _, _ in have]
        around = [(None, text[: m.start()], text[m.end() :]) for m in POINTER.finditer(text)][:1]
        for name, terms in (("Apache-2.0", self.apache), ("MIT", self.mit)):
            want = plain(terms)
            i = find(want, only)
            if i is not None:
                after = text[have[i + len(want) - 1][2] :]
                around.append((name, text[: have[i][1]], self.filled_in(after) if name == "Apache-2.0" else after))
        for name, before, after in around:
            lines = [ln.strip() for ln in (before + "\n" + after).splitlines()]
            lines = [ln for ln in lines if ln and not self.TITLE.fullmatch(ln)]
            if sum(map(len, lines)) <= MAX_NOTICE:
                return name, lines
        return None

    def filled_in(self, after):
        """What a copy's text AFTER the Apache terms adds to the standard
        appendix, which says how to apply the license: usually nothing, or
        the copyright line filled in."""
        have = words(after)
        only = [w for w, _, _ in have]
        if find(only, self.appendix) is not None:
            return ""
        head, tail = self.appendix[: self.blank], self.appendix[self.blank + len(self.BLANK) :]
        if only[-len(tail) :] != tail:
            return after
        rest = have[: -len(tail)]
        if only[: len(head)] == head:
            rest = rest[len(head) :]
        return after[rest[0][1] : rest[-1][2]] if rest else ""


def choices(expression):
    """The ways to meet a license EXPRESSION, any one of which will do: a set
    of sets of licenses."""
    tokens = re.findall(r"[()]|[^\s()]+", expression.replace("/", " OR "))

    def either():
        ways = both()
        while tokens and tokens[0] == "OR":
            tokens.pop(0)
            ways = ways | both()
        return ways

    def both():
        ways = one()
        while tokens and tokens[0] == "AND":
            tokens.pop(0)
            more = one()
            ways = {a | b for a in ways for b in more}
        return ways

    def one():
        name = tokens.pop(0)
        if name == "(":
            ways = either()
            tokens.pop(0)
            return ways
        if tokens and tokens[0] == "WITH":
            name = " ".join([name, tokens.pop(0), tokens.pop(0)])
        return {frozenset([name])}

    try:
        ways = either()
    except IndexError:
        tokens.append("")
    if tokens:
        fail(f"can't read the license expression {expression!r}")
    return ways


def source_files(directory, within):
    """{path: text} for the source files under DIRECTORY, except its tests,
    examples and benches, and wherever a #[path] in them leads WITHIN."""
    out, todo = {}, [directory]
    while todo:
        for base, dirs, files in os.walk(todo.pop()):
            if base == directory:
                dirs[:] = [d for d in dirs if d not in NOT_LIBRARY]
            for path in (os.path.join(base, f) for f in files if SOURCE_FILE.fullmatch(f)):
                if path not in out:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        out[path] = f.read()
                    places = [os.path.dirname(os.path.normpath(os.path.join(base, p))) for p in ELSEWHERE.findall(out[path])]
                    todo += [d for d in places if os.path.commonpath([d, within]) == within]
    return out


def source_notices(directory, within=None):
    """[(path WITHIN, text)] for each comment that holds a copyright notice
    in DIRECTORY's source files, from the paragraph that first mentions a
    copyright or a license."""
    within = within or directory
    out = []
    for path, source in sorted(source_files(directory, within).items()):
        if not COPYRIGHT.search(source):
            continue
        for m in COMMENT.finditer(source):
            text = "\n".join(ln.rstrip() for ln in MARK.sub("", m.group()).splitlines())
            if COPYRIGHT.search(text):
                start = text.rfind("\n\n", 0, LEGAL.search(text).start())
                out.append((os.path.relpath(path, within), text[max(start, 0) :].strip("\n")))
    return out


def license_files(directory, skip=()):
    """[(path in DIRECTORY, text)] for each license file under it."""
    out = []
    for base, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for f in sorted(files):
            if LICENSE_FILE.fullmatch(f) and not f.endswith(".rs"):
                out.append((os.path.relpath(os.path.join(base, f), directory), read(base, f)))
    return out


class Texts:
    """The license texts, each printed once and numbered."""

    def __init__(self, standard):
        self.standard = standard
        self.titles = ["Apache-2.0", "MIT"]
        self.bodies = [standard.apache, standard.mit]
        self.keys = {"Apache-2.0": 1, "MIT": 2}
        self.terms = [("Apache-2.0", plain(standard.apache)), ("MIT", plain(standard.mit))]
        self.terms += [(re.split(r"_|\.txt$", f)[0], plain(read(TERMS, f))) for f in sorted(os.listdir(TERMS))]

    def held(self, text):
        """The licenses whose terms are in TEXT, every word of them."""
        have = plain(text)
        return {name for name, terms in self.terms if find(terms, have) is not None}

    def add(self, title, text):
        """TEXT's (number, notice lines). The number is None if TEXT only
        offers a choice of licenses that includes the first two."""
        got = self.standard.notice(text)
        if got:
            return self.keys.get(got[0]), got[1]
        key = " ".join(plain(text))
        if key not in self.keys:
            self.titles.append(title)
            self.bodies.append("\n".join(ln.rstrip() for ln in text.strip("\n").splitlines()))
            self.keys[key] = len(self.titles)
        return self.keys[key], []


def entry(name, expression, files, sources, texts, extra=(), note=""):
    """The lines for one package, from its license FILES and the notices in
    its SOURCES, with NOTE added to its license EXPRESSION."""
    numbers, notices, held = set(), [], set()
    for path, text in [*files, *sources]:
        n, lines = texts.add(f"{path} of {name}", text)
        numbers |= {n} if n else {1, 2}
        notices += [ln for ln in lines if ln not in notices]
    # A source file's license is that file's, not the package's.
    for _, text in files:
        held |= texts.held(text)
    ways = choices(expression)
    if not any(way <= held for way in ways):
        if {"Apache-2.0"} not in ways:
            fail(f"{name} ({expression}): no license file in it holds the whole text of a license it offers, in a wording this script knows. Settle its license first (docs/RELEASE.md, \"License files\")")
        numbers.add(texts.keys["Apache-2.0"])
        notices.append("(no license text in the package; used under Apache-2.0)")
    of = "text" if len(numbers) == 1 else "texts"
    lines = [f"{expression}{note}; {of} {', '.join(map(str, sorted(numbers)))}", *extra, *notices]
    return "\n".join([name] + ["    " + ln for ln in lines])


# --- Packages ------------------------------------------------------------


def cargo(*args, env=None):
    r = subprocess.run(["cargo", *args], capture_output=True, text=True, cwd=ROOT, env=dict(os.environ, **(env or {})))
    if r.returncode != 0:
        fail(f"cargo {args[0]} failed:\n{r.stderr}")
    return r.stdout


def packages(manifest, *options, env=None):
    """cargo's metadata for each package the crate at MANIFEST is built from
    on a release target."""
    where = ("--manifest-path", manifest, "--locked", *options)
    known = {(p["name"], p["version"]): p for p in json.loads(cargo("metadata", "--format-version", "1", *where, env=env))["packages"]}
    used = set()
    for target in TARGETS:
        tree = cargo("tree", "-e", "normal", "--target", target, "--prefix", "none", "--format", "{p}", *where, env=env)
        used |= {(p[0], p[1].removeprefix("v")) for p in map(str.split, tree.splitlines()) if p}
    return [known[k] for k in sorted(used)]


def package(p, texts):
    """The lines for the package that cargo's metadata P describes."""
    name = f"{p['name']} {p['version']}"
    if not p["license"]:
        fail(f"{name} names no license in its Cargo.toml: find its license first")
    directory = os.path.dirname(p["manifest_path"])
    return entry(name, p["license"], license_files(directory), source_notices(directory), texts)


def in_tree(page):
    """[(file or directory, license, copyright lines)]: what the toolchain's
    COPYRIGHT-library.html says of the standard library's own files."""
    part = page[page.index('id="in-tree-files"') : page.index('id="out-of-tree-dependencies"')]
    out = []
    for key, value in re.findall(r"(File/Directory|License|Copyright):\s*(.+)", html.unescape(re.sub(r"<[^>]+>", "", part))):
        if key == "File/Directory":
            out.append([value.strip(), None, []])
        elif key == "License":
            out[-1][1] = value.strip()
        else:
            out[-1][2].append("Copyright " + value.strip())
    if not out or any(lic is None for _, lic, _ in out):
        fail("can't read the toolchain's COPYRIGHT-library.html")
    return out


def rust_toolchain():
    """(version, sysroot) of rustc, which must be the release toolchain."""
    want = re.search(r'^\s*RELEASE_TOOLCHAIN:\s*"(.+)"', read(ROOT, ".github/workflows/release.yml"), re.M).group(1)
    rustc = lambda *a: subprocess.run(["rustc", *a], capture_output=True, text=True, check=True, cwd=ROOT).stdout
    have = re.search(r"^release: (\S+)", rustc("-vV"), re.M).group(1)
    if have != want:
        fail(f"this is Rust {have}; releases are built with {want} (rustup run {want} python3 {sys.argv[0]})")
    return have, rustc("--print", "sysroot").strip()


def generate():
    texts = Texts(Standard(read(ROOT, "LICENSE-MIT"), read(ROOT, "LICENSE-APACHE")))
    crates = [package(p, texts) for p in packages(os.path.join(ROOT, "Cargo.toml")) if p["source"]]

    version, sysroot = rust_toolchain()
    library = os.path.join(sysroot, "lib/rustlib/src/rust/library")
    if not os.path.isdir(os.path.join(library, "vendor")):
        fail(f"needs the standard library's source: rustup component add rust-src --toolchain {version}")
    # With the features the distributed library is built with.
    std = packages(
        os.path.join(library, "std/Cargo.toml"),
        "--features", "backtrace,panic-unwind",
        "--offline",
        "--config", 'source.crates-io.replace-with="vendored"',
        "--config", f"source.vendored.directory={json.dumps(os.path.join(library, 'vendor'))}",
        env={"RUSTC_BOOTSTRAP": "1"},
    )
    docs = os.path.join(sysroot, "share/doc/rust")
    own = in_tree(read(docs, "COPYRIGHT-library.html"))
    usual = own[0][1]
    # The library's own crates, then what isn't under its usual license.
    parts = [p for p in std if not p["source"] and not p["name"].startswith("rustc-std-workspace")]
    about = ["Crates: " + ", ".join(p["name"] for p in parts)]
    about += [f"{p['name']}: {p['license']}" for p in parts if choices(p["license"]) != choices(usual)]
    about += [("" if path == "." else f"{path}: {lic}. ") + "; ".join(who) for path, lic, who in own]
    files = license_files(library, skip=("vendor",))
    # Licenses only that page names (Unicode's, for core's tables).
    for name in sorted({w for _, lic, _ in own for w in re.findall(r"[\w.+-]+", lic)} - {"AND", "OR", "WITH", "MIT", "Apache-2.0"}):
        files.append((name, read(docs, "licenses", name + ".txt")))
    sources = [c for p in parts for c in source_notices(os.path.dirname(p["manifest_path"]), library)]
    rust = [entry(f"Rust standard library {version}", usual, files, sources, texts, about, ", except as noted")]
    rust += [package(p, texts) for p in std if p["source"]]
    return render(crates, rust, texts, version)


def render(crates, rust, texts, version):
    rule = "=" * 72
    head = lambda title: f"{rule}\n{title}\n{rule}"
    return "\n\n".join(
        [
            head("Third-party code in the BQPCoin release binaries"),
            "BQPCoin itself is licensed under MIT OR Apache-2.0 (LICENSE-MIT and\n"
            "LICENSE-APACHE). Its release binaries also contain the third-party code\n"
            "below, under its own licenses. Each entry gives the package's license,\n"
            "the numbers of the texts that apply, printed once each at the end, and\n"
            "the copyright notices from its license files and source code.",
            f"Generated by scripts/third_party_licenses.py from Cargo.lock and Rust\n{version}. Don't edit it by hand.",
            head(f"Crates ({len(crates)}, from crates.io)"),
            *crates,
            head("Rust's standard library, and the crates inside it"),
            *rust,
            *(f"{head(f'Text {i}: {title}')}\n\n{body}" for i, (title, body) in enumerate(zip(texts.titles, texts.bodies), 1)),
        ]
    ) + "\n"


# --- Self-test -----------------------------------------------------------


def selftest():
    mit, apache = read(ROOT, "LICENSE-MIT"), read(ROOT, "LICENSE-APACHE")
    std = Standard(mit, apache)
    terms = std.mit
    # MIT: the title goes, the notice stays, line breaks don't matter.
    assert std.notice(mit) == ("MIT", ["Copyright (c) 2026 The BQPCoin developers"])
    assert std.notice("The MIT License (MIT)\n\nCopyright (c) 2015 A\nCopyright (c) 2016 B\n\n" + terms.replace("\n", " ")) == (
        "MIT", ["Copyright (c) 2015 A", "Copyright (c) 2016 B"])
    assert std.notice(terms) == ("MIT", [])
    # Apache-2.0: with the appendix, without it, with another way to write
    # its blanks and links, and with the copyright line filled in.
    cut = apache.index("END OF TERMS AND CONDITIONS") + len("END OF TERMS AND CONDITIONS")
    assert std.notice(apache) == std.notice(apache[:cut]) == ("Apache-2.0", [])
    assert std.notice(apache.replace("http://", "https://").replace("[", "{").replace("]", "}")) == ("Apache-2.0", [])
    assert std.notice(apache.replace("apache.org/licenses/\n", "apache.org/licenses/LICENSE-2.0\n")) == ("Apache-2.0", [])
    filled = "Copyright 2024 Someone"
    assert std.notice(apache.replace("Copyright [yyyy] [name of copyright owner]", filled)) == ("Apache-2.0", [filled])
    boiler = apache[cut:]
    assert std.notice(apache[:cut] + "\n" + filled + boiler[boiler.index("[name of copyright owner]") + 25 :]) == ("Apache-2.0", [filled])
    # Changed terms, or much more than a notice around them: not a copy.
    assert std.notice(mit.replace("free of charge", "for a fee")) is None
    assert std.notice(apache.replace("perpetual", "temporary")) is None
    assert std.notice(mit + "\n" + "Another license. " * 100) is None

    # Entries: shared texts once, others whole and once, by number.
    texts = Texts(std)
    a = entry("a 1.0.0", "MIT OR Apache-2.0", [("LICENSE-APACHE", apache), ("LICENSE-MIT", mit)], [], texts)
    assert a == "a 1.0.0\n    MIT OR Apache-2.0; texts 1, 2\n    Copyright (c) 2026 The BQPCoin developers", a
    bsd = "Copyright (c) 2016 C   \n\n" + read(TERMS, "BSD-3-Clause.txt").strip()
    b = entry("b 2.0.0", "BSD-3-Clause", [("LICENSE", bsd)], [], texts)
    c = entry("c 3.0.0", "BSD-3-Clause", [("LICENSE.txt", bsd.replace("\n", "\r\n"))], [], texts)
    assert b.endswith("BSD-3-Clause; text 3") and c.endswith("BSD-3-Clause; text 3"), (b, c)
    assert texts.titles[2:] == ["LICENSE of b 2.0.0"] and texts.bodies[2] == bsd.replace("   \n", "\n")
    # What meets an expression.
    ways = lambda *w: {frozenset(x.split("+")) for x in w}
    assert choices("MIT OR Apache-2.0") == choices("Apache-2.0/MIT") == ways("MIT", "Apache-2.0")
    assert choices("(MIT OR Apache-2.0) AND Unicode-3.0") == ways("MIT+Unicode-3.0", "Apache-2.0+Unicode-3.0")
    assert choices("MIT OR Zlib AND ISC") == ways("MIT", "Zlib+ISC")
    assert choices("Apache-2.0 WITH LLVM-exception OR MIT") == ways("Apache-2.0 WITH LLVM-exception", "MIT")
    for bad in ("", "MIT Apache-2.0", "MIT OR", "(MIT", "MIT)", "MIT WITH"):
        try:
            choices(bad)
        except SystemExit:
            continue
        raise AssertionError(bad)

    def shipping(expression, source="", **files):
        """The entry of a package that ships only FILES and src/lib.rs, or
        None if it stops."""
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "src"))
            for n, text in {"src/lib.rs": source, **files}.items():
                with open(os.path.join(d, n.replace("_", "-")), "w") as f:
                    f.write(text)
            try:
                return package({"name": "e", "version": "5.0.0", "license": expression, "manifest_path": os.path.join(d, "Cargo.toml")}, Texts(std))
            except SystemExit as e:
                assert "e 5.0.0" in str(e), e
                return None

    # No license text: Apache-2.0 if it alone will do, else a person's
    # job. A notice, or a file that only names a license, isn't a text.
    copyright = "Copyright 2020 Someone\n"
    pointer = copyright + "Licensed under the Apache License, Version 2.0: http://www.apache.org/licenses/LICENSE-2.0\n"
    fallback = "(no license text in the package; used under Apache-2.0)"
    for files in ({}, {"NOTICE": copyright}, {"COPYRIGHT": copyright}, {"LICENSE": "MIT OR Apache-2.0\n"}, {"LICENSE_APACHE": pointer}):
        for expression in (
            "MIT",
            "MIT AND Apache-2.0",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "Unicode-3.0 AND (BSD-2-Clause OR Apache-2.0 OR MIT)",
            "Apache-2.0 WITH LLVM-exception",
            None,
        ):
            assert shipping(expression, **files) is None, (expression, files)
        for expression in ("Apache-2.0", "MIT/Apache-2.0"):
            # What the package does ship is still printed.
            texts_used = "texts 1, 3" if files else "text 1"
            assert shipping(expression, **files) == f"e 5.0.0\n    {expression}; {texts_used}\n    {fallback}", files
    # Each license's own text will do, beside a notice or not; another's
    # won't, nor half of what AND asks for.
    assert shipping("MIT", LICENSE=mit, NOTICE=copyright).startswith("e 5.0.0\n    MIT; texts 2, 3\n    Copyright (c) 2026")
    assert shipping("MIT", LICENSE=apache) is None
    assert shipping("MIT AND Apache-2.0", LICENSE=mit) is None
    assert shipping("MIT AND Apache-2.0", LICENSE_MIT=mit, LICENSE_APACHE=apache).count("texts 1, 2\n") == 1
    assert shipping("BSD-3-Clause", COPYING=bsd) == "e 5.0.0\n    BSD-3-Clause; text 3"
    # One this script has no terms of stops, whatever the package ships.
    assert shipping("MPL-2.0", LICENSE="Mozilla Public License Version 2.0\n" * 50) is None
    # Every word counts, in a file of its own or inside a longer one. A text
    # cut short, or with a word changed, is a person's job.
    known = [("MIT", mit), ("Apache-2.0", apache)] + [(re.split(r"_|\.txt$", f)[0], read(TERMS, f)) for f in os.listdir(TERMS)]
    assert {lic for lic, _ in known} >= {"MIT", "Apache-2.0", "BSD-3-Clause", "CC0-1.0", "Unicode-3.0"}
    for lic, text in known:
        padding = "Another part of the package.\n" * 50
        for good in (text, padding + text + padding):
            assert fallback not in shipping(lic, LICENSE=good), lic
        half, changed = len(text) // 2, text.replace(" the ", " a ", 1)
        assert changed != text
        for bad in (text[:half], text[half:], padding + text[: -len(text) // 4] + padding, changed):
            got = shipping(lic, LICENSE=bad)
            assert (fallback in got) if lic == "Apache-2.0" else (got is None), (lic, got)
    cut = mit[: mit.index("The above copyright notice")]
    assert shipping("MIT", LICENSE=cut) is None and shipping("MIT", LICENSE=cut + padding) is None

    # Notices in source files. Another project's MIT code adds its copyright
    # line, and so does the usual header offering both licenses; anything
    # else is a text, from where it starts to matter.
    commented = lambda text, mark: "".join(f"{mark} {ln}".rstrip() + "\n" for ln in text.splitlines())
    theirs = "Copyright (c) 2022 Someone Else"
    copied = commented(f"{theirs}\n\nMIT License\n\n{terms}", "//") + "\n// Copied from another crate.\nfn f() {}\n"
    header = commented(
        "Copyright 2018 D Developers. See the COPYRIGHT\nfile at the top-level directory of this distribution and at\n"
        "http://d.org/COPYRIGHT.\n\nLicensed under the Apache License, Version 2.0 <LICENSE-APACHE or\n"
        "http://www.apache.org/licenses/LICENSE-2.0> or the MIT license\n<LICENSE-MIT or http://opensource.org/licenses/MIT>, at your\n"
        "option. This file may not be copied, modified, or distributed\nexcept according to those terms.",
        "//!",
    )
    ours = "    Copyright (c) 2026 The BQPCoin developers"
    assert shipping("MIT", copied, LICENSE=mit) == f"e 5.0.0\n    MIT; text 2\n{ours}\n    {theirs}"
    assert shipping("MIT", header, LICENSE=mit) == f"e 5.0.0\n    MIT; texts 1, 2\n{ours}\n    Copyright 2018 D Developers."
    assert shipping("MIT", "/* (c) 1999 S. Keep this notice. */", LICENSE=mit) == f"e 5.0.0\n    MIT; texts 2, 3\n{ours}"
    # They say nothing of the package's own license.
    assert shipping("MIT", copied) is None

    with tempfile.TemporaryDirectory() as d:
        kept = "Copyright (C) 1993 by S. All rights reserved.\n\nFree to use if this notice is preserved."
        tree = {
            "a/src/lib.rs": '#[cfg_attr(\n    x,\n    path = "../../b/src/mod.rs"\n)]\nmod b;\n#[path = "../../../out/src/lib.rs"]\nmod out;\n',
            "a/src/block.rs": "/* origin: elsewhere\n *\n" + "".join(f" * {ln}".rstrip() + "\n" for ln in kept.splitlines()) + " */\nfn f() {}\n",
            "a/src/bare.c": f"int x;\n/*\n{kept} */\n",
            "a/src/docs.rs": commented("Docs.\n\nA list:\n\n" + kept, "    //!") + "    fn f() {}\n",
            "a/asm/x.S": commented(kept, "#") + "#define X 1\n",
            "a/src/none.rs": '// See /COPYRIGHT.\nconst C: &str = "Copyright 2020 A";\nconst D: u8 = 1; // Copyright 2020 B\n// ENTRY_COPYRIGHT\n',
            "a/tests/t.rs": "// Copyright 2020 T\n",
            "b/src/mod.rs": "mod inner;\n",
            "b/src/inner.rs": "// Copyright 2020 B\n",
            "b/tests/t.rs": "// Copyright 2020 T\n",
            "c/src/lib.rs": "// Copyright 2020 C\n",
            "../out/src/lib.rs": "// Copyright 2020 O\n",
        }
        library = os.path.join(d, "library")
        for n, text in tree.items():
            path = os.path.normpath(os.path.join(library, n))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        got = source_notices(os.path.join(library, "a"), library)
        want = [(n, kept) for n in ("a/asm/x.S", "a/src/bare.c", "a/src/block.rs", "a/src/docs.rs")] + [("b/src/inner.rs", "Copyright 2020 B")]
        assert got == want, got

    # Which files count, at any depth.
    with tempfile.TemporaryDirectory() as d:
        names = ["COPYING", "COPYRIGHT", "LICENCE-MIT", "NOTICE.txt", "UNLICENSE", "license.md", "src/a/LICENSE"]
        for n in names + ["licensed_code.c", "src/license.rs", "vendor/b/LICENSE"]:
            os.makedirs(os.path.dirname(os.path.join(d, n)), exist_ok=True)
            with open(os.path.join(d, n), "w") as f:
                f.write(n)
        assert license_files(d, skip=("vendor",)) == [(n, n) for n in names], license_files(d, skip=("vendor",))

    page = (
        '<h2 id="in-tree-files">In-tree files</h2><p><b>File/Directory:</b> <code>.</code></p><p><b>License:</b> Apache-2.0 OR MIT</p>\n'
        "<p><b>Copyright:</b> The Rust Project Developers</p>\n<p><b>File/Directory:</b> <code>core/x.rs</code></p>\n"
        '<p><b>License:</b> Unicode-3.0</p>\n<p><b>Copyright:</b> 1991 U &amp; Co</p>\n<h2 id="out-of-tree-dependencies">'
    ).replace("</p><p>", "</p>\n<p>")
    assert in_tree(page) == [
        [".", "Apache-2.0 OR MIT", ["Copyright The Rust Project Developers"]],
        ["core/x.rs", "Unicode-3.0", ["Copyright 1991 U & Co"]],
    ], in_tree(page)
    out = render([a, b, c], ["std"], texts, "1.0.0")
    assert out.count(terms) == 1 and out.count("END OF TERMS AND CONDITIONS") == 1 and out.count("Redistribution and use") == 1
    print("third_party_licenses selftest: OK")


def main(argv):
    if argv[1:] == ["selftest"]:
        selftest()
    elif argv[1:] == ["--check"]:
        want = generate()
        try:
            have = read(ROOT, OUT)
        except OSError:
            have = ""
        if have != want:
            diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), OUT, "expected", n=0, lineterm=""))
            print("\n".join(diff[:40]), file=sys.stderr)
            fail(f"{OUT} is stale: run scripts/third_party_licenses.py and commit it")
        print(f"third_party_licenses: {OUT} matches Cargo.lock and the release toolchain")
    elif len(argv) == 1:
        text = generate()
        with open(os.path.join(ROOT, OUT), "w", encoding="utf-8") as f:
            f.write(text)
        print(f"third_party_licenses: wrote {OUT}")
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
