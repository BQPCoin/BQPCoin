#!/usr/bin/env python3
"""Extract the known-answer vectors tests/known_answers.rs checks, from
their upstream sources at pinned commits, into tests/data/kat/.

Every vector is copied from a published file, never generated here. What an
implementation must *produce* (keys, ciphertexts, signatures) is kept as a
SHA-256 digest of the expected bytes, so the vendored files stay small; what
it must *take in* (messages, signatures to verify, seeds) is kept whole.
Anyone can rerun this script and compare: the output is deterministic.

    python3 scripts/extract_kats.py [--cache DIR] [--out DIR]
    python3 scripts/extract_kats.py selftest

Every source is pinned twice: by a commit in its URL and by the SHA-256 of
the file's bytes. A downloaded or cached file that doesn't match its digest
is refused, and the cache is keyed by the full URL, so changing a pin can't
reuse bytes fetched for another (`selftest` checks both). Changing a pin
means changing the URL and the digest together.

The output also holds the sources' licenses (tests/data/kat/licenses/,
fetched and checked the same way) and a manifest, tests/data/kat/SOURCES.md,
naming each fixture's sources, digests and license.

Sources:

* SLH-DSA (FIPS 205) and SHAKE-256 (FIPS 202): NIST's ACVP-Server.
* ChaCha20-Poly1305 (RFC 8439): Project Wycheproof (C2SP).
* Argon2id (RFC 9106): the reference implementation (P-H-C), its KAT file
  and the hashes its test.c checks.
* FrodoKEM-976-SHAKE: the FrodoKEM team's KAT (microsoft/PQCrypto-LWEKE).
* HQC-192: the HQC team's reference KATs (gitlab.com/pqc-hqc/hqc), v5.0.0
  and v5.1.0, and the KAT the hqc-kem crate ships (read from the local cargo
  registry: its upstream commit isn't public).
"""

import argparse
import glob
import hashlib
import json
import os
import re
import sys
import urllib.request

ACVP = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
WYCHEPROOF = "c0cfeee0654850a5f407628a00381e6e685227cd"
ARGON2 = "f57e61e19229e23c4445b85494dbf7c07de721cb"
FRODO = "c7554115289771c547010c7b27e54b0fd4d6575d"
HQC_V500 = "f46e54222ffb76706678a9ec8a43cd2188a12ab1"
HQC_V510 = "06567ccbad10580d78dd7863b15d23f41076d57f"

GH = "https://raw.githubusercontent.com"
GL_HQC = "https://gitlab.com/pqc-hqc/hqc/-/raw"

# key: (URL at a pinned commit, SHA-256 of the file, license key)
SOURCES = {
    "slh_keygen": (f"{GH}/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json",
                   "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592", "nist"),
    "slh_siggen": (f"{GH}/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json",
                   "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347", "nist"),
    "slh_sigver": (f"{GH}/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json",
                   "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0", "nist"),
    "shake256": (f"{GH}/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SHAKE-256-FIPS202/internalProjection.json",
                 "a9348d17e009cad62a2baa70160353f5bca936a27116f60dd5811f39b91c6991", "nist"),
    "chacha": (f"{GH}/C2SP/wycheproof/{WYCHEPROOF}/testvectors_v1/chacha20_poly1305_test.json",
               "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d", "wycheproof"),
    "argon2_kat": (f"{GH}/P-H-C/phc-winner-argon2/{ARGON2}/kats/argon2id",
                   "ba05643e504fc5778dda99e2d9f42ebe7d22ebb3923cc719fd591b1b14a8d28d", "argon2"),
    "argon2_test": (f"{GH}/P-H-C/phc-winner-argon2/{ARGON2}/src/test.c",
                    "ec518844e823fb6a1bd38f79f2b5d1bbddf23f490c0a343c450aa8e3f5af5988", "argon2"),
    "frodo": (f"{GH}/microsoft/PQCrypto-LWEKE/{FRODO}/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp",
              "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0", "frodo"),
    "hqc_v500": (f"{GL_HQC}/{HQC_V500}/kats/ref/hqc-3/PQCkemKAT_4602.rsp",
                 "ba3f3d1e70fe73c666bede150ca7dbd0f332fc02959fe5178f8de8141b712b14", "hqc_v500"),
    "hqc_v510": (f"{GL_HQC}/{HQC_V510}/kats/ref/hqc-3/PQCkemKAT_32.rsp",
                 "7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff", "hqc_v510"),
}

# The crate's own KAT, read from the local cargo registry (its upstream
# commit isn't public): package path, SHA-256, license key.
HQC_CRATE_KAT = ("hqc-kem-0.1.0-rc.0", "kat/hqc-3.rsp",
                 "edbb4725ddc4e882fea460c9d04ca6499266be3d6cacd2909c05c744fc45901b", "hqc_crate")

# Each source's license, as its repository states it at the pinned commit.
# "file" is copied into tests/data/kat/licenses/ ("section" copies only that
# Markdown section of it); None means there's no license file to copy.
LICENSES = {
    "nist": {"name": "NIST software notice (US public domain; keep the notice, acknowledge NIST)",
             "url": f"{GH}/usnistgov/ACVP-Server/{ACVP}/README.md",
             "sha256": "46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39",
             "file": "NIST-ACVP-Server.txt", "section": "## License"},
    "wycheproof": {"name": "Apache-2.0",
                   "url": f"{GH}/C2SP/wycheproof/{WYCHEPROOF}/LICENSE",
                   "sha256": "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
                   "file": "wycheproof-Apache-2.0.txt"},
    "argon2": {"name": "CC0-1.0 OR Apache-2.0",
               "url": f"{GH}/P-H-C/phc-winner-argon2/{ARGON2}/LICENSE",
               "sha256": "ac36638bcfcedb75441a5daeeaf4ef75b565911712583c272830e9fa7fddb590",
               "file": "phc-winner-argon2.txt"},
    "frodo": {"name": "MIT",
              "url": f"{GH}/microsoft/PQCrypto-LWEKE/{FRODO}/LICENSE",
              "sha256": "27ebda9d51f0a56b7e281ccd8230a27236dcb51c05f64b07869ecf6e965d68b0",
              "file": "PQCrypto-LWEKE-MIT.txt"},
    "hqc_v500": {"name": "Public domain",
                 "url": f"{GL_HQC}/{HQC_V500}/LICENSE",
                 "sha256": "b13ac4224f66fac9f0bd9f1bbee6e102c1d28e86d3ba27ac2e5c5de7036658e0",
                 "file": "hqc-v5.0.0.txt"},
    "hqc_v510": {"name": "Public domain",
                 "url": f"{GL_HQC}/{HQC_V510}/LICENSE",
                 "sha256": "b13ac4224f66fac9f0bd9f1bbee6e102c1d28e86d3ba27ac2e5c5de7036658e0",
                 "file": "hqc-v5.1.0.txt"},
    "hqc_crate": {"name": "MIT OR Apache-2.0 (the package's Cargo.toml; it ships no license text)",
                  "url": None, "sha256": None, "file": None},
}

# The SLH-DSA parameter sets BQPCoin uses.
SLH_SETS = ["SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s"]


class SourceError(Exception):
    pass


def download(url):
    with urllib.request.urlopen(url) as r:
        return r.read()


def fetch_pinned(url, want, cache, opener=download):
    """The bytes at `url`, which must hash to `want`. Cached under a name
    derived from the full URL; a cached copy is checked like a download, and
    a download that doesn't match is never cached."""
    path = os.path.join(cache, hashlib.sha256(url.encode()).hexdigest())
    if os.path.exists(path):
        with open(path, "rb") as f:
            data = f.read()
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            raise SourceError(f"cached copy of {url} ({path}) has SHA-256 {got}, the pin says {want}")
        return data
    data = opener(url)
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SourceError(f"{url} has SHA-256 {got}, the pin says {want} (update the URL and digest together)")
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


def fetch(key, cache, opener=download):
    url, want, lic = SOURCES[key]
    data = fetch_pinned(url, want, cache, opener)
    return data, {"url": url, "sha256": want, "license": LICENSES[lic]["name"]}


def local_crate_file():
    crate, rel, want, lic = HQC_CRATE_KAT
    cargo_home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
    paths = sorted(glob.glob(os.path.join(cargo_home, "registry", "src", "*", crate, rel)))
    if not paths:
        raise SourceError(f"{crate} isn't in the cargo registry: run `cargo fetch --locked` first")
    with open(paths[-1], "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SourceError(f"{paths[-1]} has SHA-256 {got}, the pin says {want}")
    return data, {"file": f"{crate}/{rel} (crates.io package)", "sha256": want, "license": LICENSES[lic]["name"]}


def digest(hexstr):
    return hashlib.sha256(bytes.fromhex(hexstr)).hexdigest()


def write(out, name, doc):
    path = os.path.join(out, name)
    with open(path, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"{path}: {os.path.getsize(path)} bytes")


def slh_dsa(cache, out):
    kg, kg_src = fetch("slh_keygen", cache)
    sg, sg_src = fetch("slh_siggen", cache)
    sv, sv_src = fetch("slh_sigver", cache)
    keygen, siggen, sigver = [], [], []
    for g in json.loads(kg)["testGroups"]:
        if g["parameterSet"] in SLH_SETS:
            for t in g["tests"]:
                keygen.append({
                    "set": g["parameterSet"], "tcId": t["tcId"],
                    "skSeed": t["skSeed"], "skPrf": t["skPrf"], "pkSeed": t["pkSeed"],
                    "sk": t["sk"], "pk": t["pk"],
                })
    # Signing as BQPCoin signs: the external ("pure") interface with a
    # context; deterministic (how BQPCoin signs) and with given randomness.
    for g in json.loads(sg)["testGroups"]:
        if g["parameterSet"] in SLH_SETS and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            for t in g["tests"]:
                siggen.append({
                    "set": g["parameterSet"], "tcId": t["tcId"], "deterministic": g["deterministic"],
                    "sk": t["sk"], "message": t["message"], "context": t["context"],
                    "additionalRandomness": t.get("additionalRandomness"),
                    "signatureSha256": digest(t["signature"]), "signatureLen": len(t["signature"]) // 2,
                })
    # Verification, pure interface: per set, one valid signature and one
    # for each way a signature of the right length is refused (a modified
    # R, FORS or hypertree part, or a modified message), each the one with
    # the shortest message. Signatures of the wrong length are refused by
    # length before any verification, which tests/known_answers.rs checks
    # on its own, so their 7-30 KB aren't vendored.
    for g in json.loads(sv)["testGroups"]:
        if g["parameterSet"] in SLH_SETS and g["signatureInterface"] == "external" and g["preHash"] == "pure":
            best = {}
            for t in g["tests"]:
                reason = t["reason"] if not t["testPassed"] else "valid"
                if reason.startswith("invalid signature - too"):
                    continue
                if reason not in best or len(t["message"]) < len(best[reason]["message"]):
                    best[reason] = t
            for reason, t in sorted(best.items()):
                sigver.append({
                    "set": g["parameterSet"], "tcId": t["tcId"], "pk": t["pk"],
                    "message": t["message"], "context": t["context"], "signature": t["signature"],
                    "testPassed": t["testPassed"], "reason": reason,
                })
    write(out, "slh_dsa.json", {
        "provenance": {"keyGen": kg_src, "sigGen": sg_src, "sigVer": sv_src},
        "keyGen": keygen, "sigGen": siggen, "sigVer": sigver,
    })


def shake256(cache, out):
    data, src = fetch("shake256", cache)
    cases = []
    for g in json.loads(data)["testGroups"]:
        for t in g["tests"]:
            # Whole bytes in and out: SHAKE as BQPCoin uses it.
            if g["testType"] == "AFT" and t["len"] % 8 == 0 and t["outLen"] % 8 == 0:
                cases.append({"tcId": t["tcId"], "msg": t["msg"][: t["len"] // 4], "md": t["md"]})
    write(out, "shake256.json", {"provenance": src, "AFT": cases})


def chacha(cache, out):
    data, src = fetch("chacha", cache)
    cases = []
    for g in json.loads(data)["testGroups"]:
        for t in g["tests"]:
            cases.append({
                "tcId": t["tcId"], "key": t["key"], "iv": t["iv"], "aad": t["aad"], "msg": t["msg"],
                "ct": t["ct"], "tag": t["tag"], "result": t["result"], "comment": t["comment"],
            })
    write(out, "chacha20_poly1305.json", {"provenance": src, "tests": cases})


def argon2(cache, out):
    kat, kat_src = fetch("argon2_kat", cache)
    test, test_src = fetch("argon2_test", cache)
    text = kat.decode()

    def field(name):
        m = re.search(rf"^{re.escape(name)}\[\d+\]: ([0-9a-f ]+)$", text, re.M)
        return m.group(1).replace(" ", "")
    header = re.search(r"Memory: (\d+) KiB, Iterations: (\d+), Parallelism: (\d+) lanes, Tag length: (\d+) bytes", text)
    rfc = {
        "m_kib": int(header.group(1)), "t": int(header.group(2)), "p": int(header.group(3)),
        "password": field("Password"), "salt": field("Salt"), "secret": field("Secret"),
        "ad": field("Associated data"), "tag": re.search(r"^Tag: ([0-9a-f ]+)$", text, re.M).group(1).replace(" ", ""),
    }
    # test.c's Argon2id hashes (version 0x13): t, log2(m), p, password, salt.
    src = test.decode()
    start = src.index("Test Argon2id version number")
    cases = []
    for m in re.finditer(r'hashtest\(version, (\d+), (\d+), (\d+), "([^"]*)", "([^"]*)",\s*"([0-9a-f]{64})"', src[start:]):
        t, logm, p, pwd, salt, tag = m.groups()
        cases.append({"t": int(t), "m_kib": 1 << int(logm), "p": int(p), "password": pwd, "salt": salt, "tag": tag})
    write(out, "argon2id.json", {
        "provenance": {"kat": kat_src, "test.c": test_src}, "rfc9106": rfc, "hashtest": cases,
    })


def parse_rsp(data):
    cases, cur = [], None
    for line in data.decode().splitlines():
        line = line.strip()
        if line.startswith("count"):
            cur = {"count": int(line.split("=")[1])}
            cases.append(cur)
        elif "=" in line and cur is not None:
            k, v = [x.strip() for x in line.split("=", 1)]
            cur[k] = v.lower()
    return cases


def kem(name, data, src, out):
    cases = [{
        "count": c["count"], "seed": c["seed"], "pkSha256": digest(c["pk"]), "skSha256": digest(c["sk"]),
        "ctSha256": digest(c["ct"]), "ss": c["ss"],
    } for c in parse_rsp(data)]
    write(out, name, {"provenance": src, "tests": cases})


# Which sources each fixture is extracted from.
FIXTURES = {
    "slh_dsa.json": ["slh_keygen", "slh_siggen", "slh_sigver"],
    "shake256.json": ["shake256"],
    "chacha20_poly1305.json": ["chacha"],
    "argon2id.json": ["argon2_kat", "argon2_test"],
    "frodokem976shake.json": ["frodo"],
    "hqc192_v5.0.0.json": ["hqc_v500"],
    "hqc192_v5.1.0.json": ["hqc_v510"],
    "hqc192_crate.json": ["hqc_crate"],
}


def markdown_section(text, heading):
    lines, out = text.splitlines(), []
    for line in lines:
        if out and line.startswith("## "):
            break
        if out or line.strip() == heading:
            out.append(line)
    if not out:
        raise SourceError(f"no {heading!r} section")
    return "\n".join(out).strip() + "\n"


def licenses(cache, out, opener=download):
    """Copy each source's license (or notice) into out/licenses/."""
    d = os.path.join(out, "licenses")
    os.makedirs(d, exist_ok=True)
    for key, lic in LICENSES.items():
        if lic["file"] is None:
            continue
        data = fetch_pinned(lic["url"], lic["sha256"], cache, opener).decode()
        if "section" in lic:
            data = markdown_section(data, lic["section"])
        data = f"Source: {lic['url']}\nSHA-256 of that file: {lic['sha256']}\n\n" + data
        with open(os.path.join(d, lic["file"]), "w") as f:
            f.write(data)


def manifest(out):
    """SOURCES.md: each fixture's sources, their digests and licenses."""
    rows = []
    for fixture, keys in FIXTURES.items():
        for key in keys:
            if key == "hqc_crate":
                crate, rel, sha, lic = HQC_CRATE_KAT
                where = f"`{crate}/{rel}` (crates.io package)"
            else:
                url, sha, lic = SOURCES[key]
                where = url
            l = LICENSES[lic]
            copy = f"`licenses/{l['file']}`" if l["file"] else "—"
            rows.append(f"| `{fixture}` | {where} | `{sha}` | {l['name']} | {copy} |")
    text = "\n".join([
        "# Known-answer vector sources",
        "",
        "Generated by `scripts/extract_kats.py`; don't edit by hand. Each fixture",
        "in this directory is extracted from the files below, pinned by commit",
        "(in the URL) and by SHA-256. The fixtures are modified copies: only the",
        "cases `tests/known_answers.rs` runs are kept, and expected outputs",
        "(keys, ciphertexts, signatures) are replaced by their SHA-256 digests.",
        "",
        "The vectors from NIST's ACVP-Server are NIST-developed software; NIST",
        "is acknowledged as their source, and its notice is reproduced in",
        "`licenses/NIST-ACVP-Server.txt`.",
        "",
        "| Fixture | Source | SHA-256 | License | License text |",
        "|---|---|---|---|---|",
        *rows,
        "",
    ])
    with open(os.path.join(out, "SOURCES.md"), "w") as f:
        f.write(text)


def selftest():
    """The cache can't attach one pin's bytes to another pin, and nothing
    that doesn't match its digest is used or cached."""
    import tempfile
    a, b = b"bytes at revision A\n", b"bytes at revision B\n"
    ha, hb = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
    url_a, url_b = "https://example.invalid/rev-a/f", "https://example.invalid/rev-b/f"
    served = {url_a: a, url_b: b}
    calls = []

    def opener(url):
        calls.append(url)
        return served[url]

    def refused(*args, **kw):
        try:
            fetch_pinned(*args, **kw)
        except SourceError:
            return True
        return False

    with tempfile.TemporaryDirectory() as cache:
        # Populate the cache at revision A.
        assert fetch_pinned(url_a, ha, cache, opener) == a and calls == [url_a]
        assert fetch_pinned(url_a, ha, cache, opener) == a and calls == [url_a], "cache hit"
        # A changed pin (URL and digest) fetches the new revision.
        assert fetch_pinned(url_b, hb, cache, opener) == b and calls == [url_a, url_b]
        # A changed URL with the old digest is refused, not served from cache.
        with tempfile.TemporaryDirectory() as c2:
            fetch_pinned(url_a, ha, c2, opener)
            assert refused(url_b, ha, c2, opener)
        # A changed digest with the old URL: the cached copy is refused.
        assert refused(url_a, hb, cache, opener)
        # A corrupted cache entry is refused.
        path = os.path.join(cache, hashlib.sha256(url_a.encode()).hexdigest())
        with open(path, "ab") as f:
            f.write(b"x")
        assert refused(url_a, ha, cache, opener)
    with tempfile.TemporaryDirectory() as cache:
        # A download that doesn't match is refused and not cached.
        served[url_a] = b"tampered"
        assert refused(url_a, ha, cache, opener)
        assert os.listdir(cache) == []
    # fetch() reports the pin's URL, digest and license.
    saved = dict(SOURCES)
    try:
        served[url_a] = a
        SOURCES["shake256"] = (url_a, ha, "nist")
        with tempfile.TemporaryDirectory() as cache:
            data, src = fetch("shake256", cache, opener)
            assert data == a and src == {"url": url_a, "sha256": ha, "license": LICENSES["nist"]["name"]}
            SOURCES["shake256"] = (url_b, hb, "nist")
            data, src = fetch("shake256", cache, opener)
            assert data == b and src["url"] == url_b and src["sha256"] == hb
    finally:
        SOURCES.clear()
        SOURCES.update(saved)
    # Every source and fixture is accounted for.
    named = {k for keys in FIXTURES.values() for k in keys}
    assert named == set(SOURCES) | {"hqc_crate"}, named
    assert {lic for _, _, lic in SOURCES.values()} | {HQC_CRATE_KAT[3]} == set(LICENSES)
    assert markdown_section("# T\n## A\nx\n## License\nterms\nmore\n## Next\ny\n", "## License") == "## License\nterms\nmore\n"
    print("extract_kats selftest: OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", nargs="?", choices=["extract", "selftest"], default="extract")
    ap.add_argument("--cache", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "bqpcoin-kat-sources"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "tests", "data", "kat"))
    a = ap.parse_args()
    if a.command == "selftest":
        selftest()
        return
    os.makedirs(a.cache, exist_ok=True)
    os.makedirs(a.out, exist_ok=True)
    try:
        slh_dsa(a.cache, a.out)
        shake256(a.cache, a.out)
        chacha(a.cache, a.out)
        argon2(a.cache, a.out)
        kem("frodokem976shake.json", *fetch("frodo", a.cache), a.out)
        kem("hqc192_v5.0.0.json", *fetch("hqc_v500", a.cache), a.out)
        kem("hqc192_v5.1.0.json", *fetch("hqc_v510", a.cache), a.out)
        kem("hqc192_crate.json", *local_crate_file(), a.out)
        licenses(a.cache, a.out)
        manifest(a.out)
    except SourceError as e:
        sys.exit(f"extract_kats: {e}")


if __name__ == "__main__":
    main()
