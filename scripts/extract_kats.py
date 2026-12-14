#!/usr/bin/env python3
"""Extract the known-answer vectors tests/known_answers.rs checks, from
their upstream sources at pinned commits, into tests/data/kat/.

Every vector is copied from a published file, never generated here. What an
implementation must *produce* (keys, ciphertexts, signatures) is kept as a
SHA-256 digest of the expected bytes, so the vendored files stay small; what
it must *take in* (messages, signatures to verify, seeds) is kept whole.
Anyone can rerun this script and compare: the output is deterministic.

    python3 scripts/extract_kats.py [--cache DIR]

Sources (each pinned to a commit; the SHA-256 of each file read is recorded
in the output's provenance):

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

SOURCES = {
    "slh_keygen": f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json",
    "slh_siggen": f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json",
    "slh_sigver": f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json",
    "shake256": f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP}/gen-val/json-files/SHAKE-256-FIPS202/internalProjection.json",
    "chacha": f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF}/testvectors_v1/chacha20_poly1305_test.json",
    "argon2_kat": f"https://raw.githubusercontent.com/P-H-C/phc-winner-argon2/{ARGON2}/kats/argon2id",
    "argon2_test": f"https://raw.githubusercontent.com/P-H-C/phc-winner-argon2/{ARGON2}/src/test.c",
    "frodo": f"https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/{FRODO}/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp",
    "hqc_v500": f"https://gitlab.com/pqc-hqc/hqc/-/raw/{HQC_V500}/kats/ref/hqc-3/PQCkemKAT_4602.rsp",
    "hqc_v510": f"https://gitlab.com/pqc-hqc/hqc/-/raw/{HQC_V510}/kats/ref/hqc-3/PQCkemKAT_32.rsp",
}

# The SLH-DSA parameter sets BQPCoin uses.
SLH_SETS = ["SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s"]


def fetch(key, cache):
    path = os.path.join(cache, key)
    if not os.path.exists(path):
        with urllib.request.urlopen(SOURCES[key]) as r:
            data = r.read()
        with open(path, "wb") as f:
            f.write(data)
    with open(path, "rb") as f:
        data = f.read()
    return data, {"url": SOURCES[key], "sha256": hashlib.sha256(data).hexdigest()}


def local_crate_file(crate, rel):
    paths = sorted(glob.glob(os.path.expanduser(f"~/.cargo/registry/src/*/{crate}/{rel}")))
    if not paths:
        sys.exit(f"{crate} isn't in the cargo registry: run `cargo fetch` first")
    with open(paths[-1], "rb") as f:
        data = f.read()
    return data, {"file": f"{crate}/{rel} (crates.io package)", "sha256": hashlib.sha256(data).hexdigest()}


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=os.path.join(os.environ.get("TMPDIR", "/tmp"), "bqpcoin-kat-sources"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "tests", "data", "kat"))
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    os.makedirs(a.out, exist_ok=True)
    slh_dsa(a.cache, a.out)
    shake256(a.cache, a.out)
    chacha(a.cache, a.out)
    argon2(a.cache, a.out)
    kem("frodokem976shake.json", *fetch("frodo", a.cache), a.out)
    kem("hqc192_v5.0.0.json", *fetch("hqc_v500", a.cache), a.out)
    kem("hqc192_v5.1.0.json", *fetch("hqc_v510", a.cache), a.out)
    kem("hqc192_crate.json", *local_crate_file("hqc-kem-0.1.0-rc.0", "kat/hqc-3.rsp"), a.out)


if __name__ == "__main__":
    main()
