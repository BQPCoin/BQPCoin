#!/usr/bin/env bash
# Assembles the release directory for the draft release of a tag:
#
#   scripts/assemble_release.sh DIST CHECKS.json TAG COMMIT LIST [OWNER/REPO]
#
# The release ships exactly two binaries, named from the tag
# (bqpcoin-VERSION-{x86_64,aarch64}-linux for TAG vVERSION), with their
# .sha256 and .buildinfo. From the copies of those in DIST it writes:
# * SHA256SUMS, from the binaries' own bytes;
# * QUALIFICATION.md (scripts/qualification_report.py report), with the CI
#   check runs in CHECKS.json, `bqpcoin params` from the x86-64 binary if it
#   runs, and the tag's version and COMMIT expected;
# * LIST: the files to attach, one per line. Only those: anything else in
#   DIST is a qualification failure and is never attached.
#
# Missing or malformed files never stop it before the report is written:
# they are the report's failures. Exits 1 if any automatic check failed.
set -uo pipefail

dist=$1
checks=$2
tag=$3
commit=$4
list=$5
repo=${6:-davidmdrpi/BQPCoin}
version=${tag#v}
here=$(cd "$(dirname "$0")" && pwd)
report="$here/qualification_report.py"
mkdir -p "$dist"

mapfile -t files < <(python3 "$report" files "$dist" "$version")
(
    cd "$dist" || exit 0
    for name in "bqpcoin-$version-x86_64-linux" "bqpcoin-$version-aarch64-linux"; do
        if [ -f "$name" ]; then
            sha256sum "$name"
        fi
    done
) > "$dist/SHA256SUMS"

params=$(mktemp)
trap 'rm -f -- "$params"' EXIT
params_args=()
x86="$dist/bqpcoin-$version-x86_64-linux"
if [ -f "$x86" ] && chmod +x "$x86" 2>/dev/null && "$x86" params > "$params" 2>/dev/null; then
    params_args=(--params "$params")
fi

status=0
python3 "$report" report "$dist" --checks "$checks" "${params_args[@]}" \
    --repo "$repo" --ignore release --expect-version "$version" --expect-commit "$commit" \
    > "$dist/QUALIFICATION.md" || status=$?

printf '%s\n' "${files[@]}" "$dist/SHA256SUMS" "$dist/QUALIFICATION.md" | grep -v '^$' > "$list"
exit "$status"
