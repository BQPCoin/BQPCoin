#!/usr/bin/env bash
# Assembles the release directory for the draft release of a tag:
#
#   scripts/assemble_release.sh DIST CHECKS.json TAG COMMIT LIST [OWNER/REPO]
#
# The release ships exactly two binaries, named from the tag
# (bqpcoin-VERSION-{x86_64,aarch64}-linux for TAG vVERSION), with their
# .sha256 and .buildinfo, and the license files. From the copies of the
# binaries in DIST it writes:
# * LICENSE-MIT, LICENSE-APACHE and THIRD-PARTY-LICENSES.txt, from this
#   source tree (the tag's);
# * SHA256SUMS, from the binaries' own bytes;
# * QUALIFICATION.md (scripts/qualification_report.py report), with the CI
#   check runs in CHECKS.json, `bqpcoin params` from the x86-64 binary if it
#   runs, and the tag's version and COMMIT expected;
# * LIST: the files to attach, one per line. Only those: anything else in
#   DIST is a qualification failure and is never attached.
#
# Missing or malformed files never stop it before the report is written:
# they are the report's failures. Exits 1 if any automatic check failed.
# If the release itself can't be assembled (listing the files, computing
# SHA256SUMS or writing LIST fails), LIST is not written at all, so nothing
# can be drafted from it, the report says why, and it exits 2.
set -uo pipefail

dist=$1
checks=$2
tag=$3
commit=$4
list=$5
repo=${6:-BQPCoin/BQPCoin}
version=${tag#v}
here=$(cd "$(dirname "$0")" && pwd)
report=${QUALIFICATION_REPORT:-$here/qualification_report.py}
mkdir -p "$dist"
rm -f -- "$list"
broken=()

# One that can't be copied is missing, which is the report's failure.
for name in LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.txt; do
    cp -- "$here/../$name" "$dist/$name" || true
done

# The files to attach, and SHA256SUMS over the two binaries. Each producer's
# own status is checked: an empty listing must never pass for "nothing to
# attach".
if ! listing=$(python3 "$report" files "$dist" "$version"); then
    broken+=("listing the release files failed")
    listing=""
fi
if ! sums=$(
    cd "$dist" || exit 1
    for name in "bqpcoin-$version-x86_64-linux" "bqpcoin-$version-aarch64-linux"; do
        if [ -f "$name" ]; then
            sha256sum "$name" || exit 1
        fi
    done
); then
    broken+=("computing SHA256SUMS failed")
    sums=""
fi
printf '%s\n' "$sums" | grep -v '^$' > "$dist/SHA256SUMS" || true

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

# The attach list, written whole or not at all.
if [ "${#broken[@]}" -eq 0 ]; then
    if ! { printf '%s\n' "$listing" "$dist/SHA256SUMS" "$dist/QUALIFICATION.md" | grep -v '^$' > "$list.tmp" &&
        mv -f -- "$list.tmp" "$list"; }; then
        broken+=("writing the attach list failed")
        rm -f -- "$list.tmp" "$list"
    fi
fi
if [ "${#broken[@]}" -gt 0 ]; then
    {
        echo
        echo "## The release could not be assembled"
        echo
        echo "Nothing was drafted from this run:"
        echo
        for b in "${broken[@]}"; do
            echo "- $b"
        done
    } >> "$dist/QUALIFICATION.md"
    exit 2
fi
exit "$status"
