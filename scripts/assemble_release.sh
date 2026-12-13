#!/usr/bin/env bash
# Assembles a release directory for the draft release:
#
#   scripts/assemble_release.sh DIST CHECKS.json [OWNER/REPO]
#
# * SHA256SUMS, from the binaries' own bytes;
# * `bqpcoin params` from the x86-64 binary, if there is one and it runs
#   (the report reads the testnet seed count from it);
# * QUALIFICATION.md (scripts/qualification_report.py report), with the CI
#   check runs in CHECKS.json.
#
# Missing or malformed files never stop it before the report is written:
# they are the report's failures. Exits 1 if any automatic check failed.
set -uo pipefail
shopt -s nullglob

dist=$1
checks=$2
repo=${3:-davidmdrpi/BQPCoin}
here=$(cd "$(dirname "$0")" && pwd)

(
    cd "$dist" || exit 0
    bins=(bqpcoin-*-linux)
    if [ "${#bins[@]}" -gt 0 ]; then
        sha256sum "${bins[@]}"
    fi
) > "$dist/SHA256SUMS"

params=$(mktemp)
trap 'rm -f -- "$params"' EXIT
params_args=()
x86=("$dist"/bqpcoin-*-x86_64-linux)
if [ "${#x86[@]}" -eq 1 ] && chmod +x "${x86[0]}" 2>/dev/null &&
    "${x86[0]}" params > "$params" 2>/dev/null; then
    params_args=(--params "$params")
fi

status=0
python3 "$here/qualification_report.py" report "$dist" --checks "$checks" \
    "${params_args[@]}" --repo "$repo" --ignore release \
    > "$dist/QUALIFICATION.md" || status=$?
exit "$status"
