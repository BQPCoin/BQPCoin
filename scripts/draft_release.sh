#!/usr/bin/env bash
# Creates the draft release for TAG, or refreshes it, with exactly the
# files LIST names (one path per line; scripts/assemble_release.sh writes
# it, ending with QUALIFICATION.md, the release notes):
#
#   scripts/draft_release.sh TAG LIST
#
# A refresh replaces the draft's notes and files, and deletes the files a
# release manages (bqpcoin-*, the license files, SHA256SUMS and
# QUALIFICATION.md) that aren't in LIST, so a draft never mixes two builds.
# Anything else attached to the draft by hand stays. A published release is
# never touched.
set -euo pipefail

tag=$1
if [ ! -s "$2" ]; then
    echo "draft_release: no complete attach list at $2 (assembly failed?); not drafting" >&2
    exit 1
fi
mapfile -t files < "$2"
notes=""
for f in "${files[@]}"; do
    [ "$(basename "$f")" = QUALIFICATION.md ] && notes=$f
done
if [ -z "$notes" ]; then
    echo "draft_release: $2 names no QUALIFICATION.md" >&2
    exit 1
fi

managed() {
    case "$1" in
        bqpcoin-* | SHA256SUMS | QUALIFICATION.md) return 0 ;;
        LICENSE-MIT | LICENSE-APACHE | THIRD-PARTY-LICENSES.txt) return 0 ;;
        *) return 1 ;;
    esac
}

if draft=$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null); then
    if [ "$draft" != true ]; then
        echo "draft_release: release $tag is already published; leaving it alone" >&2
        exit 1
    fi
    wanted=$(for f in "${files[@]}"; do basename "$f"; done)
    # A failed listing must stop the refresh: otherwise old files would stay
    # next to the new ones. (A successful empty listing is fine.)
    if ! assets=$(gh release view "$tag" --json assets --jq '.assets[].name'); then
        echo "draft_release: could not list the draft's assets; not refreshing" >&2
        exit 1
    fi
    mapfile -t existing <<< "$assets"
    for asset in "${existing[@]}"; do
        if [ -n "$asset" ] && managed "$asset" && ! grep -qxF -- "$asset" <<< "$wanted"; then
            gh release delete-asset "$tag" "$asset" --yes
        fi
    done
    gh release upload "$tag" --clobber "${files[@]}"
    gh release edit "$tag" --notes-file "$notes"
else
    prerelease=()
    case "$tag" in *-*) prerelease=(--prerelease) ;; esac
    gh release create "$tag" --draft --verify-tag "${prerelease[@]}" \
        --title "BQPCoin $tag" --notes-file "$notes" "${files[@]}"
fi
