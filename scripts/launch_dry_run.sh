#!/usr/bin/env bash
# A dry run of the mainnet launch procedure (docs/LAUNCH.md; docs/MAINNET.md,
# "Genesis"), in a scratch worktree thrown away afterwards:
#
#   scripts/launch_dry_run.sh [--full] [CANDIDATE]      (default: HEAD)
#
# It never touches the working tree, pushes or tags anything.
#
# On a candidate whose mainnet genesis is provisional (before the launch):
# 1. Builds the candidate C (--locked). The real tag check for v1.0.0 must
#    fail there (C is a 0.x release), and so must qualification of its build
#    as a mainnet release (synthetic release files: the built binary under
#    both architectures' names, CI runs faked green): its genesis is
#    provisional.
# 2. Makes the launch commit L exactly as docs/LAUNCH.md says:
#    scripts/launch_commit.py (genesis three days ahead, a dated dry-run
#    message, two seeds with fresh identities (one at a DNS name, one at a
#    bracketed IPv6 address), version 1.0.0), committed.
#    `launch_commit.py check-diff C L` must pass: the six files, and in the
#    Cargo files only the version.
# 3. On L, the release's and CI's own entry points: the real tag check for
#    v1.0.0; `cargo fmt --check` (the message is long enough that rustfmt
#    wraps it); a --locked build; `bqpcoin params` with the final genesis; the
#    independent reference values; `launch_commit.py selftest`; this script
#    itself (which on L must report the launch done and refuse another); the
#    freeze, vector and seed tests, or with --full the whole release suite.
# 4. Qualification of L's build as v1.0.0 must pass, and fail again with
#    the commit's time set after the genesis (a stale launch).
#
# On a checkout whose genesis is already final (after the launch): the
# launch tool's selftest (the frozen values consistent across the files) and
# a second launch refused; nothing else applies.
#
# Builds go to $DRY_RUN_TARGET (default target/launch-dry-run), kept between
# runs. Exits non-zero at the first step that doesn't behave as described.
set -euo pipefail

full=
if [ "${1:-}" = --full ]; then full=1; shift; fi
repo=$(git rev-parse --show-toplevel)
candidate=$(git -C "$repo" rev-parse "${1:-HEAD}")
# Absolute: the builds run inside the worktree.
target=$(realpath -m "${DRY_RUN_TARGET:-$repo/target/launch-dry-run}")
work=$(mktemp -d)
tree=$work/tree
cleanup() {
    git -C "$repo" worktree remove --force "$tree" >/dev/null 2>&1 || true
    rm -rf -- "$work"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'DRY RUN FAILED: %s\n' "$*" >&2; exit 1; }
git_c() { git -C "$tree" -c user.name="launch dry run" -c user.email="dry-run@invalid" "$@"; }
in_tree() { (cd "$tree" && CARGO_TARGET_DIR=$target "$@"); }
bin=$target/release/bqpcoin
# Mainnet's block of `bqpcoin params`. (Whole streams only: with pipefail,
# a `grep -q` closing the pipe early would fail the writer.)
mainnet_params() { "$bin" params | sed -n '/^bqpcoin-main$/,/^bqpcoin-testnet/p'; }
report() { python3 "$tree/scripts/qualification_report.py" "$@"; }

# Synthetic release files for the binary just built, as the release workflow
# lays them out, plus successful runs of every required CI job on the commit.
fake_release() { # DIR VERSION COMMIT EPOCH
    local dir=$1 version=$2 sha=$3 epoch=$4
    mkdir -p "$dir"
    cp "$tree"/{LICENSE-MIT,LICENSE-APACHE,THIRD-PARTY-LICENSES.txt} "$dir"
    for arch in x86_64 aarch64; do
        local name=bqpcoin-$version-$arch-linux digest
        cp "$bin" "$dir/$name"
        digest=$(sha256sum "$dir/$name" | cut -d' ' -f1)
        printf '%s  %s\n' "$digest" "$name" > "$dir/$name.sha256"
        printf 'name:              %s\nsha256:            %s\ncommit:            %s\nversion:           %s\nreproduced:        yes (dry run: not actually rebuilt)\nglibc:             2.34\nrustc release:     %s\nsource_date_epoch: %s\n' \
            "$name" "$digest" "$sha" "$version" "$(rustc --version | cut -d' ' -f2)" "$epoch" > "$dir/$name.buildinfo"
    done
    python3 - "$tree/scripts" "$sha" > "$dir.checks.json" <<'EOF'
import json, sys
sys.path.insert(0, sys.argv[1])
from qualification_report import REQUIRED_CI
runs = [{"id": i + 1, "name": n, "head_sha": sys.argv[2], "status": "completed", "conclusion": "success"}
        for i, n in enumerate(REQUIRED_CI)]
print(json.dumps({"total_count": len(runs), "check_runs": runs}))
EOF
    "$bin" params > "$dir.params.txt"
}
qualify() { # DIR VERSION COMMIT
    report report "$1" --checks "$1.checks.json" --params "$1.params.txt" \
        --expect-version "$2" --expect-commit "$3" > "$1.md"
}

git -C "$repo" worktree add --quiet --detach "$tree" "$candidate"

if grep -q 'pub const MAINNET_GENESIS_FINAL: bool = true;' "$tree/src/params.rs"; then
    step "${candidate:0:12}: mainnet's genesis is already final (launched)"
    (cd "$tree" && python3 scripts/launch_commit.py selftest) | tail -2
    if (cd "$tree" && python3 scripts/launch_commit.py --time $(( $(date +%s) + 86400 )) --message relaunch >/dev/null 2>&1); then
        fail "the launch tool made a second launch"
    fi
    git -C "$tree" diff --quiet || fail "the refused launch changed files"
    printf '\nLAUNCHED: frozen values consistent, a second launch refused\n'
    exit 0
fi

step "candidate C = ${candidate:0:12}: build, and refusals as a mainnet release"
in_tree cargo build --release --locked --quiet
version=$(sed -n '0,/^version = "\(.*\)"/s//\1/p' "$tree/Cargo.toml")
if [ "$version" != 1.0.0 ]; then
    if (cd "$tree" && report tag v1.0.0 2>/dev/null); then fail "the v1.0.0 tag check passed at version $version"; fi
    echo "tag v1.0.0 refused at version $version, as it must be"
fi
mainnet_params | grep 'genesis: *provisional' >/dev/null \
    || fail "bqpcoin params doesn't report mainnet's genesis as provisional"
fake_release "$work/before" 1.0.0 "$candidate" "$(git -C "$tree" log -1 --format=%ct)"
if qualify "$work/before" 1.0.0 "$candidate"; then
    fail "qualification passed a mainnet release with a provisional genesis"
fi
grep "mainnet's genesis is provisional" "$work/before.md" >/dev/null \
    || fail "qualification failed, but not on the provisional genesis: $(grep '^- ' "$work/before.md" | tail -5)"
echo "qualification refused, as it must be (genesis provisional)"

step "launch commit L (scripts/launch_commit.py, as docs/LAUNCH.md says)"
genesis_time=$(( $(date +%s) + 3 * 86400 ))
# Long enough that rustfmt wraps its declaration (a dated headline can be).
msg="$(date -u +%F) launch dry run, a headline long enough to wrap: not a genesis"
seed_id=$("$bin" keygen --scheme 192s | sed -n 's/^address: *//p')
seed_v6=$("$bin" keygen --scheme 192s | sed -n 's/^address: *//p')
[[ $seed_id == bqp1* && $seed_v6 == bqp1* ]] || fail "couldn't make seed identities (keygen printed no address)"
(cd "$tree" && python3 scripts/launch_commit.py --time "$genesis_time" \
    --message "$msg" --seed "$seed_id@seed-1.example.invalid:9333" --seed "$seed_v6@[2001:db8::1]:9333") \
    | grep -E '^(mainnet genesis|version|edited)'
git_c commit --quiet -am "dry run: launch commit"
launch=$(git -C "$tree" rev-parse HEAD)
(cd "$tree" && python3 scripts/launch_commit.py check-diff "$candidate" "$launch") || fail "check-diff C L"

step "on L: the tag check, a locked build, and CI's genesis-dependent entry points"
(cd "$tree" && report tag v1.0.0) || fail "the v1.0.0 tag check failed on L"
(cd "$tree" && cargo fmt --check) || fail "L isn't formatted as CI's cargo fmt --check requires"
echo "cargo fmt --check passes on L"
echo "tag v1.0.0 matches L's version"
in_tree cargo build --release --locked --quiet
mainnet_params | grep "genesis: *final (time $genesis_time)" >/dev/null \
    || fail "bqpcoin params doesn't report the final genesis"
python3 "$tree/scripts/reference_vectors.py" --check "$tree/tests/vectors.rs"
(cd "$tree" && python3 scripts/launch_commit.py selftest) | tail -2
(cd "$tree" && DRY_RUN_TARGET=$target scripts/launch_dry_run.sh) | tail -1
if [ -n "$full" ]; then
    in_tree cargo test --release --locked 2>&1 | grep -E '^test result|FAILED|panicked' | awk '
        /^test result: ok/ { n += $4; next } { print; bad = 1 }
        END { print "the whole release suite on L: " n " passed"; exit bad }' || fail "the release suite failed on L"
else
    in_tree cargo test --release --locked --quiet --test mainnet --test vectors 2>&1 | grep -E '^test result|FAILED|panicked' \
        || fail "the freeze or vector tests failed"
    in_tree cargo test --release --locked --quiet --lib seeds 2>&1 | grep -E '^test result|FAILED|panicked' \
        || fail "the seed tests failed"
fi

step "qualification of L as v1.0.0 (must pass), and as a stale launch (must fail)"
fake_release "$work/after" 1.0.0 "$launch" "$(git -C "$tree" log -1 --format=%ct)"
qualify "$work/after" 1.0.0 "$launch" \
    || fail "qualification of the launch commit failed: $(sed -n '/Automatic checks that failed/,$p' "$work/after.md")"
grep -- "- \[x\] Mainnet genesis: final (time $genesis_time)" "$work/after.md" >/dev/null \
    || fail "the report doesn't show the final genesis checked"
echo "passed"
fake_release "$work/stale" 1.0.0 "$launch" "$(( genesis_time + 1 ))"
if qualify "$work/stale" 1.0.0 "$launch"; then
    fail "qualification passed a launch committed after its genesis"
fi
grep "a stale launch" "$work/stale.md" >/dev/null || fail "qualification failed, but not as a stale launch"
echo "refused as a stale launch, as it must be"

printf '\nLAUNCH DRY RUN PASSED (worktree and synthetic releases discarded)\n'
