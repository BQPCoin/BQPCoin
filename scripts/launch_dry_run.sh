#!/usr/bin/env bash
# A dry run of the mainnet launch procedure (docs/MAINNET.md, "Genesis";
# docs/LAUNCH.md), in a scratch worktree that is thrown away afterwards:
#
#   scripts/launch_dry_run.sh [COMMIT]        (default: HEAD)
#
# It never touches the working tree, pushes or tags anything:
# 1. Checks out COMMIT in a temporary worktree and sets the version to
#    1.0.0-rc.1 (a launch candidate), committed there.
# 2. Builds it and runs release qualification against synthetic release
#    files (the built binary, named for both architectures, with CI runs
#    faked as successful): it must FAIL, on mainnet's provisional genesis.
# 3. Makes the launch commit with scripts/launch_commit.py: a genesis three
#    days ahead, a dated dry-run message, and one seed (a fresh identity).
# 4. Checks the reference values independently, runs the freeze, vector and
#    seed tests, and checks `bqpcoin params` reports the genesis final.
# 5. Runs qualification on the launch commit's build: it must PASS. Then
#    again with the release commit's time set after the genesis: it must
#    FAIL (a stale launch).
#
# Builds go to $DRY_RUN_TARGET (default target/launch-dry-run), kept between
# runs so later runs only rebuild bqpcoin itself. Exits non-zero at the first
# step that doesn't behave as described.
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse "${1:-HEAD}")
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
build() { (cd "$tree" && CARGO_TARGET_DIR=$target cargo build --release --quiet); }
bin=$target/release/bqpcoin
# Mainnet's block of `bqpcoin params`. (Whole streams only: with pipefail,
# a `grep -q` closing the pipe early would fail the writer.)
mainnet_params() { "$bin" params | sed -n '/^bqpcoin-main$/,/^bqpcoin-testnet/p'; }

# Synthetic release files for the binary just built, as the release workflow
# would lay them out, plus all-successful CI runs on the commit.
fake_release() { # DIR VERSION COMMIT EPOCH
    local dir=$1 version=$2 sha=$3 epoch=$4
    mkdir -p "$dir"
    for arch in x86_64 aarch64; do
        local name=bqpcoin-$version-$arch-linux
        cp "$bin" "$dir/$name"
        local digest
        digest=$(sha256sum "$dir/$name" | cut -d' ' -f1)
        printf '%s  %s\n' "$digest" "$name" > "$dir/$name.sha256"
        printf 'name:              %s\nsha256:            %s\ncommit:            %s\nversion:           %s\nreproduced:        yes (dry run: not actually rebuilt)\nglibc:             2.34\nrustc release:     %s\nsource_date_epoch: %s\n' \
            "$name" "$digest" "$sha" "$version" "$(rustc --version | cut -d' ' -f2)" "$epoch" > "$dir/$name.buildinfo"
    done
    python3 - "$sha" > "$dir.checks.json" <<'EOF'
import json, sys
jobs = ("test", "msrv", "parallel", "arm64", "reproducible", "supply-chain")
runs = [{"id": i + 1, "name": n, "head_sha": sys.argv[1], "status": "completed", "conclusion": "success"}
        for i, n in enumerate(jobs)]
print(json.dumps({"total_count": len(runs), "check_runs": runs}))
EOF
    "$bin" params > "$dir.params.txt"
}

qualify() { # DIR VERSION COMMIT -> exit status of the report
    python3 "$tree/scripts/qualification_report.py" report "$1" --checks "$1.checks.json" \
        --params "$1.params.txt" --expect-version "$2" --expect-commit "$3" > "$1.md"
}

step "worktree at ${commit:0:12}, version 1.0.0-rc.1"
git -C "$repo" worktree add --quiet --detach "$tree" "$commit"
sed -i '0,/^version = ".*"/s//version = "1.0.0-rc.1"/' "$tree/Cargo.toml"
grep -q '^version = "1.0.0-rc.1"' "$tree/Cargo.toml" || fail "couldn't set the version"
build
git_c add Cargo.toml Cargo.lock
git_c commit --quiet -m "dry run: version 1.0.0-rc.1"
before=$(git -C "$tree" rev-parse HEAD)

step "qualification before the launch commit (must fail: genesis provisional)"
mainnet_params | grep 'genesis: *provisional' >/dev/null \
    || fail "bqpcoin params doesn't report mainnet's genesis as provisional"
fake_release "$work/before" 1.0.0-rc.1 "$before" "$(git -C "$tree" log -1 --format=%ct)"
if qualify "$work/before" 1.0.0-rc.1 "$before"; then
    fail "qualification passed a mainnet release with a provisional genesis"
fi
grep -q "mainnet's genesis is provisional" "$work/before.md" \
    || fail "qualification failed, but not on the provisional genesis: $(grep '^- ' "$work/before.md" | tail -5)"
echo "refused, as it must be"

step "the launch commit (scripts/launch_commit.py)"
genesis_time=$(( $(date +%s) + 3 * 86400 ))
seed_id=$("$bin" keygen --scheme 192s | sed -n 's/^address: *//p')
[[ $seed_id == bqp1* ]] || fail "couldn't make a seed identity (keygen printed no address)"
(cd "$tree" && python3 scripts/launch_commit.py --time "$genesis_time" \
    --message "$(date -u +%F) launch dry run: not a genesis" --seed "$seed_id@seed-1.example.invalid:9333")
git_c commit --quiet -am "dry run: launch commit"
after=$(git -C "$tree" rev-parse HEAD)

step "independent reference values, and the freeze, vector and seed tests"
python3 "$tree/scripts/reference_vectors.py" --check "$tree/tests/vectors.rs"
(cd "$tree" && CARGO_TARGET_DIR=$target cargo test --release --quiet --test mainnet --test vectors 2>&1 | grep -E '^test result|FAILED|panicked') \
    || fail "the freeze or vector tests failed"
(cd "$tree" && CARGO_TARGET_DIR=$target cargo test --release --quiet --lib seeds 2>&1 | grep -E '^test result|FAILED|panicked') \
    || fail "the seed tests failed"
build
mainnet_params | grep "genesis: *final (time $genesis_time)" >/dev/null \
    || fail "bqpcoin params doesn't report the final genesis"

step "qualification of the launch commit (must pass)"
fake_release "$work/after" 1.0.0-rc.1 "$after" "$(git -C "$tree" log -1 --format=%ct)"
qualify "$work/after" 1.0.0-rc.1 "$after" \
    || fail "qualification of the launch commit failed: $(sed -n '/Automatic checks that failed/,$p' "$work/after.md")"
grep -q -- "- \[x\] Mainnet genesis: final (time $genesis_time)" "$work/after.md" \
    || fail "the report doesn't show the final genesis checked"
echo "passed"

step "qualification with the commit after the genesis (must fail: stale launch)"
fake_release "$work/stale" 1.0.0-rc.1 "$after" "$(( genesis_time + 1 ))"
if qualify "$work/stale" 1.0.0-rc.1 "$after"; then
    fail "qualification passed a launch committed after its genesis"
fi
grep -q "a stale launch" "$work/stale.md" || fail "qualification failed, but not as a stale launch"
echo "refused, as it must be"

printf '\nLAUNCH DRY RUN PASSED (worktree and synthetic releases discarded)\n'
