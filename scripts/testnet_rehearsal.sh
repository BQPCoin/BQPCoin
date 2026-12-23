#!/usr/bin/env bash
# The hosted testnet runbook (docs/ARCHITECTURE.md, "The testnet"), on one
# machine under the testnet's rules: `--network test-rehearsal` is the
# testnet with a cheap PoW (100-block maturity, ASERT with a 12-hour
# half-life, the testnet's schemes, identities and peer rules), so CI can
# run it.
#
# Five nodes from empty data directories, mining with --mine-to like hosted
# miners, paused at each convergence checkpoint (`setmining`). The payer's
# wallet stays locked until its balance is spendable (maturity), then
# unlocks to pay. It checks every block's ASERT target against the evidence
# tool's own copy of the rule, on every node; a late joiner; losing the seed; a partition into two mining sides
# and rejoining, with every node ending on one tip and UTXO digest and no
# confirmed payment lost. It reports sync time, the targets, peak memory and
# verification-cache sizes:
#
#   BQPCOIN_BUILD_COMMIT=$(git rev-parse HEAD) cargo build --release && scripts/testnet_rehearsal.sh
#
# The build commit is needed for the hosted gate's strict report (`evidence.py
# report --hosted`), which this run also passes, under an explicit override
# for its own network: the gate itself requires the public testnet, and
# refuses this run's evidence without the override.
set -euo pipefail

BIN=${BQPCOIN:-target/release/bqpcoin}
WORK=$(mktemp -d)
export BQPCOIN_PASSPHRASE=rehearsal-only-not-secret
NET=(--network test-rehearsal)
COIN=100000000
FEE=10000
declare -A PID PORT ID PEAK
PORT=([S]=19700 [A]=19702 [B]=19704 [C]=19706 [D]=19708)

EVIDENCE=(python3 -I "$(dirname "$0")/evidence.py")
declare -A WATCH
cleanup() {
    for n in "${!WATCH[@]}"; do kill "${WATCH[$n]}" 2>/dev/null || true; done
    for n in "${!PID[@]}"; do kill "${PID[$n]}" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
dir() { echo "$WORK/$1"; }
cli() { local n=$1; shift; "$BIN" "$@" --datadir "$(dir "$n")" "${NET[@]}"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
info() { cli "$1" rpc getinfo | json "d['$2']"; }
# Height, tip and UTXO digest, from one call (so they belong together).
txout() { cli "$1" rpc gettxoutsetinfo | json "f\"{d['height']} {d['tip']} {d['utxo_digest']}\""; }
spendable() { cli "$1" wallet balances | json "d['spendable']"; }
locked() { cli "$1" rpc getinfo | json "d['wallet']['locked']"; }

sample_peak() {
    local kb
    kb=$(awk '/VmHWM/ {print $2}' "/proc/${PID[$1]}/status" 2>/dev/null || echo 0)
    [ "${kb:-0}" -gt "${PEAK[$1]:-0}" ] && PEAK[$1]=$kb
    return 0
}

start() {
    local n=$1; shift
    # --min-chain-work 0 as in the hosted plan (scripts/hosted_plan.py).
    "$BIN" node "${NET[@]}" --local-peers --min-chain-work 0 --listen "127.0.0.1:${PORT[$n]}" \
        --datadir "$(dir "$n")" "$@" >"$(dir "$n").log" 2>&1 &
    PID[$n]=$!
    for _ in $(seq 300); do
        [ -s "$(dir "$n")/rpc.addr" ] && grep -q '^node id' "$(dir "$n").log" && break
        sleep 0.2
    done
    grep -q '^node id' "$(dir "$n").log" || { cat "$(dir "$n").log" >&2; fail "$n did not start"; }
    ID[$n]=$(grep -m1 '^node id' "$(dir "$n").log" | awk '{print $3}')
}

stop() {
    sample_peak "$1"
    cli "$1" rpc stop >/dev/null
    wait "${PID[$1]}" || fail "$1 did not stop cleanly"
    unset "PID[$1]"
}

pin() { echo "${ID[$1]}@127.0.0.1:${PORT[$1]}"; }

wait_peers() {
    local n=$1 at_least=$2 got=0
    for _ in $(seq 300); do
        got=$(info "$n" peers 2>/dev/null || echo 0)
        [ "$got" -ge "$at_least" ] && return 0
        sleep 0.2
    done
    fail "$n has $got peers, expected at least $at_least"
}

# Node N's own miner finds exactly K more blocks, then pauses itself.
mine() {
    local n=$1 k=$2 h0 got
    h0=$(info "$n" height)
    cli "$n" rpc setmining true "$k" >/dev/null
    for _ in $(seq 600); do
        [ "$(info "$n" mining_paused)" = True ] && break
        sleep 0.1
    done
    [ "$(info "$n" mining_paused)" = True ] || fail "$n's miner didn't finish $k blocks"
    got=$(info "$n" height)
    [ "$got" -ge $((h0 + k)) ] || fail "$n mined to $got, expected at least $((h0 + k))"
}

# A checkpoint: every listed node on the same height, tip and UTXO digest
# (each from one call), miners paused. Prints all three.
checkpoint() {
    local first="" same=""
    for _ in $(seq 300); do
        first=$(txout "$1"); same=1
        for n in "$@"; do [ "$(txout "$n")" = "$first" ] || same=""; done
        [ -n "$same" ] && break
        sleep 0.2
    done
    [ -n "$same" ] || fail "no convergence on $*"
    echo "$first"
}

# The same checkpoint recorded by scripts/evidence.py on each node, as on
# hosted nodes: the final report checks every label.
mark() {
    local label=$1; shift
    for n in "$@"; do
        BQPCOIN="$BIN" "${EVIDENCE[@]}" checkpoint --datadir "$(dir "$n")" "${NET[@]}" --name "$n" \
            --label "$label" --out "$WORK/$n.checkpoints.jsonl" --pid "${PID[$n]}" >/dev/null
    done
}

wait_balance() {
    local n=$1 want=$2 got=""
    for _ in $(seq 300); do
        got=$(cli "$n" wallet balance 2>/dev/null || true)
        [ "$got" = "$want" ] && return 0
        sleep 0.2
    done
    fail "$n's balance is '$got', expected '$want'"
}

in_pool() { cli "$1" rpc getrawmempool | grep -q "$2"; }
wait_pool() {
    for _ in $(seq 150); do in_pool "$1" "$2" && return 0; sleep 0.2; done
    fail "$2 isn't in $1's pool"
}

say "seed S; A, B, C bootstrapping from it; A mines (paused until told)"
start S --no-default-seeds
start A --seed "$(pin S)"
# The address comes from the creation itself: a locked wallet hands out
# no new address, and A's stays locked until it can pay.
ADDR_A=$(cli A wallet create 2>/dev/null | json "d['address']")
stop A
start A --seed "$(pin S)" --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start B --seed "$(pin S)"
start C --seed "$(pin S)"
ADDR_C=$(cli C wallet create 2>/dev/null | json "d['address']")
for n in S A B C; do wait_peers "$n" 1; done
# Tip watchers for the whole run, as on hosted nodes (they ride out
# restarts): the report turns them into propagation figures.
watch_tips() {
    BQPCOIN="$BIN" "${EVIDENCE[@]}" watch --datadir "$(dir "$1")" "${NET[@]}" --name "$1" \
        --out "$WORK/$1.tips.jsonl" --interval 0.2 &
    WATCH[$1]=$!
}
for n in A B C; do watch_tips "$n"; done
[ "$(locked A)" = True ] || fail "A's wallet should be locked"

say "maturity: A's first coinbase is spendable at tip 100, not before"
mine A 99
checkpoint S A B C >/dev/null
[ "$(spendable A)" = 0 ] || fail "spendable at tip 99"
mine A 1
CP=$(checkpoint S A B C); echo "checkpoint: ${CP}"
mark maturity S A B C
[ "$(spendable A)" = $((50 * COIN)) ] || fail "A can't spend its first coinbase at tip 100"
echo "A spendable at tip 100: $(spendable A) (wallet still locked: $(locked A))"

say "a late joiner, D, syncs from the seed"
t0=$(date +%s.%N)
watch_tips D                   # before D starts, as on a hosted node
start D --seed "$(pin S)"
CP=$(checkpoint S A B C D)
mark late-joiner S A B C D
SYNC=$(python3 -c "print(f'{$(date +%s.%N) - $t0:.2f}')")
echo "D synced ${CP%% *} blocks in ${SYNC}s"

say "payment 1: A unlocks, pays C 2 BQP; A mines it"
cli A wallet unlock 600 >/dev/null
PAY1=$(cli A send "$ADDR_C" 2.0 --fee "${FEE}base")
wait_pool B "$PAY1"
mine A 1
CP=$(checkpoint S A B C D); echo "checkpoint: ${CP}"
mark payment-1 S A B C D
wait_balance C $((2 * COIN))

say "ASERT: every block's target, at tip 143 and after"
# The target for the block after a tip, from block 1's timestamp and the
# tip's height and time, by scripts/evidence.py's own copy of the rule (not
# the node's). Blocks here come seconds apart, far ahead of the 600 s
# schedule, so the target hardens as the chain gets ahead.
asert_next() {
    local tip h1
    tip=$(cli A rpc getblockheaders "$1" 1 | json "f\"{d[0]['height']} {d[0]['time']}\"")
    h1=$(cli A rpc getblockheaders 1 1 | json "d[0]['time']")
    python3 -I -c "import sys, importlib.util as u
s = u.spec_from_file_location('ev', sys.argv[1]); ev = u.module_from_spec(s); s.loader.exec_module(ev)
h, t = map(int, sys.argv[3].split())
print(format(ev.asert_target(ev.NETWORKS['bqpcoin-testnet-rehearsal'], int(sys.argv[2]), h, t), '032x'))" \
        "$(dirname "$0")/evidence.py" "$h1" "$tip"
}
T0=$(cli A rpc getblockheaders 0 1 | json "d[0]['target']")
H=$(info A height)
[ "$H" -lt 143 ] || fail "already past block 143"
mine A $((143 - H))
checkpoint S A B C D >/dev/null
mark tip-143 S A B C D
NEXT=$(info A next_target)
WANT=$(asert_next 143)
[ "$NEXT" = "$WANT" ] || fail "next target at tip 143 is $NEXT, the evidence tool's ASERT gives $WANT"
python3 -c "import sys; sys.exit(int('$NEXT', 16) >= int('$T0', 16))" \
    || fail "far ahead of schedule, the target should be below genesis's"
mine A 2
CP=$(checkpoint S A B C D); echo "checkpoint: ${CP}"
mark tip-145 S A B C D
T145=$(cli A rpc getblockheaders 145 1 | json "d[0]['target']")
[ "$T145" = "$(asert_next 144)" ] || fail "block 145's target isn't ASERT's"
for n in S A B C D; do
    [ "$(info "$n" target)" = "$T145" ] || fail "$n's tip target isn't $T145"
done
echo "target ${T0} (genesis) -> ${NEXT} (block 144) -> ${T145} (block 145), on every node"

say "the seed goes away; the others keep relaying and mining"
# S's evidence, checked against the others now, while it still runs (the
# final report covers the four nodes running at the end).
for n in S A B C D; do
    BQPCOIN="$BIN" "${EVIDENCE[@]}" collect --datadir "$(dir "$n")" "${NET[@]}" --name "$n" \
        --out "$WORK/$n.seed-loss.json" --pid "${PID[$n]}" >/dev/null
done
"${EVIDENCE[@]}" report "$WORK"/{S,A,B,C,D}.seed-loss.json >/dev/null \
    || fail "the evidence report at the seed-loss checkpoint found a problem"
stop S
mine A 1
CP=$(checkpoint A B C D); echo "checkpoint: ${CP}"
mark seed-loss A B C D

say "partition: {A, B} and {C, D}, each side mining"
for n in A B C D; do stop "$n"; done
start B --max-outbound 0
start A --max-outbound 0 --connect "$(pin B)" --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start D --max-outbound 0 --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start C --max-outbound 0 --connect "$(pin D)"
wait_peers A 1; wait_peers C 1
[ "$(locked A)" = True ] || fail "A's wallet should be locked after its restart"
cli A wallet unlock 600 >/dev/null
PAY2=$(cli A send "$ADDR_C" 3.0 --fee "${FEE}base")
wait_pool B "$PAY2"
mine A 1                       # payment 2, confirmed on {A, B} only
HA=$(checkpoint A B); HA=${HA%% *}
mark partition-ab A B
# Payment 2 really is confirmed there, not merely pending: gone from both
# pools, and its change (output 1) an unspent output of A's wallet.
for n in A B; do in_pool "$n" "$PAY2" && fail "payment 2 still pending on $n"; done
cli A wallet unspent | grep -q "\"$PAY2:1\"" || fail "payment 2's change isn't confirmed on A"
mine D 3                       # the heavier side
CD=$(checkpoint C D); HD=${CD%% *}
mark partition-cd C D
[ "$(info A height)" = "$HA" ] || fail "the partition leaked"
[ "$HD" -gt "$HA" ] || fail "{C, D} isn't the heavier side"
wait_balance C $((2 * COIN))

say "rejoin: A connects to both sides"
stop A
start A --max-outbound 0 --connect "$(pin B)" --connect "$(pin C)"
CP=$(checkpoint A B C D); echo "converged on ${CP}"
mark rejoin A B C D
[ "$CP" = "$CD" ] || fail "converged on ${CP}, not the heavier side's ${CD}"
# Payment 2 was confirmed only on the losing side: the reorg returns it to
# the pool, it is relayed, and mined again.
wait_pool D "$PAY2"
echo "payment 2 ($PAY2) back in D's pool, unresubmitted"
mine D 1
CP=$(checkpoint A B C D); echo "checkpoint: ${CP}"
mark final A B C D
wait_balance C $((5 * COIN))
echo "C's balance: $((5 * COIN)) (both payments confirmed, none lost)"

say "report"
echo "late joiner sync: ${SYNC}s"
echo "ASERT targets: genesis ${T0}, block 144 ${NEXT}, block 145 ${T145}"
for n in A B C D; do
    sample_peak "$n"
    if [ "${PEAK[$n]:-0}" -gt 0 ]; then hwm="${PEAK[$n]} kB (across restarts)"
    else hwm="unavailable (no /proc/<pid>/status VmHWM here)"; fi
    echo "$n: peak memory $hwm, verification caches $(info "$n" verification_caches)"
done

say "evidence: collected from each node and checked by scripts/evidence.py"
for n in A B C D; do
    BQPCOIN="$BIN" "${EVIDENCE[@]}" collect --datadir "$(dir "$n")" "${NET[@]}" --name "$n" \
        --out "$WORK/$n.json" --pid "${PID[$n]}"
done
for n in "${!WATCH[@]}"; do kill "${WATCH[$n]}" 2>/dev/null || true; done
CHECKS=(--checkpoints "$WORK"/*.checkpoints.jsonl --expect-same partition-cd=rejoin --late-joiner D)
"${EVIDENCE[@]}" report "$WORK"/{A,B,C,D}.json --tips "$WORK"/*.tips.jsonl "${CHECKS[@]}" \
    --expect C=$((5 * COIN)) --out "$WORK/report.md" >/dev/null \
    || { cat "$WORK/report.md"; fail "the evidence report found a problem"; }
grep -E '^\| 144 |^- ok: every block|^No tip|tips seen|: every node on one|recorded the same|sync time|^\*\*' "$WORK/report.md"
# The report fails when it should: another UTXO digest on one node, a
# block-144 target ASERT doesn't give, a wrong expected balance.
tampered() {
    python3 -I -c "import json,sys; e=json.load(open(sys.argv[1])); exec(sys.argv[3]); json.dump(e, open(sys.argv[2], 'w'))" \
        "$WORK/$1.json" "$WORK/$1.bad.json" "$2"
}
refuses() {
    if "${EVIDENCE[@]}" report "$@" >/dev/null; then fail "the report accepted: $*"; fi
}
tampered B "e['txout']['utxo_digest'] = '00' * 64"
refuses "$WORK"/{A,B.bad,C,D}.json
tampered A "e['headers'][144]['target'] = e['headers'][143]['target']"
refuses "$WORK"/{A.bad,B,C,D}.json
refuses "$WORK"/{A,B,C,D}.json --expect C=$((4 * COIN))
# A checkpoint where one node recorded another UTXO digest.
python3 -I -c "import json,sys
lines = open(sys.argv[1]).read().splitlines()
rec = json.loads(lines[-1]); rec['utxo_digest'] = '00' * 64; lines[-1] = json.dumps(rec)
open(sys.argv[2], 'w').write('\n'.join(lines) + '\n')" "$WORK/B.checkpoints.jsonl" "$WORK/B.checkpoints.bad"
refuses "$WORK"/{A,B,C,D}.json --checkpoints "$WORK"/{A,C,D,S}.checkpoints.jsonl "$WORK/B.checkpoints.bad"
refuses "$WORK"/{A,B,C,D}.json "${CHECKS[@]}" --expect-commit "$(printf '0%.0s' {1..40})"
echo "and refuses a changed digest, a wrong block-144 target, a wrong balance, a disagreeing"
echo "checkpoint and another build commit"

# The hosted gate's strict report, on this run's evidence: it passes under
# the explicit override for the rehearsal network, and is refused without
# it (the gate is the public testnet), or with a host, a label or a phase
# missing.
COMMIT=$(info A build_commit)
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || fail "build commit '$COMMIT': build with BQPCOIN_BUILD_COMMIT=\$(git rev-parse HEAD)"
STRICT=("$WORK"/{A,B,C,D}.json --tips "$WORK"/*.tips.jsonl --checkpoints "$WORK/all.checkpoints.jsonl" --expect C=$((5 * COIN))
        --expect-commit "$COMMIT" --expect-same partition-cd=rejoin --late-joiner D --hosted)
cat "$WORK"/{S,A,B,C,D}.checkpoints.jsonl > "$WORK/all.checkpoints.jsonl"
"${EVIDENCE[@]}" report "${STRICT[@]}" --hosted-network bqpcoin-testnet-rehearsal --out "$WORK/strict.md" >/dev/null \
    || { cat "$WORK/strict.md"; fail "the strict hosted report refused this run's evidence"; }
grep -E '^- ok: (final captures|tip-143 at|partition-ab: a branch|rejoin equal|the final checkpoint)' "$WORK/strict.md"
refuses "${STRICT[@]}"
keep() {  # The checkpoint records a Python condition on c keeps.
    python3 -I -c "import json,sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
open(sys.argv[2], 'w').write(''.join(json.dumps(c) + '\n' for c in recs if eval(sys.argv[3])))" \
        "$WORK/all.checkpoints.jsonl" "$WORK/some.checkpoints.jsonl" "$1"
    STRICT_SOME=("$WORK"/{A,B,C,D}.json --tips "$WORK"/*.tips.jsonl --checkpoints "$WORK/some.checkpoints.jsonl" --expect C=$((5 * COIN))
                 --expect-commit "$COMMIT" --expect-same partition-cd=rejoin --late-joiner D --hosted
                 --hosted-network bqpcoin-testnet-rehearsal)
}
keep "not (c['label'] == 'rejoin' and c['name'] == 'B')"; refuses "${STRICT_SOME[@]}"
keep "c['label'] != 'tip-143'"; refuses "${STRICT_SOME[@]}"
keep "c['name'] == 'D' and c['label'] in ('partition-cd', 'rejoin')"; refuses "${STRICT_SOME[@]}"
echo "strict: passes under the rehearsal-network override; refused on the testnet's terms, without a"
echo "rejoin host, without tip-143, and with only D's partition-cd and rejoin records"

say "testnet rehearsal OK"
