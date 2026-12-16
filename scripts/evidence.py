#!/usr/bin/env python3
"""Evidence for a multi-node BQPCoin run, and its checks.

Standard library only. Run on each host next to its node; every command
talks to the node through `bqpcoin rpc` (the RPC listens on loopback only).

  evidence.py collect --datadir D --network N --name A --out A.json [--pid P]
      One node's evidence: getinfo (network, chain and network IDs, build
      commit), gettxoutsetinfo (height, tip, UTXO digest together), every
      active-chain header, the wallet's balances, and the process's peak and
      current memory.

  evidence.py watch --datadir D --network N --name A --out A.tips.jsonl
      Append a line each time the node's tip changes (local clock, height,
      tip), until killed. With hosts' clocks synchronised (NTP), the report
      turns these into propagation latency: when each node first saw each
      block.

  evidence.py checkpoint --datadir D --network N --name A --label L
      --out A.checkpoints.jsonl [--pid P]
      Append one checkpoint record: the label, local clock, height, tip and
      UTXO digest (read together, retried until the tip holds still: pause
      the miners first), the tip's target and the next block's, the
      verification caches and memory. Run on every node at each checkpoint
      of the runbook, with the same label.

  evidence.py report A.json B.json ... [--tips *.tips.jsonl]
      [--checkpoints *.checkpoints.jsonl] [--expect NAME=BASE_UNITS ...]
      [--expect-commit SHA] [--expect-same LABEL=LABEL ...]
      [--late-joiner NAME] [--expect-network NAME] [--expect-network-id ID]
      [--expect-names A,B,...] [--hosted [--hosted-network NAME]]
      [--out report.md]
      Check the nodes agree (network, IDs, build commit, final height, tip and
      UTXO digest, headers), verify every retarget from the recorded header
      timestamps, reconcile each wallet's balances (and any expected
      confirmed totals), and tabulate memory, caches and propagation. With
      checkpoints: every node recorded at a label agrees on height, tip and
      UTXO digest; a checkpoint on the final chain recorded the targets its
      headers have; and each --expect-same pair of labels recorded the same
      state. --expect-commit: every node runs that build commit (the release
      candidate's). --late-joiner: that node's sync time, from its tips.
      --expect-network / --expect-network-id / --expect-names: every node
      on that network (and network ID), and the captures exactly those
      nodes.
      --hosted: the hosted rehearsal's gate (ARCHITECTURE §5c), strict. On
      top of everything above, it requires: the public testnet
      (bqpcoin-testnet-1; --hosted-network names another only for the
      local CI rehearsal, never for the gate); --expect-commit with a full
      commit; final captures of exactly A, B, C and D; every checkpoint
      label of the runbook (HOSTED_LABELS) recorded by exactly its nodes;
      the heights the runbook gives them (maturity at 100 or more, tip-143
      at 143, tip-145 at 145, each step after the one before); every
      checkpoint on the final chain except partition-ab, which must be
      the losing branch, lower than partition-cd; rejoin equal to
      partition-cd; and final equal to the state the captures recorded.
      Exits non-zero if any check fails.

  evidence.py retarget A.json
      Only the retarget verification, for one node's headers.

  evidence.py selftest
      Both retarget rules on synthetic schedules (on, behind and ahead of
      schedule; proportional, fastest, slowest; wrong targets), with pinned
      values Rust's own tests share.

The retarget rules are written out here from docs/ARCHITECTURE.md, not
taken from the Rust code. Mainnet and the testnet (and its rehearsal) use
ASERT (consensus rules version 8): block 1 has the genesis target; for
h >= 2, with t1 block 1's timestamp, the exponent is
((time(h-1) - (t1 - spacing)) - spacing * (h - 1)) * 65536 / half_life,
truncated toward zero; its whole part s (floor) and fraction f give
factor = 65536 + ((195766423245049 f + 971821376 f^2 + 5127 f^3 + 2^47) >> 48)
and target(h) = floor(genesis * factor * 2^s / 65536), clamped to
[1, pow_limit]. Regtest keeps the window rule: at a height h divisible by
its interval, the window runs from block max(h - interval, 1) to block
h - 1; its span is the difference of their timestamps, clamped to
[expected / 4, expected * 4], with expected = spacing * (number of
intervals in the window); the new target is floor(old * span / expected),
clamped to [1, pow_limit]. Every other block keeps its parent's target.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import time

MAX = 2**128 - 1

# The hosted rehearsal's gate (report --hosted): its network, its nodes at
# the end, and each checkpoint label with exactly the nodes that record it,
# in the runbook's order (scripts/hosted_plan.py writes the same).
HOSTED_NETWORK = 'bqpcoin-testnet-1'
HOSTED_FINAL = ('A', 'B', 'C', 'D')
HOSTED_LABELS = (
    ('maturity', 'SABC'),
    ('late-joiner', 'SABCD'),
    ('payment-1', 'SABCD'),
    ('tip-143', 'SABCD'),
    ('tip-145', 'SABCD'),
    ('seed-loss', 'ABCD'),
    ('partition-ab', 'AB'),
    ('partition-cd', 'CD'),
    ('rejoin', 'ABCD'),
    ('final', 'ABCD'),
)
COINBASE_MATURITY = 100

# Per network, from the consensus parameters (docs/ARCHITECTURE.md, §4 and
# §5c): the retarget rule (ASERT with its half-life, or the window with its
# interval), target spacing, PoW floor and genesis target. tests/testnet.rs
# checks src/params.rs still has these values.
NETWORKS = {
    'bqpcoin-main': dict(half_life=43200, interval=2016, spacing=600, limit=MAX >> 4, genesis=MAX >> 12),
    'bqpcoin-testnet-1': dict(half_life=43200, interval=2016, spacing=600, limit=MAX >> 4, genesis=MAX >> 12),
    'bqpcoin-testnet-rehearsal': dict(half_life=43200, interval=2016, spacing=600, limit=MAX >> 1, genesis=MAX >> 4),
    'bqpcoin-regtest': dict(half_life=None, interval=10, spacing=600, limit=MAX >> 1, genesis=MAX >> 4),
}


def trunc_div(a, b):
    """Integer division rounding toward zero."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def asert_target(net, block1_time, parent_height, parent_time):
    """ASERT's target for the block after `parent_height` (see the module
    docstring); block 1 has the genesis target."""
    if parent_height == 0:
        return net['genesis']
    behind = (parent_time - (block1_time - net['spacing'])) - net['spacing'] * parent_height
    exponent = trunc_div(behind * 65536, net['half_life'])
    shifts, frac = exponent >> 16, exponent - (exponent >> 16) * 65536
    factor = 65536 + ((195766423245049 * frac + 971821376 * frac ** 2 + 5127 * frac ** 3 + (1 << 47)) >> 48)
    product = net['genesis'] * factor
    target = product << (shifts - 16) if shifts >= 16 else product >> (16 - shifts)
    return min(max(target, 1), net['limit'])


# ---------------------------------------------------------------------------
# Talking to a node
# ---------------------------------------------------------------------------

def rpc(a, method, *params):
    cmd = [a.bin, 'rpc', method, *[str(x) for x in params],
           '--datadir', a.datadir, '--network', a.network]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise RuntimeError(f'{method}: {out.stderr.strip() or out.stdout.strip()}')
    return json.loads(out.stdout)


def memory(pid):
    """Peak (VmHWM) and current (VmRSS) memory in kB, or None."""
    try:
        with open(f'/proc/{pid}/status') as f:
            fields = dict(line.split(':', 1) for line in f if ':' in line)
        kb = lambda k: int(fields[k].split()[0]) if k in fields else None
        return {'peak_kb': kb('VmHWM'), 'rss_kb': kb('VmRSS')}
    except (OSError, ValueError):
        return None


def collect(a):
    info = rpc(a, 'getinfo')
    txout = rpc(a, 'gettxoutsetinfo')
    headers = []
    while True:
        page = rpc(a, 'getblockheaders', len(headers), 2000)
        headers.extend(page)
        if len(page) < 2000:
            break
    # A node getinfo says has no wallet records none; a loaded wallet whose
    # read fails stops the collection, rather than dropping its balances.
    wallet = None if info.get('wallet') is None else rpc(a, 'getwalletinfo')
    ev = {
        'name': a.name,
        'collected_at': time.time(),
        'info': info,
        'txout': txout,
        'headers': headers,
        'wallet': wallet,
        'memory': memory(a.pid) if a.pid else None,
    }
    with open(a.out, 'w') as f:
        json.dump(ev, f, indent=1)
    print(f'{a.name}: height {txout["height"]}, {len(headers)} headers -> {a.out}')


def checkpoint(a):
    """Append one checkpoint record (see the module docstring)."""
    for _ in range(5):
        info = rpc(a, 'getinfo')
        txout = rpc(a, 'gettxoutsetinfo')
        again = rpc(a, 'getinfo')
        if info['tip'] == txout['tip'] == again['tip']:
            break
        time.sleep(1)
    else:
        sys.exit(f'{a.name}: the tip kept moving; pause every miner before a checkpoint')
    rec = {
        'name': a.name,
        'label': a.label,
        't': time.time(),
        'height': txout['height'],
        'tip': txout['tip'],
        'utxo_digest': txout['utxo_digest'],
        'target': info.get('target'),
        'next_target': info.get('next_target'),
        'mining_paused': info.get('mining_paused'),
        'verification_caches': info.get('verification_caches'),
        'memory': memory(a.pid) if a.pid else None,
    }
    with open(a.out, 'a') as f:
        f.write(json.dumps(rec) + '\n')
    print(f'{a.name} at {a.label}: height {rec["height"]}, tip {rec["tip"][:16]}…, digest {rec["utxo_digest"][:16]}…')


def watch(a):
    last = None
    with open(a.out, 'a') as f:
        while True:
            try:
                info = rpc(a, 'getinfo')
                if info['tip'] != last:
                    last = info['tip']
                    f.write(json.dumps({'t': time.time(), 'height': info['height'],
                                        'tip': info['tip'], 'name': a.name}) + '\n')
                    f.flush()
            except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass  # the node restarting, or not up yet
            time.sleep(a.interval)


# ---------------------------------------------------------------------------
# Retargets, from recorded headers
# ---------------------------------------------------------------------------

def check_headers(headers, txout=None):
    """The headers must be the whole active chain, in order: a nonempty
    list whose i-th entry has height i, each linked to the one before, and,
    given the node's `txout`, ending at its recorded height and tip. Returns
    the problems found (none for a good sequence)."""
    if not headers:
        return ['no headers']
    for i, h in enumerate(headers):
        if h.get('height') != i:
            return [f'header {i} has height {h.get("height")} (missing, duplicate or out of order)']
        if i > 0 and h['prev'] != headers[i - 1]['hash']:
            return [f'header {i} does not link to {i - 1}']
    if txout is not None:
        last = headers[-1]
        if last['height'] != txout['height'] or last['hash'] != txout['tip']:
            return [f'headers end at {last["height"]} `{last["hash"][:16]}…`, the node at '
                    f'{txout["height"]} `{txout["tip"][:16]}…` (incomplete or stale)']
    return []


def verify_retargets(network, headers, txout=None):
    """Check every header's target against the network's rule, once the
    headers are a complete sequence ([`check_headers`]). Returns
    (problems, rows). Under the window rule, one row per retarget, with its
    window, span and the computed and recorded targets; under ASERT, one
    row per block, with how far behind (positive) or ahead of schedule its
    parent was."""
    net = NETWORKS.get(network)
    if net is None:
        return [f'unknown network {network!r}'], []
    bad = check_headers(headers, txout)
    if bad:
        return bad, []
    if net['half_life'] is not None:
        return verify_asert(net, headers)
    problems, rows = [], []
    by_height = {h['height']: h for h in headers}
    target = lambda h: int(by_height[h]['target'], 16)
    for h in sorted(by_height):
        if h == 0:
            if target(0) != net['genesis']:
                problems.append(f'genesis target {target(0):032x} is not the network\'s')
            continue
        if h - 1 not in by_height:
            problems.append(f'header {h - 1} missing')
            continue
        if by_height[h]['prev'] != by_height[h - 1]['hash']:
            problems.append(f'header {h} does not link to {h - 1}')
        old = target(h - 1)
        if h % net['interval'] != 0:
            if target(h) != old:
                problems.append(f'block {h}: target changed outside a retarget')
            continue
        start = max(h - net['interval'], 1)
        span = max(by_height[h - 1]['time'] - by_height[start]['time'], 0)
        intervals = max((h - 1) - start, 1)
        expected = net['spacing'] * intervals
        used = min(max(span, expected // 4), expected * 4)
        new = min(max(old * used // expected, 1), net['limit'])
        kind = ('fastest (x1/4)' if used != span and span < expected
                else 'slowest (x4)' if used != span else 'proportional')
        if new == net['limit'] and old * used // expected > net['limit']:
            kind += ', at the floor'
        ok = new == target(h)
        rows.append(dict(height=h, start=start, intervals=intervals, span=span,
                         expected=expected, ratio=span / expected, kind=kind,
                         old=f'{old:032x}', computed=f'{new:032x}',
                         recorded=f'{target(h):032x}', ok=ok))
        if not ok:
            problems.append(f'block {h}: target {target(h):032x}, the rule gives {new:032x}')
    return problems, rows


def verify_asert(net, headers):
    """ASERT: every block's target, from block 1's timestamp and its
    parent's height and time."""
    problems, rows = [], []
    target = lambda h: int(headers[h]['target'], 16)
    if target(0) != net['genesis']:
        problems.append(f'genesis target {target(0):032x} is not the network\'s')
    for h in range(1, len(headers)):
        block1 = headers[1]['time']
        parent = headers[h - 1]
        want = asert_target(net, block1, h - 1, parent['time'])
        behind = (parent['time'] - (block1 - net['spacing'])) - net['spacing'] * (h - 1) if h >= 2 else 0
        ok = want == target(h)
        rows.append(dict(height=h, behind=behind, computed=f'{want:032x}', recorded=f'{target(h):032x}', ok=ok))
        if not ok:
            problems.append(f'block {h}: target {target(h):032x}, ASERT gives {want:032x}')
    return problems, rows


def asert_table(rows):
    """Block 1, every 144th block, every mismatch and the last."""
    keep = [r for r in rows if r['height'] in (1, rows[-1]['height']) or r['height'] % 144 == 0 or not r['ok']]
    out = ['| Height | Parent behind schedule | Target | Match |', '|---:|---:|---|---|']
    for r in keep:
        out.append(f'| {r["height"]} | {r["behind"]} s | `{r["recorded"]}` | {"yes" if r["ok"] else "**no**"} |')
    return out


def retarget_table(rows):
    out = ['| Height | Window | Intervals | Span | Expected | Ratio | Adjustment | Old target | New target | Match |',
           '|---:|---|---:|---:|---:|---:|---|---|---|---|']
    for r in rows:
        out.append(f'| {r["height"]} | {r["start"]}..{r["height"] - 1} | {r["intervals"]} | '
                   f'{r["span"]} s | {r["expected"]} s | {r["ratio"]:.4f} | {r["kind"]} | '
                   f'`{r["old"]}` | `{r["recorded"]}` | {"yes" if r["ok"] else "**no**"} |')
    return out


def retarget(a):
    ev = json.load(open(a.evidence))
    # The recorded tip is what proves the headers complete: without it a
    # truncated capture would look like one with no retarget yet.
    if not ev.get('txout'):
        print('FAIL no recorded tip (txout) in the evidence: header coverage unverified')
        sys.exit(1)
    network = ev['info']['network']
    problems, rows = verify_retargets(network, ev['headers'], ev['txout'])
    table = asert_table if NETWORKS.get(network, {}).get('half_life') is not None else retarget_table
    print('\n'.join(table(rows)) if rows else 'no retarget yet')
    for p in problems:
        print('FAIL ' + p)
    sys.exit(1 if problems else 0)


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

def report(a):
    evs = [json.load(open(p)) for p in a.evidence]
    tips = [json.loads(line) for path in a.tips for line in open(path)]
    cps = [json.loads(line) for path in a.checkpoints for line in open(path) if line.strip()]
    lines, fails = build_report(evs, tips, dict(x.split('=', 1) for x in a.expect),
                                checkpoints=cps, expect_commit=a.expect_commit,
                                expect_same=[tuple(x.split('=', 1)) for x in a.expect_same],
                                late_joiner=a.late_joiner, expect_network=a.expect_network,
                                expect_network_id=a.expect_network_id,
                                expect_names=a.expect_names.split(',') if a.expect_names else None,
                                hosted=(a.hosted_network or HOSTED_NETWORK) if a.hosted else None)
    text = '\n'.join(lines) + '\n'
    if a.out:
        open(a.out, 'w').write(text)
    print(text)
    sys.exit(1 if fails else 0)


BALANCE_FIELDS = ('confirmed', 'spendable', 'immature', 'reserved')


def amount(v):
    """Whether `v` is an amount the node reports: an integer (not a bool,
    which Python counts as one) from 0 to u64::MAX."""
    return type(v) is int and 0 <= v <= 2**64 - 1


def wallet_recorded(w):
    """Whether `w` is a recorded wallet: `balance` and the four balance
    fields, each an amount (zero allowed)."""
    return (isinstance(w, dict) and amount(w.get('balance'))
            and isinstance(w.get('balances'), dict)
            and all(amount(w['balances'].get(k)) for k in BALANCE_FIELDS))


def same_target(a, b):
    """Whether two recorded targets (hex strings) are the same number."""
    try:
        return a is not None and b is not None and int(a, 16) == int(b, 16)
    except (TypeError, ValueError):
        return False


def sync_time(tips, name):
    """A late joiner's sync time from tip records: from its first recorded
    tip to the first at the height any other node had reached by then. None
    if it can't be told."""
    mine = sorted((t for t in tips if t.get('name') == name), key=lambda t: t['t'])
    if not mine:
        return None
    start = mine[0]['t']
    others = [t['height'] for t in tips if t.get('name') != name and t['t'] <= start]
    if not others:
        return None
    goal = max(others)
    done = next((t['t'] for t in mine if t['height'] >= goal), None)
    return None if done is None else (done - start, goal)


def checkpoint_report(cps, headers, expect_same, check, lines):
    """Checks on checkpoint records `cps` against the final chain's
    `headers` (see the module docstring)."""
    by_label = {}
    for c in cps:
        by_label.setdefault(c.get('label'), []).append(c)
    on_chain = {h['height']: h for h in headers}
    lines.append('| Checkpoint | Nodes | Height | Tip | UTXO digest |')
    lines.append('|---|---|---:|---|---|')
    states = {}
    for label, recs in by_label.items():
        names = [r.get('name') for r in recs]
        st = {(r.get('height'), r.get('tip'), r.get('utxo_digest')) for r in recs}
        h, tip, digest = sorted(st, key=str)[0]
        states[label] = st
        lines.append(f'| {label} | {", ".join(map(str, names))} | {h} | `{str(tip)[:16]}…` | `{str(digest)[:16]}…` |')
        check(bool(label) and len(set(names)) == len(names), f'{label}: one record per node')
        check(len(st) == 1, f'{label}: every node on one height, tip and UTXO digest')
        for r in recs:
            hd = on_chain.get(r.get('height'))
            if hd is None or hd.get('hash') != r.get('tip'):
                continue  # a branch the final chain doesn't have (a partition's losing side)
            ok = same_target(r.get('target'), hd.get('target'))
            nxt = on_chain.get(r['height'] + 1)
            if nxt is not None:
                ok = ok and same_target(r.get('next_target'), nxt.get('target'))
            check(ok, f'{label}: {r.get("name")} recorded the targets the final chain has '
                      f'(blocks {r["height"]} and {r["height"] + 1})')
    for a_label, b_label in expect_same:
        sa, sb = states.get(a_label), states.get(b_label)
        check(sa is not None and sb is not None and len(sa) == 1 and sa == sb,
              f'{a_label} and {b_label} recorded the same height, tip and UTXO digest')


def hosted_problems(evs, cps, network, expect_commit):
    """The hosted gate's own checks (see the module docstring): a list of
    (ok, what)."""
    out = []
    add = lambda ok, what: out.append((bool(ok), what))
    add(all(e['info'].get('network') == network for e in evs), f'every node on `{network}`')
    add(isinstance(expect_commit, str) and len(expect_commit) == 40
        and all(c in '0123456789abcdef' for c in expect_commit),
        'the candidate\'s full commit given (--expect-commit)')
    add(sorted(e.get('name') for e in evs) == list(HOSTED_FINAL),
        f'final captures of exactly {", ".join(HOSTED_FINAL)}')
    # Every record complete before any comparison: a missing tip or digest
    # would otherwise read as "another branch".
    complete = lambda c: (type(c.get('height')) is int and c['height'] >= 0
                          and all(isinstance(c.get(k), str) and c[k] for k in ('tip', 'utxo_digest')))
    bad = [f'{c.get("name")}@{c.get("label")}' for c in cps if not complete(c)]
    add(not bad, 'every checkpoint record has a height, a tip and a UTXO digest'
        + (f' (incomplete: {", ".join(bad[:5])})' if bad else ''))
    cps = [c for c in cps if complete(c)]
    chain = {h['height']: h.get('hash') for h in evs[0]['headers']} if evs else {}
    on_chain = lambda st: st is not None and chain.get(st[0]) == st[1]
    state = {}
    for label, nodes in HOSTED_LABELS:
        recs = [c for c in cps if c.get('label') == label]
        names = sorted(c.get('name') for c in recs)
        sts = {(c.get('height'), c.get('tip'), c.get('utxo_digest')) for c in recs}
        add(names == sorted(nodes), f'{label}: recorded by exactly {", ".join(nodes)} (got {", ".join(map(str, names)) or "none"})')
        state[label] = next(iter(sts)) if len(sts) == 1 else None
    h = {k: (v[0] if v else None) for k, v in state.items()}
    known = lambda *ks: all(isinstance(h[k], int) for k in ks)
    add(known('maturity') and h['maturity'] >= COINBASE_MATURITY, f'maturity at height {COINBASE_MATURITY} or more')
    add(known('tip-143') and h['tip-143'] == 143, 'tip-143 at height 143')
    add(known('tip-145') and h['tip-145'] == 145, 'tip-145 at height 145')
    add(known('maturity', 'late-joiner', 'payment-1', 'tip-143') and
        h['maturity'] <= h['late-joiner'] < h['payment-1'] < h['tip-143'],
        'maturity ≤ late-joiner < payment-1 < tip-143 (payment 1 mined after the late joiner synced)')
    add(known('tip-145', 'seed-loss', 'partition-ab', 'partition-cd') and
        h['tip-145'] < h['seed-loss'] < min(h['partition-ab'], h['partition-cd']),
        'tip-145 < seed-loss < both partition sides (each side mined after the seed was lost)')
    add(known('partition-ab', 'partition-cd') and h['partition-ab'] < h['partition-cd'],
        'partition-cd higher than partition-ab (the heavier side)')
    for label in ('maturity', 'late-joiner', 'payment-1', 'tip-143', 'tip-145', 'seed-loss',
                  'partition-cd', 'rejoin', 'final'):
        add(on_chain(state[label]), f'{label}: on the final chain')
    add(state['partition-ab'] is not None and not on_chain(state['partition-ab']),
        'partition-ab: a branch the final chain doesn\'t have (the losing side)')
    add(state['rejoin'] is not None and state['rejoin'] == state['partition-cd'],
        'rejoin equal to partition-cd (converged on the heavier side, nothing mined between)')
    add(known('rejoin', 'final') and h['final'] > h['rejoin'], 'final above rejoin (a block mined after rejoining)')
    finals = {(e['txout']['height'], e['txout']['tip'], e['txout']['utxo_digest']) for e in evs}
    add(state['final'] is not None and finals == {state['final']},
        'the final checkpoint is the state every capture recorded')
    return out


def build_report(evs, tips, expect, checkpoints=(), expect_commit=None, expect_same=(), late_joiner=None,
                 expect_network=None, expect_network_id=None, expect_names=None, hosted=None):
    """The report's lines and its failed checks, for evidence `evs`, tip
    records `tips`, expected confirmed totals `expect` (name -> base
    units), checkpoint records, the release candidate's commit, pairs of
    checkpoint labels that must match, the late joiner's name, the
    expected network, network ID and node names, and with `hosted` (the
    network name) the hosted gate's strict checks."""
    fails, lines = [], []
    check = lambda ok, what: (lines.append(f'- {"ok" if ok else "**FAIL**"}: {what}'),
                              None if ok else fails.append(what))
    names = [e.get('name') or '' for e in evs]
    lines.append(f'# Evidence report: {", ".join(names)}\n')
    lines.append('## Identity\n')
    # Distinct captures first: a node passed twice, or copied under another
    # name, would otherwise agree with itself.
    check(all(names) and len(set(names)) == len(names), f'names nonempty and distinct: {names}')
    ids = [e['info'].get('node_id') for e in evs]
    check(all(ids) and len(set(ids)) == len(ids), 'node IDs distinct (one capture per node)')
    for key in ['network', 'chain_id', 'network_id', 'build_commit', 'version']:
        vals = {e['info'].get(key) for e in evs}
        shown = next(iter(vals)) if len(vals) == 1 else ', '.join(sorted(map(str, vals)))
        check(len(vals) == 1, f'{key} the same on every node: `{shown}`')
    if expect_commit is not None:
        check(all(e['info'].get('build_commit') == expect_commit for e in evs),
              f'every node runs the release candidate\'s build commit `{expect_commit}`')
    if expect_network is not None:
        check(all(e['info'].get('network') == expect_network for e in evs),
              f'every node on `{expect_network}`')
    if expect_network_id is not None:
        check(all(e['info'].get('network_id') == expect_network_id for e in evs),
              f'every node on network ID `{expect_network_id[:16]}…`')
    if expect_names is not None:
        check(sorted(names) == sorted(expect_names), f'captures of exactly {", ".join(expect_names)}')
    if {e['info'].get('build_commit') for e in evs} == {'unknown'}:
        lines.append('- note: build commit unknown (build with `BQPCOIN_BUILD_COMMIT=$(git rev-parse HEAD)`)')

    lines.append('\n## Final state\n')
    finals = {(e['txout']['height'], e['txout']['tip'], e['txout']['utxo_digest']) for e in evs}
    h, tip, digest = sorted(finals)[-1]
    check(len(finals) == 1, f'one height, tip and UTXO digest: {h} `{tip[:16]}…` `{digest[:16]}…`')
    for e in evs:
        bad = check_headers(e['headers'], e['txout'])
        check(not bad, f'{e["name"]}: headers 0..{e["txout"]["height"]}, in order, linked, '
                       f'ending at its tip' + (f' ({bad[0]})' if bad else ''))
    common = min(len(e['headers']) for e in evs)
    same = all(e['headers'][:common] == evs[0]['headers'][:common] for e in evs)
    check(same, f'headers 0..{common - 1} identical on every node')

    lines.append('\n## Targets (recomputed from header timestamps)\n')
    network = evs[0]['info']['network']
    problems, rows = verify_retargets(network, evs[0]['headers'], evs[0]['txout'])
    for p in problems:
        check(False, p)
    asert = NETWORKS.get(network, {}).get('half_life') is not None
    if asert and rows:
        lines.extend(asert_table(rows))
        check(all(r['ok'] for r in rows), f'every block\'s target matches ASERT ({len(rows)} blocks)')
    elif rows:
        lines.extend(retarget_table(rows))
        check(all(r['ok'] for r in rows), f'every retarget matches the rule ({len(rows)})')
        if not problems:
            check(True, 'every other block keeps its parent\'s target; headers link')
    elif not asert:
        lines.append(f'No retarget yet (the first is at block {NETWORKS.get(network, {}).get("interval", "?")}).')

    lines.append('\n## Wallets\n')
    for e in evs:
        if e['info'].get('wallet') is not None:
            check(wallet_recorded(e['wallet']), f'{e["name"]}: its loaded wallet\'s balances were recorded')
        elif e['wallet'] is not None:
            check(False, f'{e["name"]}: wallet balances recorded, but getinfo shows no wallet')
    lines.append('| Node | Confirmed | Spendable | Immature | Reserved | Policy (spendable/locked/needs others/reserved) |')
    lines.append('|---|---:|---:|---:|---:|---|')
    for e in evs:
        w = e['wallet']
        if not wallet_recorded(w):
            lines.append(f'| {e["name"]} | (no wallet) | | | | |')
            continue
        b, pb = w['balances'], w.get('policy_balance', {})
        lines.append(f'| {e["name"]} | {b["confirmed"]} | {b["spendable"]} | {b["immature"]} | '
                     f'{b["reserved"]} | {pb.get("spendable", 0)}/{pb.get("locked", 0)}/'
                     f'{pb.get("needs_others", 0)}/{pb.get("reserved", 0)} |')
    for e in evs:
        w = e['wallet']
        if wallet_recorded(w):
            b = w['balances']
            check(b['confirmed'] == b['spendable'] + b['immature'] + b['reserved']
                  and w['balance'] == b['confirmed'],
                  f'{e["name"]}: confirmed = spendable + immature + reserved = balance')
    for name, want in expect.items():
        e = next((e for e in evs if e['name'] == name), None)
        got = e['wallet']['balances']['confirmed'] if e and wallet_recorded(e['wallet']) else None
        check(got == int(want), f'{name}: confirmed {got}, expected {want}')

    lines.append('\n## Memory and caches\n')
    lines.append('| Node | Peak (VmHWM) | Current (VmRSS) | Verification caches |')
    lines.append('|---|---:|---:|---|')
    for e in evs:
        m = e.get('memory') or {}
        kb = lambda k: f'{m[k] / 1024:.1f} MiB' if m.get(k) else 'n/a'
        lines.append(f'| {e["name"]} | {kb("peak_kb")} | {kb("rss_kb")} | '
                     f'{e["info"].get("verification_caches")} |')

    if checkpoints or expect_same:
        lines.append('\n## Checkpoints\n')
        checkpoint_report(list(checkpoints), evs[0]['headers'], expect_same, check, lines)
        # One block, one UTXO set: every record of a (height, tip), at any
        # label, and every capture at it, must give the same digest.
        seen = {}
        for c in list(checkpoints) + [e['txout'] for e in evs]:
            seen.setdefault((c.get('height'), c.get('tip')), set()).add(c.get('utxo_digest'))
        split = sorted(f'{h} `{str(t)[:16]}…`' for (h, t), d in seen.items() if len(d) > 1)
        check(not split, 'one UTXO digest for each (height, tip) across checkpoints and captures'
              + (f' (several at {", ".join(split[:3])})' if split else ''))

    if hosted is not None:
        lines.append(f'\n## Hosted rehearsal gate (strict, `{hosted}`)\n')
        if hosted != HOSTED_NETWORK:
            lines.append(f'- note: checked as the local rehearsal on `{hosted}`, not the hosted gate')
        for ok, what in hosted_problems(evs, list(checkpoints), hosted, expect_commit):
            check(ok, what)

    if late_joiner is not None:
        lines.append('\n## Late joiner\n')
        st = sync_time(tips, late_joiner)
        check(st is not None, f'{late_joiner}: sync time from its recorded tips'
              + (f': {st[0]:.1f} s to height {st[1]}' if st else ' (not enough tip records)'))

    if tips:
        lines.append('\n## Propagation (first seen, from synchronised clocks)\n')
        first = {}
        for t in tips:
            first.setdefault(t['tip'], {}).setdefault(t['name'], t['t'])
        spreads = sorted(max(v.values()) - min(v.values()) for v in first.values() if len(v) > 1)
        if spreads:
            med = statistics.median(spreads)
            lines.append(f'{len(spreads)} tips seen by two or more nodes: median spread '
                         f'{med:.3f} s, largest {spreads[-1]:.3f} s (between the first and last '
                         f'node to see each; a node that was down shows a large spread).')
        else:
            lines.append('No tip was seen by two or more watched nodes.')

    lines.append(f'\n**{"FAILED: " + str(len(fails)) + " check(s)" if fails else "All checks passed"}.**')
    return lines, fails


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def synthetic(network, times, targets=None):
    """Headers with the given timestamps (height 0 first), each target the
    network's rule's unless overridden in `targets` (height -> target)."""
    net = NETWORKS[network]
    headers, target = [], net['genesis']
    for h, t in enumerate(times):
        if net['half_life'] is not None:
            target = asert_target(net, times[1] if h >= 1 else 0, h - 1, times[h - 1]) if h else net['genesis']
        elif h > 0 and h % net['interval'] == 0:
            start = max(h - net['interval'], 1)
            expected = net['spacing'] * ((h - 1) - start)
            used = min(max(times[h - 1] - times[start], expected // 4), expected * 4)
            target = min(max(target * used // expected, 1), net['limit'])
        if targets and h in targets:
            target = targets[h]
        headers.append({'height': h, 'hash': f'h{h}', 'prev': f'h{h - 1}' if h else '',
                        'time': t, 'target': f'{target:032x}'})
    return headers


# Regtest's block-10 target for blocks 900 s apart: 1.5 times the genesis
# target (the window's span is 8 x 900 s against 8 x 600 s). Rust's
# tests/testnet.rs pins the same value from the node's own rule.
PROPORTIONAL_10 = '17fffffffffffffffffffffffffffffe'
# The rehearsal network's (ASERT, 12 h) block-144 target for blocks 900 s
# apart: block 143 is 42,600 s behind schedule, so the target is genesis x
# 2^(42600/43200), through the integer approximation. Rust's
# tests/testnet.rs pins the same value from the node's own rule.
ASERT_144_PIN = '1fb19ffffffffffffffffffffffffffe'
# The same for blocks 1 s apart: block 143 is 85,658 s ahead, so the
# exponent is negative and its truncation toward zero matters.
ASERT_144_AHEAD_PIN = '04165bffffffffffffffffffffffffff'


def selftest(_):
    t0 = 1796083200
    # The window rule (regtest): one retarget at block 10, over 8 intervals.
    rg = 'bqpcoin-regtest'
    g = NETWORKS[rg]['genesis']
    cases = [
        ('proportional', [t0 + 900 * h for h in range(12)], 'proportional', g * 3 // 2),
        ('fastest', [t0 + h for h in range(12)], 'fastest (x1/4)', g // 4),
        ('slowest', [t0 + 6000 * h for h in range(12)], 'slowest (x4)', min(g * 4, NETWORKS[rg]['limit'])),
    ]
    for name, times, kind, want in cases:
        problems, rows = verify_retargets(rg, synthetic(rg, times))
        assert not problems, (name, problems)
        assert len(rows) == 1 and rows[0]['height'] == 10 and rows[0]['intervals'] == 8, rows
        assert rows[0]['kind'].startswith(kind), (name, rows[0]['kind'])
        assert int(rows[0]['recorded'], 16) == want, name
    assert f'{g * 3 // 2:032x}' == PROPORTIONAL_10, f'{g * 3 // 2:032x}'
    bad = synthetic(rg, [t0 + 900 * h for h in range(12)], {10: g})
    assert any('block 10' in p for p in verify_retargets(rg, bad)[0])
    off = synthetic(rg, [t0 + 900 * h for h in range(12)], {5: g - 1})
    assert any('outside a retarget' in p for p in verify_retargets(rg, off)[0])

    # ASERT (the rehearsal network): on schedule the target stays; behind,
    # it eases; ahead, it hardens; every block is checked.
    net = 'bqpcoin-testnet-rehearsal'
    n = NETWORKS[net]
    g = n['genesis']
    on = synthetic(net, [t0 + 600 * h for h in range(150)])
    problems, rows = verify_retargets(net, on)
    assert not problems and len(rows) == 149 and all(int(r['recorded'], 16) == g for r in rows), problems
    behind = synthetic(net, [t0 + 900 * h for h in range(150)])
    problems, rows = verify_retargets(net, behind)
    assert not problems, problems
    assert rows[143]['height'] == 144 and rows[143]['behind'] == 42600, rows[143]
    assert rows[143]['recorded'] == ASERT_144_PIN, rows[143]['recorded']
    assert g < int(rows[143]['recorded'], 16) < 2 * g
    ahead = synthetic(net, [t0 + h for h in range(150)])
    assert not verify_retargets(net, ahead)[0]
    assert ahead[144]['target'] == ASERT_144_AHEAD_PIN, ahead[144]['target']
    # A whole half-life behind doubles the target exactly.
    assert asert_target(n, 600, 1, 600 + 43200) == 2 * g
    # The floor holds.
    assert asert_target(n, 600, 1, 600 + 50 * 43200) == n['limit']
    # A wrong target anywhere is caught, block 1 included.
    for h in (1, 2, 77, 149):
        wrong = synthetic(net, [t0 + 900 * k for k in range(150)], {h: int(behind[h]['target'], 16) - 1})
        assert any(f'block {h}:' in p for p in verify_retargets(net, wrong)[0]), h
    broken = synthetic(net, [t0 + 900 * h for h in range(10)])
    broken[5]['prev'] = 'elsewhere'
    assert any('does not link' in p for p in verify_retargets(net, broken)[0])
    # Incomplete, duplicate or out-of-order headers are refused before any
    # window lookup, also when the list's length and last hash still fit.
    full = synthetic(net, [t0 + 900 * h for h in range(151)])
    tip = {'height': 150, 'tip': full[150]['hash'], 'utxo_digest': 'd'}
    assert not verify_retargets(net, full, tip)[0]
    assert 'incomplete' in verify_retargets(net, full[:144], tip)[0][0]
    dup = full[:150] + [dict(full[149])]
    dup[-1]['hash'] = full[150]['hash']
    assert 'duplicate' in verify_retargets(net, dup, tip)[0][0]
    swapped = full[:]
    swapped[10], swapped[11] = swapped[11], swapped[10]
    assert 'out of order' in verify_retargets(net, swapped, tip)[0][0]
    assert verify_retargets(net, [], tip)[0] == ['no headers']

    # The report: distinct captures, recorded wallets, the median.
    def ev(name, node_id, wallet=True, recorded=True, confirmed=5):
        b = {'confirmed': confirmed, 'spendable': confirmed, 'immature': 0, 'reserved': 0}
        return {'name': name, 'txout': tip, 'headers': full,
                'info': {'network': net, 'chain_id': 'c', 'network_id': 'n', 'build_commit': 'x',
                         'version': 'v', 'node_id': node_id,
                         'wallet': {'locked': True} if wallet else None},
                'wallet': {'balance': confirmed, 'balances': b} if wallet and recorded else None}
    ok = lambda evs, tips=(), expect=None: not build_report(evs, list(tips), expect or {})[1]
    good = [ev('A', 'a'), ev('B', 'b', wallet=False)]
    assert ok(good), build_report(good, [], {})[1]
    assert ok(good, expect={'A': '5'}) and not ok(good, expect={'A': '4'})
    assert not ok([ev('A', 'a'), ev('B', 'a')]), 'a copy of A under another name'
    assert not ok([ev('A', 'a'), ev('A', 'b')]), 'one name twice'
    assert not ok([ev('A', 'a'), ev('', 'b')]), 'an empty name'
    assert not ok([ev('A', 'a', recorded=False), ev('B', 'b')]), 'a loaded wallet not recorded'
    empty = ev('A', 'a')
    empty['wallet'] = {}
    assert not ok([empty, ev('B', 'b')]), 'a loaded wallet recorded as {}'
    assert not ok([empty, ev('B', 'b')], expect={'A': '0'}), 'and no expectation met by it'
    zero = [ev('A', 'a', confirmed=0), ev('B', 'b')]
    assert ok(zero, expect={'A': '0'}), 'a real zero balance passes'
    for bad in (False, -1, 2**64, 1.0, '0'):
        w = ev('A', 'a', confirmed=0)
        w['wallet']['balance'] = bad
        w['wallet']['balances']['confirmed'] = bad
        w['wallet']['balances']['spendable'] = bad
        assert not ok([w, ev('B', 'b')], expect={'A': '0'}), f'amount {bad!r} refused'
    stray = ev('B', 'b', wallet=False)
    stray['wallet'] = ev('X', 'x')['wallet']
    assert not ok([ev('A', 'a'), stray]), 'balances recorded for a node without a wallet'
    tips = [{'tip': 'x', 'name': 'A', 't': 0}, {'tip': 'x', 'name': 'B', 't': 1},
            {'tip': 'y', 'name': 'A', 't': 0}, {'tip': 'y', 'name': 'B', 't': 9}]
    assert any('median spread 5.000 s' in line for line in build_report(good, tips, {})[0])

    # The release candidate's commit.
    assert not build_report(good, [], {}, expect_commit='x')[1]
    assert build_report(good, [], {}, expect_commit='y')[1]

    # Checkpoints: agreement at each label, the targets the final chain
    # has, and pairs of labels that must match.
    def cp(name, label, h, tip=None, digest='d', target=None, nxt=None):
        return {'name': name, 'label': label, 'height': h, 'tip': tip or full[h]['hash'],
                'utxo_digest': digest, 'target': target or full[h]['target'],
                'next_target': nxt or (full[h + 1]['target'] if h + 1 < len(full) else None)}
    rep = lambda cps, same=(): build_report(good, [], {}, checkpoints=cps, expect_same=list(same))[1]
    fine = [cp('A', 'tip-143', 143), cp('B', 'tip-143', 143), cp('A', 'ab', 7, tip='side', digest='e'),
            cp('B', 'ab', 7, tip='side', digest='e'), cp('A', 'cd', 9), cp('A', 'rejoin', 9)]
    assert not rep(fine, [('cd', 'rejoin')]), rep(fine, [('cd', 'rejoin')])
    assert rep(fine + [cp('B', 'tip-143', 143, digest='other')]), 'one name twice at a label'
    assert rep([cp('A', 'x', 5), cp('B', 'x', 5, digest='other')]), 'digests disagree'
    assert rep([cp('A', 'x', 5), cp('B', 'x', 6)]), 'heights disagree'
    assert rep([cp('A', 'x', 143, nxt=full[143]['target'])]), 'a next target the chain does not have'
    assert rep([cp('A', 'x', 143, target='00' * 16)]), 'a tip target the chain does not have'
    assert rep(fine, [('cd', 'tip-143')]), 'labels that must match but do not'
    assert rep(fine, [('cd', 'missing')]), 'a label that must match but was not recorded'

    # Late joiner: from its first tip to the height others had by then.
    joins = [{'name': 'A', 't': 0, 'height': 100, 'tip': 'a'}, {'name': 'D', 't': 10, 'height': 0, 'tip': 'g'},
             {'name': 'D', 't': 15, 'height': 50, 'tip': 'm'}, {'name': 'D', 't': 22.5, 'height': 100, 'tip': 'a'}]
    assert sync_time(joins, 'D') == (12.5, 100), sync_time(joins, 'D')
    assert sync_time(joins[:3], 'D') is None and sync_time(joins, 'X') is None
    assert not build_report(good, joins, {}, late_joiner='D')[1]
    assert build_report(good, joins[:3], {}, late_joiner='D')[1]

    # The hosted gate (--hosted): a whole run as the plan records it passes;
    # missing hosts, labels or phases, the wrong heights or branches, and
    # the cheaper rehearsal network don't.
    def hosted_run(network):
        chain = synthetic(network, [t0 + 600 * k for k in range(151)])
        heights = {'maturity': 100, 'late-joiner': 100, 'payment-1': 101, 'tip-143': 143, 'tip-145': 145,
                   'seed-loss': 146, 'partition-ab': 147, 'partition-cd': 149, 'rejoin': 149, 'final': 150}
        cps = []
        for label, nodes in HOSTED_LABELS:
            h = heights[label]
            side = label == 'partition-ab'
            for n in nodes:
                cps.append({'name': n, 'label': label, 'height': h,
                            'tip': 'side-ab' if side else chain[h]['hash'], 'utxo_digest': f'u{h}{side}',
                            'target': chain[h]['target'] if not side else 'ff',
                            'next_target': chain[h + 1]['target'] if h + 1 < len(chain) and not side else None})
        top = {'height': 150, 'tip': chain[150]['hash'], 'utxo_digest': 'u150False'}
        evs = [{'name': n, 'txout': top, 'headers': chain, 'wallet': None,
                'info': {'network': network, 'chain_id': 'c', 'network_id': 'n', 'build_commit': 'c' * 40,
                         'version': 'v', 'node_id': n.lower(), 'wallet': None}} for n in HOSTED_FINAL]
        return evs, cps
    def hosted(evs, cps, network=HOSTED_NETWORK, commit='c' * 40):
        return build_report(evs, [], {}, checkpoints=cps, expect_commit=commit,
                            expect_same=[('partition-cd', 'rejoin')], hosted=network)[1]
    evs, cps = hosted_run(HOSTED_NETWORK)
    assert len(cps) == 40 and not hosted(evs, cps), hosted(evs, cps)
    drop = lambda keep: [c for c in cps if keep(c)]
    assert hosted(evs, drop(lambda c: not (c['label'] == 'rejoin' and c['name'] == 'B'))), 'a rejoin host missing'
    assert hosted(evs, drop(lambda c: c['label'] != 'tip-143')), 'a whole label missing'
    assert hosted(evs, drop(lambda c: c['name'] == 'D' and c['label'] in ('partition-cd', 'rejoin'))), \
        'only the two D records'
    assert hosted(evs, cps + [dict(cps[0], name='D')]), 'a node recording a label it is not part of'
    assert hosted(evs[:3], cps), 'a final capture missing'
    assert hosted(evs, cps, commit='unknown'), 'no full commit'
    assert hosted(evs, cps, commit=None), 'no commit at all'
    moved = [dict(c, height=142, tip='h142', target=evs[0]['headers'][142]['target'],
                  next_target=evs[0]['headers'][143]['target']) if c['label'] == 'tip-143' else c for c in cps]
    assert hosted(evs, moved), 'tip-143 not at 143'
    on_chain_ab = [dict(c, tip='h147', target=evs[0]['headers'][147]['target'],
                        next_target=evs[0]['headers'][148]['target']) if c['label'] == 'partition-ab' else c
                   for c in cps]
    assert hosted(evs, on_chain_ab), 'partition-ab on the final chain: no losing branch'
    # The reviewer's two: partition-ab records without tip and digest (a
    # missing tip is no losing branch), and late-joiner rows at maturity's
    # block with another digest (one block, two UTXO sets).
    bare = [{k: v for k, v in c.items() if k not in ('tip', 'utxo_digest')} if c['label'] == 'partition-ab' else c
            for c in cps]
    assert hosted(evs, bare), 'partition-ab without tip and digest'
    assert any('incomplete' in f for f in hosted(evs, bare)), hosted(evs, bare)
    twin = [dict(c, utxo_digest='another') if c['label'] == 'late-joiner' else c for c in cps]
    assert any('one UTXO digest' in f for f in hosted(evs, twin)), hosted(evs, twin)
    assert build_report(evs, [], {}, checkpoints=twin)[1], 'the generic report catches it too'
    stale = [dict(c, utxo_digest='other') if c['label'] == 'final' else c for c in cps]
    assert hosted(evs, stale), 'the final checkpoint isn\'t the captured state'
    # The local rehearsal's network: valid evidence, but not the gate.
    revs, rcps = hosted_run('bqpcoin-testnet-rehearsal')
    assert any('bqpcoin-testnet-1' in f for f in hosted(revs, rcps)), 'the rehearsal network is not the testnet'
    assert not hosted(revs, rcps, network='bqpcoin-testnet-rehearsal'), 'its structure is otherwise valid'
    # The generic options.
    assert build_report(evs, [], {}, expect_network='bqpcoin-testnet-rehearsal')[1]
    assert not build_report(evs, [], {}, expect_network=HOSTED_NETWORK, expect_names=list('ABCD'))[1]
    assert build_report(evs, [], {}, expect_names=list('SABCD'))[1]
    assert build_report(evs, [], {}, expect_network_id='m')[1]
    print('selftest OK')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    def node_args(p):
        p.add_argument('--bin', default=os.environ.get('BQPCOIN', 'target/release/bqpcoin'))
        p.add_argument('--datadir', required=True)
        p.add_argument('--network', required=True)
        p.add_argument('--name', required=True)
        p.add_argument('--out', required=True)

    c = sub.add_parser('collect')
    node_args(c)
    c.add_argument('--pid', type=int)
    w = sub.add_parser('watch')
    node_args(w)
    w.add_argument('--interval', type=float, default=0.5)
    r = sub.add_parser('report')
    r.add_argument('evidence', nargs='+')
    r.add_argument('--tips', nargs='*', default=[])
    r.add_argument('--expect', nargs='*', default=[])
    r.add_argument('--checkpoints', nargs='*', default=[])
    r.add_argument('--expect-commit')
    r.add_argument('--expect-same', nargs='*', default=[])
    r.add_argument('--late-joiner')
    r.add_argument('--expect-network')
    r.add_argument('--expect-network-id')
    r.add_argument('--expect-names')
    r.add_argument('--hosted', action='store_true')
    r.add_argument('--hosted-network', help=argparse.SUPPRESS)
    r.add_argument('--out')
    k = sub.add_parser('checkpoint')
    node_args(k)
    k.add_argument('--label', required=True)
    k.add_argument('--pid', type=int)
    t = sub.add_parser('retarget')
    t.add_argument('evidence')
    sub.add_parser('selftest')
    a = ap.parse_args()
    {'collect': collect, 'watch': watch, 'report': report, 'checkpoint': checkpoint,
     'retarget': retarget, 'selftest': selftest}[a.cmd](a)


if __name__ == '__main__':
    main()
