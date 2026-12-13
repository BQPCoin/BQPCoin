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

  evidence.py report A.json B.json ... [--tips *.tips.jsonl]
      [--expect NAME=BASE_UNITS ...] [--out report.md]
      Check the nodes agree (network, IDs, build commit, final height, tip and
      UTXO digest, headers), verify every retarget from the recorded header
      timestamps, reconcile each wallet's balances (and any expected
      confirmed totals), and tabulate memory, caches and propagation. Exits
      non-zero if any check fails.

  evidence.py retarget A.json
      Only the retarget verification, for one node's headers.

  evidence.py selftest
      The retarget rule on synthetic schedules (proportional, fastest,
      slowest, a wrong target), with pinned values Rust's own tests share.

The retarget rule is written out here from docs/ARCHITECTURE.md, not taken
from the Rust code: at a height h divisible by the network's interval, the
window runs from block max(h - interval, 1) to block h - 1; its span is the
difference of their timestamps, clamped to [expected / 4, expected * 4],
with expected = spacing * (number of intervals in the window); the new
target is floor(old * span / expected), clamped to [1, pow_limit]. Every
other block keeps its parent's target.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import time

MAX = 2**128 - 1

# Per network, from the consensus parameters (docs/ARCHITECTURE.md, §4 and
# §5c): retarget interval, target spacing, PoW floor and genesis target.
# tests/testnet.rs checks src/params.rs still has these values.
NETWORKS = {
    'bqpcoin-main': dict(interval=2016, spacing=600, limit=MAX >> 8, genesis=MAX >> 12),
    'bqpcoin-testnet-1': dict(interval=144, spacing=600, limit=MAX >> 4, genesis=MAX >> 12),
    'bqpcoin-testnet-rehearsal': dict(interval=144, spacing=600, limit=MAX >> 1, genesis=MAX >> 4),
    'bqpcoin-regtest': dict(interval=10, spacing=600, limit=MAX >> 1, genesis=MAX >> 4),
}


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
    """Check every header's target against the rule, once the headers are
    a complete sequence ([`check_headers`]). Returns (problems, rows): one
    row per retarget, with its window, span and the computed and recorded
    targets."""
    net = NETWORKS.get(network)
    if net is None:
        return [f'unknown network {network!r}'], []
    bad = check_headers(headers, txout)
    if bad:
        return bad, []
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
    problems, rows = verify_retargets(ev['info']['network'], ev['headers'], ev['txout'])
    print('\n'.join(retarget_table(rows)) if rows else 'no retarget yet')
    for p in problems:
        print('FAIL ' + p)
    sys.exit(1 if problems else 0)


# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

def report(a):
    evs = [json.load(open(p)) for p in a.evidence]
    tips = [json.loads(line) for path in a.tips for line in open(path)]
    lines, fails = build_report(evs, tips, dict(x.split('=', 1) for x in a.expect))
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


def build_report(evs, tips, expect):
    """The report's lines and its failed checks, for evidence `evs`, tip
    records `tips` and expected confirmed totals `expect` (name -> base
    units)."""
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

    lines.append('\n## Retargets (recomputed from header timestamps)\n')
    network = evs[0]['info']['network']
    problems, rows = verify_retargets(network, evs[0]['headers'], evs[0]['txout'])
    for p in problems:
        check(False, p)
    if rows:
        lines.extend(retarget_table(rows))
        check(all(r['ok'] for r in rows), f'every retarget matches the rule ({len(rows)})')
    else:
        lines.append(f'No retarget yet (the first is at block {NETWORKS.get(network, {}).get("interval", "?")}).')
    if not problems:
        check(True, 'every other block keeps its parent\'s target; headers link')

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
    rule's unless overridden in `targets` (height -> target)."""
    net = NETWORKS[network]
    headers, target = [], net['genesis']
    for h, t in enumerate(times):
        if h > 0 and h % net['interval'] == 0:
            start = max(h - net['interval'], 1)
            expected = net['spacing'] * ((h - 1) - start)
            used = min(max(times[h - 1] - times[start], expected // 4), expected * 4)
            target = min(max(target * used // expected, 1), net['limit'])
        if targets and h in targets:
            target = targets[h]
        headers.append({'height': h, 'hash': f'h{h}', 'prev': f'h{h - 1}' if h else '',
                        'time': t, 'target': f'{target:032x}'})
    return headers


# The rehearsal network's block-144 target for blocks 900 s apart: 1.5 times
# the genesis target (the span is 142 x 900 s against 142 x 600 s). Rust's
# tests/testnet.rs pins the same value from the node's own rule.
PROPORTIONAL_144 = '17fffffffffffffffffffffffffffffe'


def selftest(_):
    net = 'bqpcoin-testnet-rehearsal'
    g = NETWORKS[net]['genesis']
    t0 = 1796083200
    cases = [
        ('proportional', [t0 + 900 * h for h in range(146)], 'proportional', g * 3 // 2),
        ('fastest', [t0 + h for h in range(146)], 'fastest (x1/4)', g // 4),
        ('slowest', [t0 + 6000 * h for h in range(146)], 'slowest (x4)', min(g * 4, NETWORKS[net]['limit'])),
    ]
    for name, times, kind, want in cases:
        problems, rows = verify_retargets(net, synthetic(net, times))
        assert not problems, (name, problems)
        assert len(rows) == 1 and rows[0]['height'] == 144 and rows[0]['intervals'] == 142, rows
        assert rows[0]['kind'].startswith(kind), (name, rows[0]['kind'])
        assert int(rows[0]['recorded'], 16) == want, name
    assert f'{g * 3 // 2:032x}' == PROPORTIONAL_144, f'{g * 3 // 2:032x}'
    # The testnet's own first retarget at its expected 85,200 s span: unchanged.
    tn = 'bqpcoin-testnet-1'
    rows = verify_retargets(tn, synthetic(tn, [t0 + 600 * h for h in range(146)]))[1]
    assert rows[0]['span'] == rows[0]['expected'] == 85200 and rows[0]['ratio'] == 1.0
    assert rows[0]['recorded'] == rows[0]['old']
    # A wrong target, a target changed off a retarget, a broken link: caught.
    bad = synthetic(net, [t0 + 900 * h for h in range(146)], {144: g})
    assert any('block 144' in p for p in verify_retargets(net, bad)[0])
    off = synthetic(net, [t0 + 900 * h for h in range(146)], {50: g - 1})
    assert any('outside a retarget' in p for p in verify_retargets(net, off)[0])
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
    r.add_argument('--out')
    t = sub.add_parser('retarget')
    t.add_argument('evidence')
    sub.add_parser('selftest')
    a = ap.parse_args()
    {'collect': collect, 'watch': watch, 'report': report,
     'retarget': retarget, 'selftest': selftest}[a.cmd](a)


if __name__ == '__main__':
    main()
