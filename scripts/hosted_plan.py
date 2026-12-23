#!/usr/bin/env python3
"""The hosted testnet rehearsal's exact commands, host by host.

Standard library only. From a roster (a JSON file: the release candidate's
commit, each host's public address, paths, and the node IDs and wallet
addresses as they become known), writes the runbook of
docs/ARCHITECTURE.md §5c as Markdown: every command each of the five hosts
runs, in order, with the evidence each step records (scripts/evidence.py).

  hosted_plan.py ROSTER.json [--out PLAN.md]
  hosted_plan.py --example            print an example roster
  hosted_plan.py selftest

Values not known yet print as placeholders (<S_NODE_ID>, <ADDR_A>): run
step 1, put the node IDs (each node's `node id` log line) and A's and C's
wallet addresses into the roster, and generate the plan again. The plan
refuses a roster that would break the run or prove the wrong thing: a
network other than the public testnet (`test`: the gate is the testnet's
real PoW; the cheap `test-rehearsal` network is CI's, in
scripts/testnet_rehearsal.sh), a host missing, two hosts on one address or
in one IPv4 /16 (the testnet allows one outbound peer per network group),
a malformed commit, network ID, node ID or address.

The reports it writes are the gate's strict ones (`evidence.py report
--hosted`, and the seed-loss check with the network, commit and all five
nodes required). With `network_id` in the roster (C's testnet network ID:
`getinfo` on any host), both reports require it too.
"""
import argparse
import ipaddress
import json
import re
import sys

HOSTS = ('S', 'A', 'B', 'C', 'D')
ROLES = {
    'S': 'the seed (stopped at step 7)',
    'A': 'the payer and first miner',
    'B': 'a relay',
    'C': 'the payee',
    'D': 'the late joiner, later the heavier side\'s miner',
}
COIN = 100_000_000
FEE = '10000base'
EXAMPLE = {
    'commit': '0' * 40,
    'network': 'test',
    'port': 19333,
    'bin': '/opt/bqpcoin/bqpcoin',
    'evidence_script': '/opt/bqpcoin/evidence.py',
    'datadir': '/var/lib/bqpcoin-test',
    'evidence_dir': '/var/lib/bqpcoin-evidence',
    'hosts': {
        'S': {'address': '198.51.100.10'},
        'A': {'address': '203.0.113.20'},
        'B': {'address': '192.0.2.30'},
        'C': {'address': '100.64.40.40'},
        'D': {'address': '172.16.50.50'},
    },
    'node_ids': {},
    'wallets': {},
}
NODE_ID = re.compile(r'^bqp1[0-9a-z]{20,}$')


def problems(roster):
    """Why a roster can't be used (an empty list if it can)."""
    out = []
    if not re.fullmatch(r'[0-9a-f]{40}', str(roster.get('commit', ''))):
        out.append('commit: the release candidate\'s full 40-hex commit')
    hosts = roster.get('hosts')
    if not isinstance(hosts, dict) or set(hosts) != set(HOSTS):
        out.append(f'hosts: exactly {", ".join(HOSTS)}')
        return out
    addrs = {}
    for h in HOSTS:
        a = str(hosts[h].get('address', ''))
        if not a or any(c.isspace() for c in a) or '/' in a:
            out.append(f'hosts.{h}.address: a public IP address or DNS name')
        addrs[h] = a
    if len(set(addrs.values())) != len(addrs):
        out.append('hosts: every host needs its own address')
    groups = {}
    for h, a in addrs.items():
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue  # a DNS name: its group can't be checked here
        if ip.version == 4:
            groups.setdefault(ipaddress.ip_network(f'{a}/16', strict=False), []).append(h)
    for net, hs in groups.items():
        if len(hs) > 1:
            out.append(f'hosts {", ".join(hs)} share {net}: the testnet allows one outbound peer per /16')
    for h, nid in (roster.get('node_ids') or {}).items():
        if h not in HOSTS or not NODE_ID.match(str(nid)):
            out.append(f'node_ids.{h}: a bqp1… node ID from that node\'s `node id` line')
    for h, w in (roster.get('wallets') or {}).items():
        if h not in ('A', 'C') or not NODE_ID.match(str(w)):
            out.append(f'wallets.{h}: a bqp1… address printed by `wallet create` (A and C only)')
    if roster.get('network', 'test') != 'test':
        out.append('network: the hosted rehearsal runs on the public testnet, `test` '
                   '(the cheap `test-rehearsal` network is for scripts/testnet_rehearsal.sh)')
    nid = roster.get('network_id')
    if nid is not None and not re.fullmatch(r'[0-9a-f]{128}', str(nid)):
        out.append('network_id: the testnet\'s 128-hex network ID (`getinfo` on a host)')
    if not isinstance(roster.get('port', 19333), int):
        out.append('port: a number')
    return out


def plan(roster):
    r = dict(EXAMPLE, **roster)
    port, net = r['port'], r['network']
    bin_, ev, data, evs = r['bin'], r['evidence_dir'], r['datadir'], r['evidence_script']
    ids, wallets = r.get('node_ids') or {}, r.get('wallets') or {}
    addr = {h: r['hosts'][h]['address'] for h in HOSTS}
    nid = lambda h: ids.get(h, f'<{h}_NODE_ID>')
    pin = lambda h: f'{nid(h)}@{addr[h]}:{port}'
    w = lambda h: wallets.get(h, f'<ADDR_{h}>')
    common = f'--datadir {data} --network {net}'
    nid_flag = f' --expect-network-id {r["network_id"]}' if r.get('network_id') else ''
    out = []
    say = out.append

    def host(h, *cmds):
        say(f'\n**{h}** ({addr[h]}):\n\n```bash')
        out.extend(cmds)
        say('```')

    def node(h, *flags):
        # The run starts an empty chain. A build's minimum chain work comes
        # from an older one, and would keep these nodes from downloading it.
        extra = ' '.join(('--min-chain-work 0', *flags))
        return (f'nohup {bin_} node --network {net} --listen 0.0.0.0:{port} --datadir {data} {extra} '
                f'>> {ev}/{h}.node.log 2>&1 & echo $! > {ev}/{h}.pid').replace('  ', ' ')

    stop = f'{bin_} rpc stop {common} && while kill -0 "$(cat {ev}/$NODE.pid)" 2>/dev/null; do sleep 1; done'
    rpc = lambda *a: f'{bin_} rpc {" ".join(map(str, a))} {common}'
    cli = lambda *a: f'{bin_} {" ".join(map(str, a))} {common}'

    def checkpoint(label, hosts):
        say(f'\nCheckpoint **{label}**: every miner paused first (a pause that returned is final), then on '
            f'{", ".join(hosts)}:\n\n```bash')
        say(f'python3 {evs} checkpoint --bin {bin_} {common} --name $NODE --label {label} '
            f'--out {ev}/$NODE.checkpoints.jsonl --pid "$(cat {ev}/$NODE.pid)"')
        say('```')
        say('\nThe heights, tips and UTXO digests it prints must agree on every host (the final report '
            'checks them all again).')

    say('# Hosted testnet rehearsal: the commands')
    say('')
    say(f'Release candidate `{r["commit"]}`, network `{net}`, P2P port {port}. Generated by '
        '`scripts/hosted_plan.py` from the roster; the runbook and what each step shows are in '
        'docs/ARCHITECTURE.md §5c. Run every command as the node\'s user; `$NODE` is the host\'s '
        'letter (`export NODE=A` on A).')
    say('')
    say('| Host | Address | Role | Node ID |')
    say('|---|---|---|---|')
    for h in HOSTS:
        say(f'| {h} | {addr[h]} | {ROLES[h]} | `{nid(h)}` |')
    missing = [f'node IDs of {", ".join(x for x in HOSTS if x not in ids)}' if len(ids) < 5 else None,
               'wallet addresses of A and C' if not {'A', 'C'} <= set(wallets) else None]
    missing = [m for m in missing if m]
    if missing:
        say(f'\n**Not known yet:** {"; ".join(missing)}. Run step 1, add them to the roster, and generate '
            'the plan again before step 2.')

    say('\n## 0. Every host: binary, clock, network, watcher\n')
    say(f'The binary is the release candidate\'s (`getinfo` reports its `build_commit`); its SHA-256 must be '
        f'the one in the draft release\'s SHA256SUMS. The clock must be NTP-synchronised (propagation is '
        f'measured across hosts). TCP {port} must be reachable from the other hosts; the RPC (port {port + 1}) '
        'listens on loopback only.')
    say(f'\n```bash\nexport NODE=<this host\'s letter>\nexport BQPCOIN_PASSPHRASE=<a passphrase for this '
        f'rehearsal only>\nmkdir -p {data} {ev}\nsha256sum {bin_}\n'
        f'{bin_} params | sed -n \'/^bqpcoin-testnet-1/,/genesis/p\'\n'
        f'timedatectl show -p NTPSynchronized\n'
        f'nohup python3 {evs} watch --bin {bin_} {common} --name $NODE --out {ev}/$NODE.tips.jsonl '
        f'> {ev}/$NODE.watch.log 2>&1 &\n```')
    say('\nThe watcher runs for the whole rehearsal and rides out restarts (start D\'s only at step 4).')

    say('\nStep 3 of the runbook, the checkpoint, is each **Checkpoint** below: pause every miner, then '
        'record the same label on every host named.')
    say('\n## 1. Start\n')
    host('S', node('S', '--no-default-seeds'), f"grep -m1 '^node id' {ev}/S.node.log")
    for h in ('A', 'B', 'C'):
        cmds = [node(h, f'--seed {pin("S")}'), f"grep -m1 '^node id' {ev}/{h}.node.log"]
        if h in ('A', 'C'):
            cmds.append(cli('wallet create') + f'    # prints the address: wallets.{h} in the roster')
        if h == 'A':
            cmds += ['NODE=A; ' + stop, node('A', f'--seed {pin("S")}', f'--mine-to {w("A")}', '--mine-paused')]
        host(h, *cmds)

    say('\n## 2. Mine to maturity, the wallet locked\n')
    host('A', rpc('setmining', 'true', 100),
         f'watch -n 60 "{cli("wallet balances")}"    # until spendable covers payment 1 (tip 100)')
    say('\nWith other miners, pause each (`setmining false`) once the height is reached. Leave A\'s wallet '
        'locked until then.')
    checkpoint('maturity', ['S', 'A', 'B', 'C'])

    say('\n## 4. Late joiner\n')
    host('D', f'nohup python3 {evs} watch --bin {bin_} {common} --name D --out {ev}/D.tips.jsonl '
              f'> {ev}/D.watch.log 2>&1 &', node('D', f'--seed {pin("S")}'), f"grep -m1 '^node id' {ev}/D.node.log")
    say('\nWhen D reports the others\' height (`rpc getinfo`):')
    checkpoint('late-joiner', HOSTS)

    say('\n## 5. Payment 1\n')
    host('A', cli('wallet unlock'), cli('send', w('C'), '2.0', '--fee', FEE), rpc('setmining', 'true', 1))
    checkpoint('payment-1', HOSTS)
    host('C', cli('wallet balance') + f'    # {2 * COIN} base units confirmed')

    say('\n## 6. ASERT targets\n')
    host('A', f'H=$({rpc("getinfo")} | python3 -c "import json,sys; print(json.load(sys.stdin)[\'height\'])")',
         rpc('setmining', 'true', '$((143 - H))'))
    checkpoint('tip-143', HOSTS)
    say('\nIt records `next_target`, the target block 144 needs. Then:')
    host('A', rpc('setmining', 'true', 2))
    checkpoint('tip-145', HOSTS)
    say('\nThe report checks both checkpoints\' targets against headers 143 to 145, and recomputes every '
        'block\'s target from the header timestamps.')

    say('\n## 7. Seed loss\n')
    say('On every host, collect evidence while S still runs, and check it on one machine (copy the files '
        'there):')
    say(f'\n```bash\npython3 {evs} collect --bin {bin_} {common} --name $NODE --out {ev}/$NODE.seed-loss.json '
        f'--pid "$(cat {ev}/$NODE.pid)"\n```\n\n```bash\npython3 evidence.py report S.seed-loss.json '
        f'A.seed-loss.json B.seed-loss.json C.seed-loss.json D.seed-loss.json --expect-commit {r["commit"]} '
        f'--expect-network bqpcoin-testnet-1 --expect-names S,A,B,C,D{nid_flag}\n```')
    host('S', 'NODE=S; ' + stop)
    host('A', rpc('setmining', 'true', 1))
    checkpoint('seed-loss', ['A', 'B', 'C', 'D'])

    say('\n## 8. Partition: {A, B} and {C, D}\n')
    say('Stop A, B, C and D (on each):\n\n```bash\n' + stop + '\n```')
    host('B', node('B', '--max-outbound 0'))
    host('A', node('A', '--max-outbound 0', f'--connect {pin("B")}', f'--mine-to {w("A")}', '--mine-paused'))
    host('D', node('D', '--max-outbound 0', f'--mine-to {w("A")}', '--mine-paused'))
    host('C', node('C', '--max-outbound 0', f'--connect {pin("D")}'))
    host('A', cli('wallet unlock') + '    # the restart locked it',
         cli('send', w('C'), '3.0', '--fee', FEE) + '    # payment 2: note its txid', rpc('setmining', 'true', 1))
    checkpoint('partition-ab', ['A', 'B'])
    host('A', rpc('getrawmempool') + '    # payment 2 gone (also on B)',
         cli('wallet unspent') + '    # payment 2\'s change, TXID:1, unspent')
    host('D', rpc('setmining', 'true', 3))
    checkpoint('partition-cd', ['C', 'D'])

    say('\n## 9. Rejoin\n')
    host('A', 'NODE=A; ' + stop, node('A', '--max-outbound 0', f'--connect {pin("B")}', f'--connect {pin("C")}'))
    checkpoint('rejoin', ['A', 'B', 'C', 'D'])
    say('\nThe rejoin checkpoint must equal partition-cd exactly (the report checks it). Payment 2 must be '
        'back in D\'s pool:')
    host('D', rpc('getrawmempool') + '    # payment 2\'s txid', rpc('setmining', 'true', 1))
    checkpoint('final', ['A', 'B', 'C', 'D'])
    host('C', cli('wallet balance') + f'    # {5 * COIN} base units: both payments')

    say('\n## Evidence and the report\n')
    say(f'On A, B, C and D:\n\n```bash\npython3 {evs} collect --bin {bin_} {common} --name $NODE '
        f'--out {ev}/$NODE.json --pid "$(cat {ev}/$NODE.pid)"\npkill -f "evidence.py watch"\n```')
    say(f'\nCopy every host\'s `{ev}/*.json`, `*.tips.jsonl` and `*.checkpoints.jsonl` (S\'s too) to one '
        'machine, then:')
    say(f'\n```bash\npython3 evidence.py report A.json B.json C.json D.json --tips *.tips.jsonl '
        f'--checkpoints *.checkpoints.jsonl --expect C={5 * COIN} --expect-commit {r["commit"]} '
        f'--expect-same partition-cd=rejoin --late-joiner D --hosted{nid_flag} --out report.md\n```')
    say('\nIt must pass. Attach report.md to the release\'s qualification sign-off (docs/LAUNCH.md).')
    return '\n'.join(out) + '\n'


def selftest():
    assert not problems(EXAMPLE), problems(EXAMPLE)
    text = plan(EXAMPLE)
    assert '<S_NODE_ID>@198.51.100.10:19333' in text and '<ADDR_A>' in text and 'Not known yet' in text
    full = dict(EXAMPLE, node_ids={h: 'bqp1' + h.lower() * 30 for h in HOSTS},
                wallets={'A': 'bqp1' + 'w' * 30, 'C': 'bqp1' + 'v' * 30})
    assert not problems(full), problems(full)
    text = plan(full)
    assert '<' not in text.replace('<this host', '').replace('<a passphrase', ''), 'no placeholder left'
    assert '--expect-same partition-cd=rejoin --late-joiner D --hosted --out' in text
    assert '--expect-network bqpcoin-testnet-1 --expect-names S,A,B,C,D' in text
    starts = [c for c in text.splitlines() if c.startswith('nohup /opt/bqpcoin/bqpcoin node ')]
    assert len(starts) == 11 and all(' --min-chain-work 0 ' in c for c in starts), starts
    nid = 'ab' * 64
    with_id = plan(dict(full, network_id=nid))
    assert with_id.count(f'--expect-network-id {nid}') == 2, 'both reports pin the network ID'
    for label in ('maturity', 'late-joiner', 'payment-1', 'tip-143', 'tip-145', 'seed-loss',
                  'partition-ab', 'partition-cd', 'rejoin', 'final'):
        assert f'--label {label} ' in text, label
    bad = lambda **kw: problems(dict(EXAMPLE, **kw))
    assert bad(commit='abc')
    assert bad(network='test-rehearsal'), 'the cheap rehearsal network is not the gate'
    assert bad(network='main') and bad(network='regtest')
    assert bad(network_id='abc')
    assert bad(hosts={h: {'address': '1.2.3.4'} for h in HOSTS}), 'one address for all'
    same16 = {h: {'address': f'8.8.{i}.1'} for i, h in enumerate(HOSTS)}
    assert any('/16' in p for p in bad(hosts=same16)), 'one /16'
    assert bad(hosts={h: {'address': f'h{h}.example'} for h in HOSTS[:4]}), 'a host missing'
    assert bad(node_ids={'S': 'not-an-id'})
    assert bad(wallets={'B': 'bqp1' + 'w' * 30}), 'only A and C have wallets in the plan'
    names = {h: {'address': f'{h.lower()}.example.org'} for h in HOSTS}
    assert not bad(hosts=names), 'DNS names are fine'
    print('selftest OK')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('roster', nargs='?')
    ap.add_argument('--out')
    ap.add_argument('--example', action='store_true')
    a = ap.parse_args(argv)
    if a.roster == 'selftest':
        selftest()
        return 0
    if a.example:
        print(json.dumps(EXAMPLE, indent=2))
        return 0
    if not a.roster:
        ap.error('a roster file (or --example, or selftest)')
    roster = json.load(open(a.roster))
    bad = problems(roster)
    if bad:
        for p in bad:
            print(f'hosted_plan: {p}', file=sys.stderr)
        return 1
    text = plan(roster)
    if a.out:
        open(a.out, 'w').write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
