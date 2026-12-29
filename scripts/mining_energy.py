#!/usr/bin/env python3
"""Energy per PoW evaluation, measured while a node mines.

Standard library only. Run it next to a node started with --mine-to. The
evaluations are the miner's own count (`bqpcoin rpc getmininginfo`), and the
energy is always measured, never worked out from how busy the CPU is. With
nothing to measure it, there is no figure.

  mining_energy.py measure --datadir D --network N [--seconds 600]
      [--idle-watts W] [--out FILE]
      With the CPU's own energy counters (Linux: RAPL, on most Intel and AMD
      processors, but rarely in a virtual machine). They cover the processor,
      and its memory where that has a counter of its own, but not the rest
      of the machine: power supply, disks, fans. Reading them takes root.

  mining_energy.py measure ... --meter-watts W
      With a power meter at the wall, which covers the whole machine: W is
      the power it shows while the node mines. That is steady, since mining
      keeps a core busy, but it says nothing about a pause. So if the miner
      doesn't work all the time, there is no figure.

      Either way, whatever else the machine does counts too. So first find
      the idle power, with the miner paused (`bqpcoin rpc setmining false`):
      what `measure` says with the counters, or what the meter shows. Pass it
      to the run with the miner at work as --idle-watts, which then also says
      what mining adds. Use the same kind of measurement for both.

      --out writes the figures as JSON, with what they cover, the CPU and
      the node's build. It holds no address, peer or transaction.

  mining_energy.py selftest
      On made-up counters and a made-up node.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest.mock

POWERCAP = '/sys/class/powercap'
# A counter starts again at 0 after its range, about 44 minutes at 100 W on
# many processors: read it far more often than that.
SAMPLE_SECS = 30
# The share of a run that a miner measured with a power meter may stop for:
# what the meter shows while it mines isn't what the machine takes then.
METER_BREAKS = 0.01


class Unmeasured(Exception):
    """There is no figure, and why."""


# ---------------------------------------------------------------------------
# The CPU's energy counters
# ---------------------------------------------------------------------------

def counters(root):
    """The counters to add up, as {name: directory}: each processor package,
    and its memory if counted apart. Not a package's cores or graphics, which
    are part of its count, nor `psys`, which some laptops have for more than
    the package, nor the second view of a package under `intel-rapl-mmio`."""
    found = {}
    for d in sorted(pathlib.Path(root).glob('intel-rapl:*')):
        name = (d / 'name').read_text().strip()
        if name.startswith('package'):
            found[name] = d
        elif name == 'dram':
            package = d.parent / d.name.rsplit(':', 1)[0]
            found[(package / 'name').read_text().strip() + ' memory'] = d
    return found


class Counters:
    """Joules since the start, from the counters under `root`."""

    def __init__(self, root):
        self.found = counters(root)
        if not self.found:
            raise Unmeasured(
                'this machine shows no energy counters (a virtual machine, or a processor '
                'without them). Use a power meter, and pass what it shows as --meter-watts')
        self.ranges = {n: int((d / 'max_energy_range_uj').read_text()) for n, d in self.found.items()}
        self.last = self.read()
        self.microjoules = 0

    def read(self):
        try:
            return {n: int((d / 'energy_uj').read_text()) for n, d in self.found.items()}
        except PermissionError:
            raise Unmeasured("reading the CPU's energy counters takes root: run this with sudo")

    def joules(self):
        now = self.read()
        self.microjoules += sum((now[n] - self.last[n]) % self.ranges[n] for n in now)
        self.last = now
        return self.microjoules / 1e6

    def covers(self):
        return "the processor, by its own counters: " + ', '.join(self.found)


# ---------------------------------------------------------------------------
# Measuring
# ---------------------------------------------------------------------------

def measure(info, seconds, counted=None, meter_watts=None, idle_watts=None,
            clock=time.monotonic, sleep=time.sleep):
    """Watch the miner (`info`: its getmininginfo) for `seconds`, with the
    energy from `counted` or from a meter that shows `meter_watts` while it
    mines."""
    def look():
        # In this order every time, so that all three cover equal spans.
        return clock(), counted.joules() if counted else None, info()

    first = last = look()
    while (left := first[0] + seconds - last[0]) > 0:
        sleep(min(left, SAMPLE_SECS))
        before, last = last[2], look()
        if any(last[2][k] < before[k] for k in ('evaluations', 'active_seconds')):
            raise Unmeasured('the node was restarted meanwhile: measure again')
        took = last[0] - first[0]
        evaluations, active = (last[2][k] - first[2][k] for k in ('evaluations', 'active_seconds'))
        # As soon as it is certain, not at the end of a long run.
        if not counted and took - active > seconds * METER_BREAKS:
            raise Unmeasured(
                f'the miner worked for only {active:.0f} of {took:.0f} s (paused, cut off, or waiting between '
                'blocks, --mine-every). What a meter shows while it mines says nothing about the rest: '
                'measure while it mines without a break')
    joules = last[1] - first[1] if counted else meter_watts * took
    per = lambda j: j / evaluations if evaluations else None
    return {
        'seconds': took,
        'evaluations': evaluations,
        'mining_share': min(1.0, active / took),
        'covers': counted.covers() if counted else 'the whole machine, by a power meter',
        'joules': joules,
        'watts': joules / took,
        'joules_per_evaluation': per(joules),
        'idle_watts': idle_watts,
        'joules_per_evaluation_over_idle':
            None if idle_watts is None else per(joules - idle_watts * took),
    }


def in_joules(j):
    return f'{j:.3g} J' if abs(j) < 100 else f'{j:,.0f} J'


def describe(m):
    lines = [f'{m["seconds"]:.0f} s, covering {m["covers"]}',
             f'{in_joules(m["joules"])}, {m["watts"]:.1f} W on average']
    if not m['evaluations']:
        return lines + [f'No evaluations: this is the idle power (--idle-watts {m["watts"]:.1f}).']
    rate = m['evaluations'] / m['seconds']
    lines.append(f'{m["evaluations"]:,} evaluations, {rate:.2f} a second')
    each = f'{in_joules(m["joules_per_evaluation"])} per evaluation'
    if m['idle_watts'] is not None:
        each += (f', {in_joules(m["joules_per_evaluation_over_idle"])} of it for mining '
                 f'({m["idle_watts"]:.1f} W idle)')
    lines.append(each)
    if m['mining_share'] < 0.99:
        lines.append(f'The miner worked for only {m["mining_share"]:.0%} of the time (paused, cut off, or '
                     'waiting between blocks, --mine-every), and the figures include the rest.')
    if m['evaluations'] < 100:
        lines.append('That is few evaluations: measure for longer.')
    return lines


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------

def rpc(a, method):
    try:
        out = subprocess.run([a.bin, 'rpc', method, '--datadir', a.datadir, '--network', a.network],
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Unmeasured(f'{method}: {e}')
    if out.returncode != 0:
        raise Unmeasured(f'{method}: {out.stderr.strip() or out.stdout.strip()}')
    return json.loads(out.stdout)


def cpu_model():
    try:
        lines = pathlib.Path('/proc/cpuinfo').read_text().splitlines()
        return next(x.split(':', 1)[1].strip() for x in lines if x.startswith('model name'))
    except (OSError, StopIteration):
        return None


def command(a):
    counted = None if a.meter_watts is not None else Counters(POWERCAP)
    node = rpc(a, 'getinfo')
    m = measure(lambda: rpc(a, 'getmininginfo'), a.seconds, counted, a.meter_watts, a.idle_watts)
    print('\n'.join(describe(m)))
    if a.out:
        m.update(cpu=cpu_model(), network=node['network'], version=node['version'],
                 build_commit=node['build_commit'])
        pathlib.Path(a.out).write_text(json.dumps(m, indent=1) + '\n')


def selftest():
    class World:
        """A clock, a node and, under `root`, a processor's counters."""

        def __init__(self, root, watts, rate, busy=1.0):
            self.root, self.watts, self.rate, self.busy = root, watts, rate, busy
            self.now = 1000.0
            self.slept = []

        def clock(self):
            return self.now

        def sleep(self, s):
            self.slept.append(s)
            self.now += s
            for d, w in self.watts.items():
                f = self.root / d / 'energy_uj'
                limit = int((self.root / d / 'max_energy_range_uj').read_text())
                f.write_text(str((int(f.read_text()) + round(w * s * 1e6)) % limit))

        def info(self):
            return {'evaluations': int(self.now * self.rate), 'active_seconds': self.now * self.busy}

        def measure(self, seconds, **how):
            return measure(self.info, seconds, clock=self.clock, sleep=self.sleep, **how)

    def near(got, want):
        assert abs(got - want) < 1e-6 * abs(want), (got, want)

    def refused(why, f):
        try:
            f()
        except Unmeasured as e:
            assert why in str(e), e
        else:
            raise AssertionError(f'not refused: {why}')

    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        refused('no energy counters', lambda: Counters(root))
        limit = 262_143_328_850
        for d, name in [('intel-rapl', None), ('intel-rapl:0', 'package-0'), ('intel-rapl:0:0', 'core'),
                        ('intel-rapl:0:1', 'dram'), ('intel-rapl:1', 'package-1'), ('intel-rapl:1:0', 'core'),
                        ('intel-rapl:2', 'psys'), ('intel-rapl-mmio:0', 'package-0')]:
            (root / d).mkdir()
            if name:
                (root / d / 'name').write_text(name + '\n')
                # Close to the end of its range: each starts again at 0.
                (root / d / 'energy_uj').write_text(str(limit - 1_000_000))
                (root / d / 'max_energy_range_uj').write_text(f'{limit}\n')
        watts = {'intel-rapl:0': 60, 'intel-rapl:0:0': 50, 'intel-rapl:0:1': 5, 'intel-rapl:1': 35,
                 'intel-rapl:1:0': 30, 'intel-rapl:2': 130, 'intel-rapl-mmio:0': 7}
        assert list(counters(root)) == ['package-0', 'package-0 memory', 'package-1']

        # 100 W in all, over a span in which each counter starts again more
        # than once: 10,000 s at 60 W is over twice the range.
        w = World(root, watts, rate=5)
        m = w.measure(10_000, counted=Counters(root), idle_watts=40)
        assert max(w.slept) <= SAMPLE_SECS
        near(m['joules'], 1_000_000)
        near(m['watts'], 100)
        assert (m['seconds'], m['evaluations'], m['mining_share']) == (10_000, 50_000, 1.0), m
        near(m['joules_per_evaluation'], 20)
        near(m['joules_per_evaluation_over_idle'], 12)
        said = '\n'.join(describe(m))
        for part in ['1,000,000 J, 100.0 W on average', '50,000 evaluations, 5.00 a second', '20 J per evaluation',
                     '12 J of it for mining', 'package-0, package-0 memory, package-1']:
            assert part in said, (part, said)
        assert 'only' not in said and 'few' not in said, said

        # They count through a break: mining half the time.
        m = World(root, watts, rate=0.1, busy=0.5).measure(600, counted=Counters(root))
        near(m['joules'], 60_000)
        near(m['joules_per_evaluation'], 1_000)
        said = '\n'.join(describe(m))
        assert 'only 50%' in said and 'few evaluations' in said, said

        # A meter covers it all, and needs no counters.
        for busy in (1.0, 0.991):
            m = World(root, {}, rate=1, busy=busy).measure(600, meter_watts=80, idle_watts=40)
            near(m['joules'], 48_000)
            near(m['joules_per_evaluation'], 80)
            near(m['joules_per_evaluation_over_idle'], 40)
            assert 'whole machine' in describe(m)[0], m
        # It shows one moment. Whatever a break takes, that isn't it: there
        # is no figure, and no waiting for the end of the run to say so.
        for busy, looks in [(0.9899, 20), (0.5, 1), (0, 1)]:
            w = World(root, {}, rate=1, busy=busy)
            refused('without a break', lambda: w.measure(600, meter_watts=80, idle_watts=40))
            assert len(w.slept) == looks, (busy, w.slept)

        # Paused: the idle power, and no energy per evaluation.
        m = World(root, watts, rate=0, busy=0).measure(60, counted=Counters(root))
        assert m['joules_per_evaluation'] is None and '--idle-watts 100.0' in describe(m)[-1], m

        class Restarted(World):
            """A node 10 s old at first, and restarted 100 s later. At the look
            after that it has already counted more than at first."""

            def info(self):
                up = self.now - (990 if self.now < 1100 else 1100)
                return {'evaluations': int(up * self.rate), 'active_seconds': up}
        refused('restarted', lambda: Restarted(root, {}, rate=5).measure(10_000, meter_watts=80))

        locked = Counters(root)
        with unittest.mock.patch.object(pathlib.Path, 'read_text', side_effect=PermissionError):
            refused('takes root', locked.read)
    print('selftest OK')


def positive(s):
    if not 0 < float(s) < float('inf'):
        raise ValueError
    return float(s)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('measure')
    m.add_argument('--bin', default=os.environ.get('BQPCOIN', 'target/release/bqpcoin'))
    m.add_argument('--datadir', required=True)
    m.add_argument('--network', required=True)
    m.add_argument('--seconds', type=positive, default=600)
    m.add_argument('--meter-watts', type=positive)
    m.add_argument('--idle-watts', type=positive)
    m.add_argument('--out')
    sub.add_parser('selftest')
    a = p.parse_args()
    if a.cmd == 'selftest':
        return selftest()
    try:
        command(a)
    except Unmeasured as e:
        sys.exit(f'no measurement: {e}')


if __name__ == '__main__':
    main()
