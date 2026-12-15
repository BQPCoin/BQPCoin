#!/usr/bin/env python3
"""Make the mainnet launch commit's edits (docs/MAINNET.md, "Genesis").

Standard library only. Run from the repository's root:

  scripts/launch_commit.py --time UNIX_SECONDS --message TEXT
                           [--seed NODEID@HOST:PORT]... [--now UNIX_SECONDS]
  scripts/launch_commit.py selftest     (on copies of the files, in a temp dir)

It changes the working tree; it never commits. In one go:
1. src/params.rs: MAINNET_GENESIS_TIME and MAINNET_GENESIS_MESSAGE set,
   MAINNET_GENESIS_FINAL true, and mainnet's default_seeds (if --seed).
2. tests/mainnet.rs: the same time and message pinned in LAUNCHED_GENESIS.
3. scripts/reference_vectors.py: mainnet's genesis inputs, the same.
4. tests/vectors.rs: mainnet's four reference values, recomputed by
   scripts/reference_vectors.py from its (spec-derived) code, not from
   the Rust. The Rust test computes them from src/params.rs; the two must
   agree.

It refuses, changing nothing:
* if mainnet's genesis is already final;
* a time not in the future (against --now, default the clock);
* an empty message, or one over 200 bytes, or with characters other than
  printable ASCII (it goes into Rust and Python byte-string literals, and
  everyone recomputing the genesis must type it exactly);
* a seed that isn't NODEID@HOST:PORT with a bqp1… identity.

Then: review the diff, run the tests (scripts/launch_dry_run.sh runs the
whole procedure in a scratch worktree), commit, push. The push starts the
public disclosure interval (docs/MAINNET.md).
"""
import argparse
import os
import re
import shutil
import sys
import tempfile
import time

PARAMS = 'src/params.rs'
MAINNET_TEST = 'tests/mainnet.rs'
REFERENCE = 'scripts/reference_vectors.py'
VECTORS = 'tests/vectors.rs'
MAX_MESSAGE = 200
SEED = re.compile(r'^bqp1[0-9a-z]{20,}@[A-Za-z0-9.\-\[\]:]+:[0-9]{1,5}$')


def rust_bytes(msg):
    """A Rust byte-string literal for printable-ASCII `msg`."""
    return 'b"' + msg.replace('\\', '\\\\').replace('"', '\\"') + '"'


def python_bytes(msg):
    return repr(msg.encode('ascii'))


def check_message(msg):
    if not msg:
        return 'the message is empty'
    if len(msg.encode()) > MAX_MESSAGE:
        return f'the message is over {MAX_MESSAGE} bytes'
    if any(not (0x20 <= ord(c) < 0x7f) for c in msg):
        return 'the message must be printable ASCII (no tabs, newlines or other characters)'
    return None


def sub_once(text, pattern, repl, what, flags=0):
    new, n = re.subn(pattern, lambda m: repl(m) if callable(repl) else repl, text, count=1, flags=flags)
    if n != 1:
        sys.exit(f'launch_commit: {what}: not found (has the file changed shape?)')
    return new


def edit_params(text, t, msg, seeds):
    if re.search(r'pub const MAINNET_GENESIS_FINAL: bool = true;', text):
        sys.exit('launch_commit: mainnet\'s genesis is already final (src/params.rs)')
    text = sub_once(text, r'pub const MAINNET_GENESIS_TIME: u64 = [0-9_]+;[^\n]*',
                    f'pub const MAINNET_GENESIS_TIME: u64 = {t:_}; // {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))}',
                    'MAINNET_GENESIS_TIME')
    text = sub_once(text, r'pub const MAINNET_GENESIS_MESSAGE: &\[u8\] = [^;]+;',
                    f'pub const MAINNET_GENESIS_MESSAGE: &[u8] = {rust_bytes(msg)};',
                    'MAINNET_GENESIS_MESSAGE', re.S)
    text = sub_once(text, r'pub const MAINNET_GENESIS_FINAL: bool = false;',
                    'pub const MAINNET_GENESIS_FINAL: bool = true;', 'MAINNET_GENESIS_FINAL')
    if seeds:
        listed = ''.join(f'\n                "{s}",' for s in seeds)
        # Mainnet's list: the first `default_seeds:` after `pub fn mainnet()`.
        start = text.index('pub fn mainnet() -> Self {')
        head, tail = text[:start], text[start:]
        tail = sub_once(tail, r'default_seeds: &\[\],', f'default_seeds: &[{listed}\n            ],',
                        'mainnet\'s default_seeds: &[]')
        text = head + tail
    return text


def edit_mainnet_test(text, t, msg):
    return sub_once(text, r'const LAUNCHED_GENESIS: Option<\(u64, &\[u8\]\)> = None;',
                    f'const LAUNCHED_GENESIS: Option<(u64, &[u8])> = Some((\n    {t},\n    {rust_bytes(msg)},\n));',
                    'LAUNCHED_GENESIS = None')


def edit_reference(text, t, msg):
    text = sub_once(text, r'^MAINNET_GENESIS_TIME = [0-9]+$', f'MAINNET_GENESIS_TIME = {t}',
                    'MAINNET_GENESIS_TIME in the reference script', re.M)
    return sub_once(text, r'^MAINNET_GENESIS_MESSAGE = .*$', f'MAINNET_GENESIS_MESSAGE = {python_bytes(msg)}',
                    'MAINNET_GENESIS_MESSAGE in the reference script', re.M)


def load_reference(source):
    """The reference script's functions and constants, from its source."""
    ns = {'__name__': 'reference_vectors_launch'}
    exec(compile(source, REFERENCE, 'exec'), ns)
    return ns


def edit_vectors(text, values):
    m = re.search(r'fn mainnet_reference_values\(\)\s*\{(.*?)\n\}', text, re.S)
    if not m:
        sys.exit('launch_commit: tests/vectors.rs: no fn mainnet_reference_values')
    body = m.group(1)
    found = re.findall(r'"([0-9a-f]{128})"', body)
    if len(found) != 4:
        sys.exit(f'launch_commit: tests/vectors.rs: expected 4 mainnet values, found {len(found)}')
    for old, field in zip(found, ['genesis', 'chain_id', 'consensus_digest', 'network_id']):
        body = body.replace(f'"{old}"', f'"{values[field]}"', 1)
    return text[:m.start(1)] + body + text[m.end(1):]


def selftest():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = (PARAMS, MAINNET_TEST, REFERENCE, VECTORS)
    now = 1_900_000_000
    seed = 'bqp1' + 'q' * 30 + '@seed-1.example.org:9333'
    good = ['--time', str(now + 3600), '--message', '2030-03-17 a "quoted" \\ headline', '--now', str(now)]
    here = os.getcwd()

    def fresh(d):
        for f in files:
            os.makedirs(os.path.join(d, os.path.dirname(f)), exist_ok=True)
            shutil.copy(os.path.join(root, f), os.path.join(d, f))
        os.chdir(d)
        return {f: open(f).read() for f in files}

    def refused(args, before):
        try:
            main(args)
        except SystemExit as e:
            assert e.code not in (0, None), args
            assert {f: open(f).read() for f in files} == before, f'{args}: refused but changed files'
            return
        raise AssertionError(f'accepted: {args}')

    try:
        with tempfile.TemporaryDirectory() as d:
            before = fresh(d)
            for bad in (['--time', str(now), '--message', 'm', '--now', str(now)],
                        ['--time', str(now + 1), '--message', '', '--now', str(now)],
                        ['--time', str(now + 1), '--message', 'tab\there', '--now', str(now)],
                        ['--time', str(now + 1), '--message', 'é', '--now', str(now)],
                        ['--time', str(now + 1), '--message', 'x' * 201, '--now', str(now)],
                        good + ['--seed', 'bad@host:1'],
                        good + ['--seed', seed, '--seed', seed]):
                refused(bad, before)
            assert main(good + ['--seed', seed]) == 0
            params, test = open(PARAMS).read(), open(MAINNET_TEST).read()
            assert 'MAINNET_GENESIS_FINAL: bool = true;' in params
            assert f'MAINNET_GENESIS_TIME: u64 = {now + 3600:_};' in params
            assert 'b"2030-03-17 a \\"quoted\\" \\\\ headline"' in params, 'Rust escapes'
            assert f'"{seed}",' in params
            assert params.count(seed) == 1, 'mainnet only'
            assert f'Some((\n    {now + 3600},' in test
            ref = load_reference(open(REFERENCE).read())
            assert ref['MAINNET_GENESIS_MESSAGE'] == b'2030-03-17 a "quoted" \\ headline'
            ref['check'](VECTORS)  # exits non-zero on any mismatch
            assert ref['values']()['networks']['testnet'] == load_reference(
                open(os.path.join(root, REFERENCE)).read())['values']()['networks']['testnet'], 'testnet unchanged'
            refused(good, {f: open(f).read() for f in files})  # already final
    finally:
        os.chdir(here)
    print('selftest OK')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--time', type=int, required=True, help='genesis time, Unix seconds')
    ap.add_argument('--message', required=True, help='the dated genesis message')
    ap.add_argument('--seed', action='append', default=[], help='a launch node, NODEID@HOST:PORT')
    ap.add_argument('--now', type=int, default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    now = int(time.time()) if args.now is None else args.now
    if args.time <= now:
        sys.exit(f'launch_commit: the genesis time {args.time} is not in the future (now {now})')
    why = check_message(args.message)
    if why:
        sys.exit(f'launch_commit: {why}')
    for s in args.seed:
        if not SEED.match(s):
            sys.exit(f'launch_commit: seed {s!r} is not NODEID@HOST:PORT with a bqp1… identity')
    if len(set(args.seed)) != len(args.seed):
        sys.exit('launch_commit: a seed is given twice')
    for f in (PARAMS, MAINNET_TEST, REFERENCE, VECTORS):
        if not os.path.isfile(f):
            sys.exit(f'launch_commit: {f} not found: run from the repository root')

    read = lambda f: open(f, encoding='utf-8').read()
    params = edit_params(read(PARAMS), args.time, args.message, args.seed)
    mainnet = edit_mainnet_test(read(MAINNET_TEST), args.time, args.message)
    reference = edit_reference(read(REFERENCE), args.time, args.message)
    # Recompute mainnet's values with the edited reference script, run from
    # memory, so nothing is written before every edit worked.
    ref = load_reference(reference)
    if (ref['MAINNET_GENESIS_TIME'], ref['MAINNET_GENESIS_MESSAGE']) != (args.time, args.message.encode()):
        sys.exit('launch_commit: the edited reference script reads back different inputs')
    values = ref['values']()['networks']['mainnet']
    vectors = edit_vectors(read(VECTORS), values)
    for f, text in ((PARAMS, params), (MAINNET_TEST, mainnet), (REFERENCE, reference), (VECTORS, vectors)):
        with open(f, 'w', encoding='utf-8') as out:
            out.write(text)
    print(f'mainnet genesis: time {args.time} ({time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(args.time))})')
    print(f'message:         {args.message}')
    print(f'seeds:           {len(args.seed)}')
    for k in ('genesis', 'chain_id', 'consensus_digest', 'network_id'):
        print(f'{k + ":":<17}{values[k]}')
    print('edited ' + ', '.join((PARAMS, MAINNET_TEST, REFERENCE, VECTORS)) + '; nothing committed')
    return 0


if __name__ == '__main__':
    if sys.argv[1:] == ['selftest']:
        selftest()
        sys.exit(0)
    sys.exit(main())
