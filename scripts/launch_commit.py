#!/usr/bin/env python3
"""Make the mainnet launch commit's edits (docs/MAINNET.md, "Genesis";
docs/LAUNCH.md), and check a launch commit against its candidate.

Standard library only. Run from the repository's root:

  scripts/launch_commit.py --time UNIX_SECONDS --message TEXT
                           [--seed NODEID@HOST:PORT]... [--version 1.0.0]
                           [--now UNIX_SECONDS]
  scripts/launch_commit.py check-diff CANDIDATE LAUNCH
  scripts/launch_commit.py selftest

The edits change the working tree; the tool never commits. In one go:
1. src/params.rs: MAINNET_GENESIS_TIME and MAINNET_GENESIS_MESSAGE set,
   MAINNET_GENESIS_FINAL true, and mainnet's default_seeds (if --seed).
2. tests/mainnet.rs: the same time and message pinned in LAUNCHED_GENESIS.
3. scripts/reference_vectors.py: mainnet's genesis inputs, the same.
4. tests/vectors.rs: mainnet's four reference values, recomputed by
   scripts/reference_vectors.py from its (spec-derived) code, not from
   the Rust. The Rust test computes them from src/params.rs; the two must
   agree.
5. Cargo.toml and Cargo.lock: the package's version, the launch release's
   (1.0.0, or a 1.0.0-… candidate), which the release tag must match.

It refuses, changing nothing:
* if mainnet's genesis is already final;
* a time not in the future (against --now, default the clock);
* an empty message, or one over 200 bytes, or with characters other than
  printable ASCII (it goes into Rust and Python byte-string literals, and
  everyone recomputing the genesis must type it exactly);
* a seed that isn't NODEID@HOST:PORT with a bqp1… identity, or one given
  twice;
* a version that isn't the launch release's.

check-diff: the launch commit is the candidate plus exactly these edits.
Between the two commits, exactly the six files above differ; in Cargo.toml
and Cargo.lock only the package's version line, to a launch version; the
candidate's genesis provisional and the launch's final. Exits 1 and says
what differs otherwise.

selftest: the edits and refusals on a provisional fixture of its own (not
the checkout, so it runs the same before and after the launch), check-diff
on commits in a scratch repository, and the checkout itself: on a
provisional checkout, the edits applied to copies of its real files; on a
launched one, its frozen values consistent across the files and a second
launch refused.
"""
import argparse
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

PARAMS = 'src/params.rs'
MAINNET_TEST = 'tests/mainnet.rs'
REFERENCE = 'scripts/reference_vectors.py'
VECTORS = 'tests/vectors.rs'
CARGO_TOML = 'Cargo.toml'
CARGO_LOCK = 'Cargo.lock'
LAUNCH_FILES = (PARAMS, MAINNET_TEST, REFERENCE, VECTORS, CARGO_TOML, CARGO_LOCK)
MAX_MESSAGE = 200
SEED = re.compile(r'^bqp1[0-9a-z]{20,}@[A-Za-z0-9.\-\[\]:]+:[0-9]{1,5}$')
LAUNCH_VERSION = re.compile(r'^1\.0\.0(-[0-9A-Za-z.-]+)?$')
FINAL = 'pub const MAINNET_GENESIS_FINAL: bool = true;'
PROVISIONAL = 'pub const MAINNET_GENESIS_FINAL: bool = false;'
TOML_VERSION = re.compile(r'^(\[package\]\n(?:[^\[\n][^\n]*\n|\n)*?)version = "([^"]+)"', re.M)
LOCK_VERSION = re.compile(r'(\[\[package\]\]\nname = "bqpcoin"\nversion = ")([^"]+)(")')


class Refused(Exception):
    """A refusal: nothing was written."""


def rust_bytes(msg):
    """A Rust byte-string literal for printable-ASCII `msg`."""
    return 'b"' + msg.replace('\\', '\\\\').replace('"', '\\"') + '"'


def python_bytes(msg):
    return repr(msg.encode('ascii'))


def rust_unbytes(lit):
    """The bytes of a Rust byte-string literal as `rust_bytes` writes them."""
    m = re.fullmatch(r'b"((?:[^"\\]|\\.)*)"', lit.strip())
    if not m:
        return None
    return re.sub(r'\\(.)', r'\1', m.group(1)).encode()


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
        raise Refused(f'{what}: not found (has the file changed shape?)')
    return new


def edit_params(text, t, msg, seeds):
    if FINAL in text:
        raise Refused('mainnet\'s genesis is already final (src/params.rs)')
    text = sub_once(text, r'pub const MAINNET_GENESIS_TIME: u64 = [0-9_]+;[^\n]*',
                    f'pub const MAINNET_GENESIS_TIME: u64 = {t:_}; // {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))}',
                    'MAINNET_GENESIS_TIME')
    text = sub_once(text, r'pub const MAINNET_GENESIS_MESSAGE: &\[u8\] = [^;]+;',
                    f'pub const MAINNET_GENESIS_MESSAGE: &[u8] = {rust_bytes(msg)};',
                    'MAINNET_GENESIS_MESSAGE', re.S)
    text = sub_once(text, re.escape(PROVISIONAL), FINAL, 'MAINNET_GENESIS_FINAL')
    if seeds:
        listed = ''.join(f'\n                "{s}",' for s in seeds)
        # Mainnet's list: the first `default_seeds:` after `pub fn mainnet()`.
        start = text.find('pub fn mainnet() -> Self {')
        if start < 0:
            raise Refused('pub fn mainnet(): not found')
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


def edit_version(toml, lock, version):
    if not LAUNCH_VERSION.match(version):
        raise Refused(f'version {version!r} is not the launch release\'s (1.0.0 or a 1.0.0-… candidate)')
    toml = sub_once(toml, TOML_VERSION.pattern, lambda m: f'{m.group(1)}version = "{version}"',
                    'Cargo.toml: the package\'s version', re.M)
    lock = sub_once(lock, LOCK_VERSION.pattern, lambda m: f'{m.group(1)}{version}{m.group(3)}',
                    'Cargo.lock: bqpcoin\'s version')
    return toml, lock


def load_reference(source):
    """The reference script's functions and constants, from its source."""
    ns = {'__name__': 'reference_vectors_launch'}
    exec(compile(source, REFERENCE, 'exec'), ns)
    return ns


def edit_vectors(text, values):
    m = re.search(r'fn mainnet_reference_values\(\)\s*\{(.*?)\n\}', text, re.S)
    if not m:
        raise Refused('tests/vectors.rs: no fn mainnet_reference_values')
    body = m.group(1)
    found = re.findall(r'"([0-9a-f]{128})"', body)
    if len(found) != 4:
        raise Refused(f'tests/vectors.rs: expected 4 mainnet values, found {len(found)}')
    for old, field in zip(found, ['genesis', 'chain_id', 'consensus_digest', 'network_id']):
        body = body.replace(f'"{old}"', f'"{values[field]}"', 1)
    return text[:m.start(1)] + body + text[m.end(1):]


def launch(args, now):
    """The edits for `args`, as {file: new text}; raises Refused."""
    if args.time <= now:
        raise Refused(f'the genesis time {args.time} is not in the future (now {now})')
    why = check_message(args.message)
    if why:
        raise Refused(why)
    for s in args.seed:
        if not SEED.match(s):
            raise Refused(f'seed {s!r} is not NODEID@HOST:PORT with a bqp1… identity')
    if len(set(args.seed)) != len(args.seed):
        raise Refused('a seed is given twice')
    for f in LAUNCH_FILES:
        if not os.path.isfile(f):
            raise Refused(f'{f} not found: run from the repository root')
    read = lambda f: open(f, encoding='utf-8').read()
    out = {
        PARAMS: edit_params(read(PARAMS), args.time, args.message, args.seed),
        MAINNET_TEST: edit_mainnet_test(read(MAINNET_TEST), args.time, args.message),
        REFERENCE: edit_reference(read(REFERENCE), args.time, args.message),
    }
    out[CARGO_TOML], out[CARGO_LOCK] = edit_version(read(CARGO_TOML), read(CARGO_LOCK), args.version)
    # Recompute mainnet's values with the edited reference script, run from
    # memory, so nothing is written before every edit worked.
    ref = load_reference(out[REFERENCE])
    if (ref['MAINNET_GENESIS_TIME'], ref['MAINNET_GENESIS_MESSAGE']) != (args.time, args.message.encode()):
        raise Refused('the edited reference script reads back different inputs')
    values = ref['values']()['networks']['mainnet']
    out[VECTORS] = edit_vectors(read(VECTORS), values)
    return out, values


def git(repo, *args):
    r = subprocess.run(['git', '-C', repo, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise Refused(f'git {" ".join(args)}: {r.stderr.strip()}')
    return r.stdout


def check_diff(base, head, repo='.'):
    """Why `head` isn't `base` plus exactly the launch edits (empty if it is)."""
    problems = []
    try:
        changed = sorted(f for f in git(repo, 'diff', '--name-only', base, head).splitlines() if f)
    except Refused as e:
        return [str(e)]
    if changed != sorted(LAUNCH_FILES):
        extra = sorted(set(changed) - set(LAUNCH_FILES))
        missing = sorted(set(LAUNCH_FILES) - set(changed))
        problems.append('the launch commit must change exactly ' + ', '.join(LAUNCH_FILES)
                        + (f'; also changed: {", ".join(extra)}' if extra else '')
                        + (f'; unchanged: {", ".join(missing)}' if missing else ''))
    for f in (CARGO_TOML, CARGO_LOCK):
        if f not in changed:
            continue
        lines = [ln for ln in git(repo, 'diff', '-U0', base, head, '--', f).splitlines()
                 if ln[:1] in '+-' and not ln.startswith(('+++', '---'))]
        removed = [ln[1:] for ln in lines if ln.startswith('-')]
        added = [ln[1:] for ln in lines if ln.startswith('+')]
        ok = (len(removed) == len(added) == 1 and removed[0].startswith('version = "')
              and re.fullmatch(r'version = "([^"]+)"', added[0]) is not None
              and LAUNCH_VERSION.match(re.fullmatch(r'version = "([^"]+)"', added[0]).group(1)))
        if not ok:
            problems.append(f'{f}: only the package\'s version may change, to a launch version '
                            f'(changed: {lines})')
    try:
        if PROVISIONAL not in git(repo, 'show', f'{base}:{PARAMS}'):
            problems.append(f'{base}: mainnet\'s genesis is not provisional at the candidate')
        if FINAL not in git(repo, 'show', f'{head}:{PARAMS}'):
            problems.append(f'{head}: mainnet\'s genesis is not final at the launch commit')
    except Refused as e:
        problems.append(str(e))
    return problems


def frozen_problems(read):
    """On a launched checkout (read(file) -> text): the launch values the
    same in src/params.rs, tests/mainnet.rs and the reference script, and
    the version a mainnet one."""
    problems = []
    params = read(PARAMS)
    t = re.search(r'pub const MAINNET_GENESIS_TIME: u64 = ([0-9_]+);', params)
    m = re.search(r'pub const MAINNET_GENESIS_MESSAGE: &\[u8\] = (b"(?:[^"\\]|\\.)*");', params)
    pinned = re.search(r'const LAUNCHED_GENESIS: Option<\(u64, &\[u8\]\)> = Some\(\(\s*([0-9_]+),\s*(b"(?:[^"\\]|\\.)*"),\s*\)\);',
                       read(MAINNET_TEST))
    if not (t and m and pinned):
        return ['the launched genesis is not written out in src/params.rs and tests/mainnet.rs']
    time_, msg = int(t.group(1).replace('_', '')), rust_unbytes(m.group(1))
    if (int(pinned.group(1).replace('_', '')), rust_unbytes(pinned.group(2))) != (time_, msg):
        problems.append('tests/mainnet.rs pins another genesis than src/params.rs')
    ref = load_reference(read(REFERENCE))
    if (ref['MAINNET_GENESIS_TIME'], ref['MAINNET_GENESIS_MESSAGE']) != (time_, msg):
        problems.append('the reference script has another genesis than src/params.rs')
    v = TOML_VERSION.search(read(CARGO_TOML))
    if not v or not re.match(r'^[1-9][0-9]*\.', v.group(2)):
        problems.append('a launched checkout\'s version must be 1.0.0 or later')
    return problems


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def fixture(root, d):
    """A provisional checkout's six files in `d`: synthetic Rust and Cargo
    files of the real shape, and the real reference script reset to the
    provisional inputs (its vectors computed from it)."""
    ref_src = open(os.path.join(root, REFERENCE), encoding='utf-8').read()
    ref_src = re.sub(r'^MAINNET_GENESIS_TIME = [0-9]+$', 'MAINNET_GENESIS_TIME = 1764892800', ref_src, flags=re.M)
    ref_src = re.sub(r'^MAINNET_GENESIS_MESSAGE = .*$', 'MAINNET_GENESIS_MESSAGE = ORIGINAL_GENESIS_MESSAGE',
                     ref_src, flags=re.M)
    vals = load_reference(ref_src)['values']()
    def net(name):
        v = vals['networks'][name]
        hexes = ''.join(f'\n        "{v[k]}",' for k in ('genesis', 'chain_id', 'consensus_digest', 'network_id'))
        return f'#[test]\nfn {name}_reference_values() {{\n    check({hexes}\n    );\n}}\n'
    def pow_fn(name, m, digest):
        return (f'#[test]\nfn {name}() {{\n    let p = PowParams {{\n        memory_blocks: {m},\n'
                f'        rounds: {m},\n    }};\n    check_pow(p, "{digest}");\n}}\n')
    files = {
        PARAMS: ('pub const ORIGINAL_GENESIS_MESSAGE: &[u8] =\n    b"original";\n'
                 'pub const MAINNET_GENESIS_TIME: u64 = 1_764_892_800; // 2025-12-05T00:00:00Z\n'
                 'pub const MAINNET_GENESIS_MESSAGE: &[u8] = ORIGINAL_GENESIS_MESSAGE;\n'
                 f'{PROVISIONAL}\n'
                 'impl Params {\n    pub fn mainnet() -> Self {\n        Params {\n            default_seeds: &[],\n'
                 '        }\n    }\n    pub fn testnet() -> Self {\n        Params {\n            default_seeds: &[],\n'
                 '        }\n    }\n}\n'),
        MAINNET_TEST: 'const LAUNCHED_GENESIS: Option<(u64, &[u8])> = None;\n',
        REFERENCE: ref_src,
        VECTORS: (net('mainnet') + net('testnet') + net('regtest')
                  + pow_fn('pow_reference_regtest_size', 64, vals['pow']['64'])
                  + pow_fn('pow_reference_mainnet_size', '131_072', vals['pow']['131072'])),
        CARGO_TOML: '[package]\nname = "bqpcoin"\nversion = "0.7.0"\nedition = "2024"\n\n[dependencies]\nversion = "x"\n',
        CARGO_LOCK: ('[[package]]\nname = "aaa"\nversion = "0.7.0"\n\n[[package]]\nname = "bqpcoin"\n'
                     'version = "0.7.0"\ndependencies = [\n "aaa",\n]\n'),
    }
    for f, text in files.items():
        os.makedirs(os.path.join(d, os.path.dirname(f) or '.'), exist_ok=True)
        with open(os.path.join(d, f), 'w', encoding='utf-8') as out:
            out.write(text)


def selftest():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    now = 1_900_000_000
    seed = 'bqp1' + 'q' * 30 + '@seed-1.example.org:9333'
    msg = '2030-03-17 a "quoted" \\ headline'
    good = ['--time', str(now + 3600), '--message', msg, '--now', str(now)]
    here = os.getcwd()
    snap = lambda: {f: open(f).read() for f in LAUNCH_FILES}

    def refused(args, before):
        quiet, sys.stderr = sys.stderr, io.StringIO()  # the refusal's message
        try:
            code = main(args)
        finally:
            sys.stderr = quiet
        assert code == 1, f'accepted: {args}'
        assert snap() == before, f'{args}: refused but changed files'

    def transition(with_seed=True):
        """Refusals, then the launch, on the provisional checkout in the cwd."""
        before = snap()
        for bad in (['--time', str(now), '--message', 'm', '--now', str(now)],
                    ['--time', str(now + 1), '--message', '', '--now', str(now)],
                    ['--time', str(now + 1), '--message', 'tab\there', '--now', str(now)],
                    ['--time', str(now + 1), '--message', 'é', '--now', str(now)],
                    ['--time', str(now + 1), '--message', 'x' * 201, '--now', str(now)],
                    good + ['--seed', 'bad@host:1'],
                    good + ['--seed', seed, '--seed', seed],
                    good + ['--version', '0.9.0'],
                    good + ['--version', '1.0.1'],
                    good + ['--version', '2.0.0']):
            refused(bad, before)
        assert main(good + (['--seed', seed] if with_seed else []) + ['--version', '1.0.0']) == 0
        params, test = open(PARAMS).read(), open(MAINNET_TEST).read()
        assert FINAL in params
        assert f'MAINNET_GENESIS_TIME: u64 = {now + 3600:_};' in params
        assert 'b"2030-03-17 a \\"quoted\\" \\\\ headline"' in params, 'Rust escapes'
        if with_seed:
            assert f'"{seed}",' in params and params.count(seed) == 1, 'mainnet only'
        assert f'Some((\n    {now + 3600},' in test
        ref = load_reference(open(REFERENCE).read())
        assert ref['MAINNET_GENESIS_MESSAGE'] == msg.encode()
        ref['check'](VECTORS)  # exits non-zero on any mismatch
        assert TOML_VERSION.search(open(CARGO_TOML).read()).group(2) == '1.0.0'
        assert LOCK_VERSION.search(open(CARGO_LOCK).read()).group(2) == '1.0.0'
        assert not frozen_problems(lambda f: open(f).read()), frozen_problems(lambda f: open(f).read())
        refused(good, snap())  # already final

    try:
        # The edits on a provisional fixture of the tool's own, whatever the
        # checkout's state.
        with tempfile.TemporaryDirectory() as d:
            fixture(root, d)
            os.chdir(d)
            ref = load_reference(open(REFERENCE).read())
            ref['check'](VECTORS)
            # Only bqpcoin's own version changes: [dependencies] and other
            # packages keep theirs.
            transition()
            assert 'name = "aaa"\nversion = "0.7.0"' in open(CARGO_LOCK).read()
            assert '[dependencies]\nversion = "x"' in open(CARGO_TOML).read()

        # check-diff, on commits in a scratch repository.
        with tempfile.TemporaryDirectory() as d:
            fixture(root, d)
            os.chdir(d)
            g = lambda *a: git(d, '-c', 'user.name=t', '-c', 'user.email=t@invalid', *a)
            g('init', '-q')
            g('add', '-A')
            g('commit', '-q', '-m', 'candidate')
            g('tag', 'C')
            assert main(good + ['--seed', seed]) == 0
            g('commit', '-q', '-am', 'launch')
            g('tag', 'L')
            assert check_diff('C', 'L', d) == [], check_diff('C', 'L', d)
            assert check_diff('L', 'C', d), 'reversed: final to provisional'
            with open('extra.txt', 'w') as f:
                f.write('x')
            g('add', 'extra.txt')
            g('commit', '-q', '-m', 'extra')
            assert any('also changed: extra.txt' in p for p in check_diff('C', 'HEAD', d))
            g('reset', '-q', '--hard', 'L')
            text = open(CARGO_TOML).read().replace('edition = "2024"', 'edition = "2021"')
            open(CARGO_TOML, 'w').write(text)
            g('commit', '-q', '-am', 'edition')
            assert any('Cargo.toml' in p for p in check_diff('C', 'HEAD', d))
            g('reset', '-q', '--hard', 'L')
            lock = open(CARGO_LOCK).read().replace('name = "bqpcoin"\nversion = "1.0.0"',
                                                   'name = "bqpcoin"\nversion = "0.7.0"')
            toml = open(CARGO_TOML).read().replace('version = "1.0.0"', 'version = "0.7.0"')
            open(CARGO_LOCK, 'w').write(lock)
            open(CARGO_TOML, 'w').write(toml)
            g('commit', '-q', '-am', 'no version bump')
            assert any('unchanged: Cargo.lock, Cargo.toml' in p for p in check_diff('C', 'HEAD', d))

        # The checkout itself.
        with tempfile.TemporaryDirectory() as d:
            for f in LAUNCH_FILES:
                os.makedirs(os.path.join(d, os.path.dirname(f) or '.'), exist_ok=True)
                shutil.copy(os.path.join(root, f), os.path.join(d, f))
            os.chdir(d)
            if FINAL in open(PARAMS).read():
                # Launched: its frozen values agree, and nothing relaunches.
                assert not frozen_problems(lambda f: open(f).read()), frozen_problems(lambda f: open(f).read())
                refused(good, snap())
                print('checkout: launched; frozen values consistent, a second launch refused')
            else:
                # Provisional: the edits work on its real files.
                transition(with_seed=False)
                print('checkout: provisional; the launch edits apply to its real files')
    finally:
        os.chdir(here)
    print('selftest OK')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ['selftest']:
        selftest()
        return 0
    if argv[:1] == ['check-diff']:
        if len(argv) != 3:
            print('usage: launch_commit.py check-diff CANDIDATE LAUNCH', file=sys.stderr)
            return 2
        problems = check_diff(argv[1], argv[2])
        for p in problems:
            print(f'launch_commit: {p}', file=sys.stderr)
        if not problems:
            print(f'{argv[2]} is {argv[1]} plus exactly the launch edits ({", ".join(LAUNCH_FILES)})')
        return 1 if problems else 0
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--time', type=int, required=True, help='genesis time, Unix seconds')
    ap.add_argument('--message', required=True, help='the dated genesis message')
    ap.add_argument('--seed', action='append', default=[], help='a launch node, NODEID@HOST:PORT')
    ap.add_argument('--version', default='1.0.0', help='the launch release\'s version (default 1.0.0)')
    ap.add_argument('--now', type=int, default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    now = int(time.time()) if args.now is None else args.now
    try:
        out, values = launch(args, now)
    except Refused as e:
        print(f'launch_commit: {e}', file=sys.stderr)
        return 1
    for f, text in out.items():
        with open(f, 'w', encoding='utf-8') as w:
            w.write(text)
    print(f'mainnet genesis: time {args.time} ({time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(args.time))})')
    print(f'message:         {args.message}')
    print(f'seeds:           {len(args.seed)}')
    print(f'version:         {args.version}')
    for k in ('genesis', 'chain_id', 'consensus_digest', 'network_id'):
        print(f'{k + ":":<17}{values[k]}')
    print('edited ' + ', '.join(out) + '; nothing committed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
