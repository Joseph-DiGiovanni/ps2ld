#!/usr/bin/env python3
"""Link the objects of cases.py and compare the output file, the map, the list of
unused functions, the messages and the exit status with the expected ones.

run.py --ld PROGRAM --out DIR"""
import argparse, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cases import CASES


def link(program, d, objects, script, args):
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        os.unlink(os.path.join(d, f))
    names = []
    for i, o in enumerate(objects):
        names.append('%d.o' % i)
        with open(os.path.join(d, names[-1]), 'wb') as f:
            f.write(o)
    cmd = list(program) + (['-T', 's.ld'] if script else [])
    if script:
        with open(os.path.join(d, 's.ld'), 'w') as f:
            f.write(script)
    r = subprocess.run(cmd + names + ['-o', 'o.elf', '-Map', 'o.map'] + list(args), cwd=d,
                       capture_output=True)
    res = {'txt': b'status %d\n' % r.returncode + r.stdout + r.stderr}
    for k, f in ('elf', 'o.elf'), ('map', 'o.map'), ('unused', 'statcov.txt'):
        p = os.path.join(d, f)
        if os.path.exists(p):
            with open(p, 'rb') as g:
                res[k] = g.read()
    return res


def normal(res, d, program):
    """Paths and the program's name depend on where the test runs."""
    for k in 'txt', 'map', 'unused':
        if k in res:
            res[k] = (res[k].replace(b'\r\n', b'\n').replace(d.encode() + b'/', b'')
                      .replace(b'@ ' + program.encode() + b'\n', b'@ ps2ld\n'))
    return res


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--ld', required=True)
    p.add_argument('--out', required=True)
    a = p.parse_args()
    ld, here, bad = os.path.abspath(a.ld), os.path.dirname(os.path.abspath(__file__)), 0
    for name, objects, script, args in CASES:
        d = os.path.join(os.path.abspath(a.out), name)
        res, want = normal(link([ld], d, objects, script, args), d, ld), {}
        for k in 'txt', 'elf', 'map', 'unused':
            f = os.path.join(here, 'expected', name + '.' + k)
            if os.path.exists(f):
                with open(f, 'rb') as g:
                    want[k] = g.read()
        for k in sorted(set(res) | set(want)):
            if res.get(k) != want.get(k):
                print('FAIL: %s: %s' % (name, k))
                bad += 1
    print('%d tests, %d differences' % (len(CASES), bad))
    return bad != 0


sys.exit(main()) if __name__ == '__main__' else None
