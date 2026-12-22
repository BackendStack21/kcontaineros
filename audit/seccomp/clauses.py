#!/usr/bin/env python3
"""Check the filter as src/lock.rs writes it, without a kernel or Docker.

Assembles the program from the source and runs it through the interpreter in
bpf.py: every system call number 0..1100, and the clauses that look at an
argument over the values around each constant, with the high half of the
argument set and clear. The verdicts wanted are written out here, apart from
the source. That the kernel holds this program is what dump.sh and
`bpf.py source` establish.
"""
import os
import re
import sys

sys.dont_write_bytecode = True
import bpf

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../src/lock.rs")).read()
CONST = {m[1]: int(m[2].replace("_", ""), 0)
         for m in re.finditer(r"const (\w+): u(?:16|32) = (0x[0-9a-f_]+|\d+);", SRC)}
ALLOW, EPERM, ENOSYS, EALREADY = 0x7FFF0000, 0x50001, 0x50026, 0x50072
HIGH = 1 << 32


def program():
    fixed = re.search(r"let fixed = \[(.*?)\n    \];", SRC, re.S)[1]
    names = dict(CONST, probe=CONST["PROBE_FULL"], errno=lambda e: 0x50000 | e, ins=lambda *i: i)
    prog = list(eval("[" + re.sub(r"//.*", "", fixed) + "]", names))
    denied = [int(n) for n in re.findall(r"^\s+(\d+),", re.search(r"const DENIED.*?\n\];", SRC, re.S)[0], re.M)]
    size = int(re.search(r"\[0u64; (\d+) \+ 2 \* DENIED", SRC)[1])
    assert size == len(prog) + 1, "prog has room for %d instructions, needs %d" % (size, len(prog) + 1)
    for nr in denied:
        prog += [(0x15, 0, 1, nr), (0x06, 0, 0, EPERM)]
    return prog + [(0x06, 0, 0, ALLOW)], set(denied)


PROG, DENIED = program()
count = 0


def want(expected, nr, *args):
    global count
    got = bpf.run(PROG, nr, args=args)
    got = got[0] if isinstance(got, tuple) else got
    assert got == expected, "nr %d args %s: %#x, not %#x" % (nr, [hex(a) for a in args], got, expected)
    count += 1


for nr in range(1101):
    if nr not in (29, 92, 167, 198, 199, 220, 435):
        want(ENOSYS if nr > 466 else EPERM if nr in DENIED else ALLOW, nr, 5, 5, 5)
want(ENOSYS, 435)
for high in (0, HIGH):
    for nr in (198, 199):  # socket, socketpair
        for family in [*range(256), 0x7FFFFFFF, 0xFFFFFFFF]:
            for protocol in [*range(32), 0xFFFFFFFF]:
                ok = family in (1, 2, 10) or (family == 16 and protocol == 0)
                want(ALLOW if ok else EPERM, nr, family | high, 5, protocol | high)
    for request in [*range(0x5400, 0x5500), 0, 0xFFFFFFFF]:  # ioctl
        want(EPERM if request in (0x5412, 0x541C) else ALLOW, 29, 0, request | high)
    for bit in range(32):  # clone: the namespace flags
        want(EPERM if bit in (17, 25, 26, 27, 28, 29, 30) else ALLOW, 220, 1 << bit | high)
    for op in range(100):  # prctl
        want(ALLOW, 167, op | high)
    for probe in (0x4B434F53, 0x4B434F46):
        want(EALREADY, 167, probe | high)
    for persona in (0, 0xFFFFFFFF, 1, 0x40000, 0x7FFFFFFF):
        want(ALLOW if persona in (0, 0xFFFFFFFF) else EPERM, 92, persona | high)
print("%d instructions, %d evaluations: ok" % (len(PROG), count))
