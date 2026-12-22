"""Write MIPS ELF relocatable objects directly, for inputs no assembler makes."""
import struct
PROG, NOB = 1, 8
W, A, X, GP = 1, 2, 4, 0x10000000
FL = {'t': (PROG, A | X), 'r': (PROG, A), 'd': (PROG, A | W), 'b': (NOB, A | W), 's': (PROG, A | W | GP), 'S': (NOB, A | W | GP), 'n': (PROG, 0),
      'l': (PROG, A | GP), 'x': (PROG, A | W | X), 'N': (NOB, 0), 'R': (NOB, A)}

class Sec:
    def __init__(s, name, kind='d', data=b'\1\0\0\0', align=4, size=None, relocs=(), type=None, flags=None):
        t, f = FL[kind]
        s.name, s.type, s.flags = name, t if type is None else type, f if flags is None else flags
        s.data, s.align, s.relocs = data, align, list(relocs)
        s.size = size if size is not None else len(data)

def obj(secs, syms=(), file='x.c', eflags=0x20924001, reginfo=None, mach=8, secsyms=True, extra=None, etype=1):
    """syms: (name, secindex or name or 'ABS'/'COM'/'SCOM'/'UND', value, size, bind, type[, other])
    relocs: (offset, type, symbol name or '.section')"""
    shstr = b'\0'; strt = b'\0'
    def add(tab, n):
        return tab + n.encode('latin1') + b'\0', len(tab)
    allsecs = list(secs)
    out = bytearray(52)
    hdrs = [(0,) * 10]
    idx = {}
    for i, s in enumerate(allsecs, 1): idx.setdefault(s.name, i)
    sy = [struct.pack('<IIIBBH', 0, 0, 0, 0, 0, 0)]; symidx = {}
    if secsyms:
        for i, s in enumerate(allsecs, 1):
            symidx.setdefault('.sec' + s.name, len(sy)); sy.append(struct.pack('<IIIBBH', 0, 0, 0, 3, 0, i))
    if file:
        strt, o = add(strt, file); sy.append(struct.pack('<IIIBBH', o, 0, 0, 4, 0, 0xfff1))
    SP = {'ABS': 0xfff1, 'COM': 0xfff2, 'SCOM': 0xff03, 'UND': 0, 'SUND': 0xff04}
    ordered = [y for y in syms if y[4] == 0] + [y for y in syms if y[4] != 0]
    nloc = len(sy) + sum(1 for y in syms if y[4] == 0)
    for y in ordered:
        n, sec, val, sz, bind, typ = y[:6]; oth = y[6] if len(y) > 6 else 0
        si = sec if isinstance(sec, int) else SP.get(sec, None)
        if si is None: si = idx[sec]
        strt, o = add(strt, n)
        symidx.setdefault(n, len(sy)); sy.append(struct.pack('<IIIBBH', o, val, sz, bind << 4 | typ, oth, si))
    def put(b, al=4):
        while len(out) % max(al, 1): out.append(0)
        o = len(out); out.extend(b); return o
    for s in allsecs:
        shstr, n = add(shstr, s.name)
        o = put(s.data if s.type != NOB else b'', 4)
        hdrs.append([n, s.type, s.flags, 0, o, s.size, 0, 0, s.align, 0])
    if reginfo is not None:
        shstr, n = add(shstr, '.reginfo'); o = put(struct.pack('<6I', *reginfo)); hdrs.append([n, 0x70000006, 2, 0, o, 24, 0, 0, 4, 1])
    for nm, ty, fl, data, al, es in (extra or ()):
        shstr, n = add(shstr, nm); o = put(data); hdrs.append([n, ty, fl, 0, o, len(data), 0, 0, al, es])
    nsym = len(hdrs) + sum(1 for s in allsecs if s.relocs) 
    for i, s in enumerate(allsecs, 1):
        if not s.relocs: continue
        shstr, n = add(shstr, '.rel' + s.name)
        b = b''.join(struct.pack('<II', r[0], (symidx['.sec' + r[2][5:]] if r[2].startswith('.sec:') else symidx[r[2]]) << 8 | r[1]) for r in s.relocs)
        o = put(b); hdrs.append([n, 9, 0, 0, o, len(b), nsym, i, 4, 8])
    shstr, n = add(shstr, '.symtab'); o = put(b''.join(sy)); hdrs.append([n, 2, 0, 0, o, 16 * len(sy), nsym + 1, nloc, 4, 16])
    shstr, n = add(shstr, '.strtab'); o = put(strt, 1); hdrs.append([n, 3, 0, 0, o, len(strt), 0, 0, 1, 0])
    shstr, n = add(shstr, '.shstrtab'); o = put(shstr, 1); hdrs.append([n, 3, 0, 0, o, len(shstr), 0, 0, 1, 0])
    while len(out) % 4: out.append(0)
    sho = len(out)
    for h in hdrs: out += struct.pack('<10I', *h)
    out[0:52] = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\1\1\1' + b'\0' * 9, etype, mach, 1, 0, 0, sho, eflags, 52, 0, 0, 40, len(hdrs), len(hdrs) - 1)
    return bytes(out)
