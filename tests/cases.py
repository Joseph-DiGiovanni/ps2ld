"""The links tested: (name, objects, script or None, options)."""
import struct

from obj import Sec, debug_obj, obj

START = ('_start', '.text', 0, 0, 1, 2)
TEXT = Sec('.text', 't', bytes(range(16)))


def one(*secs, syms=()):
    return obj([TEXT] + list(secs), [START] + list(syms))


def script(body):
    return 'SECTIONS { .text 0x100000 : { *(.text) } %s }' % body


DATA = Sec('.data', 'd', b'\x11' * 20, 8)
SDATA = Sec('.sdata', 's', b'\x22' * 6, 4)
BSS = Sec('.bss', 'b', b'', 16, 40)
ALL = one(Sec('.rodata', 'r', b'\x33' * 5, 16), DATA, SDATA, BSS)
COM = ('com', 'COM', 8, 100, 1, 1)
SMALL = ('small', 'COM', 4, 4, 1, 1)


def patch(relocs, words, gp='_gp = 0x100010;'):
    t = Sec('.text', 't', b''.join(w.to_bytes(4, 'little') for w in words), relocs=relocs)
    return ([obj([t, DATA], [START, ('q', '.data', 4, 4, 1, 1), ('u', 'UND', 0, 0, 1, 0),
                             ('w', 'UND', 0, 0, 2, 0)])], script(gp + ' .data : { *(.data) }'), [])


REGINFO = Sec('.reginfo', 'd', bytes(range(1, 25)), type=0x70000006, flags=0)


def section_symbol(kind):
    t = Sec('.text', 't', bytes(8), relocs=[(0, 2, 'q')])
    return ([obj([t, DATA], [START, ('q', '.data', 4, 4, 1, kind)]),
             one(DATA, syms=[('q', '.data', 8, 4, 1, 1)])], script('.data : { *(.data) }'), [])


# _start calls used; unused is behind it.
CODE = b''.join(w.to_bytes(4, 'little') for w in [0x0c000000, 0, 1, 1, 1, 2, 2, 3])
CALLS = Sec('.text', 't', CODE, relocs=[(0, 4, 'used')])
PROCS = [('_start', 0, 8, 0), ('unused', 8, 12, 0), ('used', 20, 8, 0), ('last', 28, 4, 1)]
DEBUG = debug_obj([CALLS, DATA], [(n, '.text', a, s, 1 - l, 2) for n, a, s, l in PROCS], PROCS,
                  [(0, 3), (8, 7), (20, 11)], 'debug.c')

STRIPPED = debug_obj([Sec('.text', 't', bytes(8))], [('idle', '.text', 0, 8, 1, 2), COM],
                     [('idle', 0, 8, 0)], (), 'idle.c')
COMMENT = debug_obj([CALLS, Sec('.comment', 'n', b'text', 1)], [('used', '.text', 20, 8, 1, 2)],
                    PROCS, (), 'comment.c')

CROSSED = debug_obj([Sec('.text', 't', bytes(48), relocs=[(16, 4, 'target')]),
                     Sec('.data', 'd', bytes(4), relocs=[(0, 2, 'place')])],
                    [('_start', '.text', 0, 8, 1, 2), ('first', '.text', 8, 16, 1, 2),
                     ('second', '.text', 16, 24, 1, 2), ('place', '.text', 28, 0, 1, 0),
                     ('target', '.text', 40, 8, 1, 2)],
                    [('_start', 0, 8, 0), ('first', 8, 16, 0), ('second', 16, 24, 0),
                     ('target', 40, 8, 0)], (), 'crossed.c')


def linked(data, *links):
    """DATA with the links (section, the one it is linked to, size of an entry)."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    for i, to, entsize in links:
        struct.pack_into('<I', out, shoff + 40 * i + 24, to)
        struct.pack_into('<I', out, shoff + 40 * i + 36, entsize)
    return bytes(out)


def with_stabs(name):
    """An object whose assembler wrote stabs of its lines."""
    strings = b'\0' + name.encode() + b'\0int:t1\0'
    entries = [(1, 0x64, 0, 0), (len(name) + 2, 0x80, 0, 0), (0, 0x44, 5, 0), (0, 0x44, 6, 8)]
    data = struct.pack('<IBBHI', 1, 0, 0, len(entries), len(strings))
    data += b''.join(struct.pack('<IBBHI', n, t, 0, line, v) for n, t, line, v in entries)
    return linked(one(Sec('.stab', 'n', data, relocs=[(20, 2, '_start'), (44, 2, '_start'),
                                                      (56, 2, '_start')]),
                      Sec('.stabstr', 'n', strings, 1, type=3)), (2, 3, 12))


def with_overlay(name, address):
    """An object with code of a vector unit that is loaded to ADDRESS."""
    table = struct.pack('<III', 0, 0, address)
    return linked(obj([TEXT, Sec('.vutext', 't', b'\x44' * 16, 16),
                       Sec('.DVP.ovlytab', 'd', table, 4, type=0x7ffff420, flags=1,
                           relocs=[(4, 2, 'code')]),
                       Sec('.DVP.ovlystrtab', 'd', name.encode() + b'\0', 1, type=3, flags=1),
                       Sec(name, 't', b'\x44' * 8, 1, type=0x7ffff421, flags=5)],
                      [START, ('code', '.vutext', 0, 0, 0, 0), ('in' + name[-1], name, address, 0, 1, 0)]),
                  (3, 4, 12))


STABS = [with_stabs('a.c'), with_stabs('b.c')]
OVERLAYS = [with_overlay('.DVP.overlay..0x0.1.1', 0), with_overlay('.DVP.overlay..0x8.2.2', 8)]

SECTIONS = debug_obj([Sec('.text.%s' % n, 't', bytes(16)) for n in 'abc'],
                     [(n, '.text.' + n, 0, 16, 1, 2) for n in 'abc'],
                     [(n, 0, 16, 0) for n in 'abc'], [(0, 3), (8, 7)], 'sections.c')


def archive(*members):
    """An archive of the MEMBERS (name, contents, the symbol it defines)."""
    def header(name, size):
        return b'%-16s%-12d%-6d%-6d%-8s%-10d`\n' % (name, 0, 0, 0, b'644', size)
    names = b''.join(s.encode() + b'\0' for n, o, s in members)
    names += bytes(len(names) & 1)
    at, index, out = 8 + 60 + 4 + 4 * len(members) + len(names), b'', b''
    for n, o, s in members:
        index += struct.pack('>I', at + len(out))
        out += header(n.encode() + b'/', len(o)) + o + b'\n' * (len(o) & 1)
    return (b'!<arch>\n' + header(b'/', 4 + len(index) + len(names)) +
            struct.pack('>I', len(members)) + index + names + out)


LIBRARY = archive(*[(n + '.o', obj([Sec('.text', 't', bytes(8))], [(n, '.text', 0, 8, 1, 2)]), n)
                    for n in ('first', 'second')])

# The functions that construct and destroy the static data of a file.
INITIAL = one(syms=[('_GLOBAL_$I$a', '.text', 4, 4, 1, 2), ('_GLOBAL_$D$a', '.text', 8, 4, 1, 2)])


def truncated(data, section, size):
    """DATA with the contents of SECTION moved to its end, which has only SIZE bytes of them."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    offset, = struct.unpack_from('<I', out, shoff + 40 * section + 16)
    struct.pack_into('<I', out, shoff + 40 * section + 16, len(out))
    return bytes(out + out[offset:offset + size])


# An object that ends within its section.
SHORT = truncated(obj([Sec('.data', 'd', bytes(range(20)))], [('q', '.data', 0, 4, 1, 1)]), 1, 12)


def no_machine(data):
    """DATA as an object that is for no machine."""
    return data[:18] + b'\0\0' + data[20:]


# A jump that leaves the part of the address space it is in.
FAR_JUMP = obj([Sec('.text', 't', b'\xff\xff\xff\x0f' + bytes(4), relocs=[(0, 4, '.sec:.data')]),
                DATA], [('q', '.data', 0, 4, 1, 1)])
OTHER_STABS = obj([Sec('.text', 't', bytes(16)), Sec('.stab', 'n', bytes(12))],
                  [('first', '.text', 0, 8, 1, 2), ('second', '.text', 8, 8, 1, 2)])
# A debugging symbol of a type without a name.
OTHER_TYPES = debug_obj([Sec('.text', 't', bytes(8))], [START], [('_start', 0, 8, 0)],
                        (), 'types.c')
OTHER_TYPES = OTHER_TYPES.replace(struct.pack('<II', 0, 6 | 1 << 6 | 1 << 12),
                                  struct.pack('<II', 0, 24 | 1 << 6 | 1 << 12))


def retargeted(data, table, section):
    """DATA with the relocations of the section TABLE for SECTION instead."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    struct.pack_into('<I', out, shoff + 40 * table + 28, section)
    return bytes(out)


# Two sections of code with the same name.
FUNCS = [('_start', 1, 0, 8, 1, 2), ('unused', 1, 8, 8, 1, 2), ('called', 2, 0, 8, 1, 2),
         ('last', 2, 8, 8, 1, 2)]
EQUAL_NAMES = debug_obj([Sec('.text', 't', bytes(16), relocs=[(0, 4, 'called')]),
                         Sec('.text', 't', bytes(16), relocs=[(8, 4, 'unused')])],
                        FUNCS, [(f[0], f[2], f[3], 0) for f in FUNCS], (), 'names.c')
# The relocations of the second of two sections come first.
TABLE_ORDER = obj([TEXT, Sec('.a', 'd', bytes(8), relocs=[(0, 2, 'first')]),
                   Sec('.b', 'd', bytes(8), relocs=[(4, 2, 'second')]),
                   Sec('.other', 'n', bytes(4), type=7)],
                  [START, ('first', '.other', 0, 4, 0, 1), ('second', '.other', 0, 4, 0, 1)])
TABLE_ORDER = retargeted(retargeted(TABLE_ORDER, 5, 3), 6, 2)


def section(data, name):
    """The number of the section NAME of the object DATA."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    n, names = struct.unpack_from('<HH', out, 48)
    at, = struct.unpack_from('<I', out, shoff + 40 * names + 16)
    for i in range(1, n):
        start = at + struct.unpack_from('<I', out, shoff + 40 * i)[0]
        if out[start:out.index(0, start)] == name.encode():
            return i
    raise KeyError(name)


def header(data, name, field, value):
    """DATA with the word FIELD of the header of the section NAME changed to VALUE."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    struct.pack_into('<I', out, shoff + 40 * section(data, name) + 4 * field, value & 0xffffffff)
    return bytes(out)


def place(data, name):
    """The offset of the contents of the section NAME in DATA."""
    shoff, = struct.unpack_from('<I', data, 32)
    return struct.unpack_from('<I', data, shoff + 40 * section(data, name) + 16)[0]


# The words of a section header.
TYPE, OFFSET, SIZE, LINK, INFO = 1, 4, 5, 6, 7

# The relocations of its data are linked to its code.
LINKED = obj([TEXT, Sec('.data', 'd', bytes(8), relocs=[(0, 2, 'q')])],
             [START, ('q', '.data', 4, 4, 1, 1)])
LINKED = header(LINKED, '.rel.data', LINK, section(LINKED, '.text'))
OTHER_SYMBOLS = header(one(DATA), '.symtab', TYPE, 3)


def procedures(data, first, count):
    """The object DATA with other numbers of the procedures of its source file."""
    out = bytearray(data)
    files, = struct.unpack_from('<I', out, place(data, '.mdebug') + 76)
    struct.pack_into('<HH', out, files + 40, first, count)
    return bytes(out)


def shared_tables(data):
    """DATA with an auxiliary entry in the second of its procedures."""
    out = bytearray(data)
    at = place(data, '.mdebug')
    first, = struct.unpack_from('<I', out, at + 28)
    struct.pack_into('<II', out, at + 48, 1, first + 52 + 3)
    struct.pack_into('<I', out, struct.unpack_from('<I', out, at + 76)[0] + 48, 1)
    return bytes(out)


# Its table of symbols ends in the last one.
CUT_SYMBOL = obj([Sec('.text', 't', bytes(8), relocs=[(0, 2, 'q')]), DATA],
                 [('q', '.data', 4, 4, 0, 1)])
CUT_SYMBOL = header(CUT_SYMBOL, '.symtab', SIZE, 5 * 16 - 1)
# Two tables of relocations for one section: the first has a high half without a low one.
TWICE = obj([Sec('.text', 't', bytes(16), relocs=[(0, 2, 'q'), (4, 5, 'q')]),
             Sec('.data', 'd', bytes(16), relocs=[(8, 5, 'q'), (12, 6, 'q'), (0, 5, 'q')])],
            [START, ('q', '.data', 4, 4, 1, 1)])
TWICE = header(TWICE, '.rel.data', INFO, section(TWICE, '.text'))
# Without a table of symbols its debugging information is read late, from behind its end.
NO_SYMBOLS = header(debug_obj([TEXT, DATA], [START], [('_start', 0, 16, 0)], [(0, 3)], 'alone.c'),
                    '.symtab', TYPE, 1)
NO_DEBUG = header(NO_SYMBOLS, '.mdebug', OFFSET, 0x7ffffff0)
# The table of symbols, which has another type, is read where the relocations end.
SYMBOLS_LATE = header(header(obj([Sec('.text', 't', bytes(8), relocs=[(0, 2, 'q')]), DATA],
                                 [START, ('q', '.data', 4, 4, 1, 1)]),
                             '.symtab', TYPE, 3), '.rel.text', OFFSET, 0xfffffff0)


def stamped(data, stamp):
    """DATA with debugging information of another version."""
    out = bytearray(data)
    struct.pack_into('<H', out, place(data, '.mdebug') + 2, stamp)
    return bytes(out)


# A function that is defined again in the one before.
AGAIN_DEFINED = debug_obj([Sec('.text', 't', bytes(range(32)), relocs=[(0, 2, 'f')])],
                          [('f', '.text', 8, 8, 1, 2), ('f', '.text', 0, 8, 1, 2),
                           ('g', '.text', 8, 8, 1, 2), ('last', '.text', 24, 8, 1, 2)],
                          [('_start', 0, 8, 0), ('f', 8, 8, 0), ('g', 16, 8, 0), ('last', 24, 8, 0)],
                          (), 'again.c')
# The symbols of its relocations are in a section that there is not.
UNLINKED = header(LINKED, '.rel.data', LINK, 100)


def section(data, name):
    """The number of the section NAME of the object DATA."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    n, names = struct.unpack_from('<HH', out, 48)
    at, = struct.unpack_from('<I', out, shoff + 40 * names + 16)
    for i in range(1, n):
        start = at + struct.unpack_from('<I', out, shoff + 40 * i)[0]
        if out[start:out.index(0, start)] == name.encode():
            return i
    raise KeyError(name)


def header(data, name, field, value):
    """DATA with the word FIELD of the header of the section NAME changed to VALUE."""
    out = bytearray(data)
    shoff, = struct.unpack_from('<I', out, 32)
    struct.pack_into('<I', out, shoff + 40 * section(data, name) + 4 * field, value & 0xffffffff)
    return bytes(out)


def place(data, name):
    """The offset of the contents of the section NAME in DATA."""
    shoff, = struct.unpack_from('<I', data, 32)
    return struct.unpack_from('<I', data, shoff + 40 * section(data, name) + 16)[0]


# The words of a section header.
TYPE, FLAGS, OFFSET, SIZE, LINK, INFO, ENTRY = 1, 2, 4, 5, 6, 7, 9

OTHER_SYMBOLS = header(one(DATA), '.symtab', TYPE, 3)


def reindexed(data, *entries):
    """The archive DATA with another index of the ENTRIES (symbol, number of its member)."""
    end = 68 + int(data[56:66])
    names = b''.join(s.encode() + b'\0' for s, i in entries)
    names += bytes(len(names) & 1)
    size = 4 + 4 * len(entries) + len(names)
    index = struct.pack('>I', len(entries))
    for s, i in entries:
        index += struct.pack('>I', struct.unpack_from('>I', data, 72 + 4 * i)[0] + 68 + size - end)
    return data[:56] + b'%-10d' % size + data[66:68] + index + names + data[end:]


def calling(name, *others):
    """An object that defines NAME and refers to OTHERS."""
    return obj([Sec('.text', 't', bytes(8), relocs=[(4 * i, 2, n) for i, n in enumerate(others)])],
               [(name, '.text', 0, 8, 1, 2)] + [(n, 'UND', 0, 0, 1, 0) for n in others])


def second_header(data):
    """DATA with debugging information at an offset that is not reached: where it is read from at
    first there is something else."""
    out = bytearray(data)
    at = place(data, '.mdebug')
    for i in range(at + 12, at + 96, 8):
        v, = struct.unpack_from('<I', out, i)
        struct.pack_into('<I', out, i, v and (v - at - 16) & 0xffffffff)
    return header(bytes(out), '.mdebug', OFFSET, 0xfffffff0)


# The first entry of its table of symbols defines something.
FIRST_SYMBOL = bytearray(one(DATA))
struct.pack_into('<IIIBBH', FIRST_SYMBOL, place(FIRST_SYMBOL, '.symtab'), 0, 4, 0, 0, 0, 1)
FIRST_SYMBOL = bytes(FIRST_SYMBOL)

# The strings of its stabs are the stabs themselves.
OWN_STRINGS = obj([TEXT, Sec('.stab', 'n', struct.pack('<IBBHIIBBHI', 1, 0, 0, 1, 7, 22, 0x44, 0, 5, 0),
                             relocs=[(20, 2, '_start')])], [START])
OWN_STRINGS = linked(OWN_STRINGS, (2, 2, 12))
# A relocation of which half is before the section.
BEFORE = obj([Sec('.text', 't', bytes(8)), Sec('.data', 'd', bytes(8), relocs=[(0xfffffffe, 2, 'q')])],
             [START, ('q', '.text', 4, 4, 1, 2)])


def debug_word(data, table, at, value):
    """DATA with the word at AT in a table of its debugging information changed to VALUE.  The place
    of the table is TABLE bytes into the header."""
    out = bytearray(data)
    start, = struct.unpack_from('<I', out, place(data, '.mdebug') + table)
    struct.pack_into('<I', out, start + at, value)
    return bytes(out)


FILES = 76
# The only symbol of its file is said to be where the file itself is described.
OVERLAPPING = DEBUG
for at, value in (16, 27), (20, 1), (40, 0):
    OVERLAPPING = debug_word(OVERLAPPING, FILES, at, value)
# The section that its relocations are for has a number whose upper bits do not count.
LARGE_NUMBER = header(LINKED, '.rel.data', LINK, section(LINKED, '.symtab'))
LARGE_NUMBER = header(LARGE_NUMBER, '.rel.data', INFO, 0x40000002)
# The table of names begins with that of the code, and the name of the other section is before it.
BEFORE_NAMES = one(Sec('.more', 't', bytes(8)), DATA, syms=[COM])
BEFORE_NAMES = header(BEFORE_NAMES, '.shstrtab', OFFSET, place(BEFORE_NAMES, '.shstrtab') + 1)
BEFORE_NAMES = header(header(BEFORE_NAMES, 'text', 0, 0), 'more', 0, 0xffffffff)
# The register information makes the first section larger, of which nothing is left then.
GROWN = debug_obj([Sec('.text', 't', b'\x44' * 16), DATA, REGINFO], [START],
                  [('_start', 0, 8, 0), ('last', 8, 8, 0)], (), 'grown.c')
# The relocations of its data are linked to those of its code, of which the last two are a symbol.
CHAINED = obj([Sec('.data', 'd', bytes(8), relocs=[(0, 2, '.sec:.data')]),
               Sec('.text', 't', bytes(16), relocs=[(n, 2, 'q') for n in (0, 4, 92, 12)])],
              [START, ('q', '.data', 4, 4, 1, 1)])
CHAINED = header(CHAINED, '.rel.data', LINK, section(CHAINED, '.rel.text'))

FILES = 76


def two_files(data, n):
    """DATA with a second file in its debugging information: the first one has N symbols."""
    at, new = place(data, '.mdebug'), len(data)
    out = bytearray(data[at:])
    size, = struct.unpack_from('<I', data, struct.unpack_from('<I', data, 32)[0] +
                               40 * section(data, '.mdebug') + 4 * SIZE)
    out = out[:size]
    for i in range(12, 96, 8):
        v, = struct.unpack_from('<I', out, i)
        struct.pack_into('<I', out, i, v and v - at + new)
    file = out[struct.unpack_from('<I', out, FILES)[0] - new:][:72]
    second = bytearray(file)
    struct.pack_into('<II', second, 16, n, struct.unpack_from('<I', file, 20)[0] - n)
    struct.pack_into('<I', file, 20, n)
    struct.pack_into('<II', out, 72, 2, new + size)
    return header(header(data, '.mdebug', OFFSET, new), '.mdebug', SIZE, size + 144) + out + file + second


LINES = debug_obj([Sec('.text', 't', bytes(32), relocs=[(n, 2, 'u') for n in range(0, 32, 4)])],
                  [START, ('u', 'UND', 0, 0, 1, 0)], [('_start', 0, 8, 0), ('next', 8, 24, 0)],
                  [(0, 3), (4, 4), (8, 5), (16, 6), (24, 7)], 'lines.c')


def wanting(name, binding, *wanted):
    """An object with debugging information of the function NAME, which refers to WANTED."""
    return debug_obj([Sec('.text', 't', bytes(8), relocs=[(4 * i, 2, w) for i, w in enumerate(wanted)])],
                     [(name, '.text', 0, 8, 1, 2)] + [(w, 'UND', 0, 0, binding, 0) for w in wanted],
                     [(name, 0, 8, 0)], (), name + '.c')


CASES = [
    ('default', [one()], None, []),
    ('sections', [ALL, ALL], script('.rodata : { *(.rodata) } .data : { *(.data) }'), []),
    ('print-map', [ALL], script('.data : { *(.data) }'), ['-M']),
    ('orphans', [ALL], script(''), []),
    ('commons', [one(syms=[COM, SMALL])], script('.bss : { *(.scommon) *(COMMON) }'), []),
    ('small-common-grows', [one(syms=[('c', 'COM', 4, 4, 1, 1)]),
                            one(syms=[('c', 'COM', 4, 8, 1, 1)])], None, ['-warn-common']),
    ('commons-g0', [one(syms=[COM, SMALL])], script('.bss : { *(.scommon) *(COMMON) }'), ['-G0']),
    ('fill', [ALL, ALL], script('.data : { *(.rodata) *(.data) . = ALIGN(64); } = 0x1234'), []),
    ('statements', [ALL], script('.data : { a = .; BYTE(1) SHORT(2) LONG(3) QUAD(4) . += 3; '
                                 '*(.data) b = . - a; } c = SIZEOF(.data) + ADDR(.data);'), []),
    ('empty', [ALL], script('.q : { } .r : { x = .; } .s : { y = 5; }'), []),
    ('at', [ALL], script('.data 0x100400 : AT(0x101000) { *(.data) }'), []),
    ('gap', [ALL], script('.data 0x108000 : { *(.data) }'), []),
    ('overlay', [ALL], script('OVERLAY 0x100100 : AT(0x101000) { .rodata { *(.rodata) } '
                              '.data { *(.data) } } .bss : { *(.bss) }'), []),
    ('noload', [ALL], script('.data (NOLOAD) : { *(.data) }'), []),
    ('phdrs-unused', [ALL], 'PHDRS { p PT_LOAD; } ' + script('.data : { *(.data) }'), []),
    ('twice', [one(DATA, syms=[('q', '.data', 0, 4, 1, 1)]),
               obj([DATA], [('q', '.data', 4, 4, 1, 1)])], script('.data : { *(.data) }'), []),
    ('weak', [one(DATA, syms=[('q', '.data', 0, 4, 2, 1)]),
              obj([DATA], [('q', '.data', 4, 4, 1, 1)])], script('.data : { *(.data) }'), []),
    ('word', *patch([(0, 2, 'q'), (4, 4, 'q'), (8, 1, 'w')], [5, 0x0c000001, 7])),
    ('hilo', *patch([(0, 5, 'q'), (4, 5, 'q'), (8, 6, 'q')], [0x3c020001, 0x3c030000, 0x2442fff0])),
    ('hi-alone', *patch([(0, 5, 'q')], [0x3c020001, 0])),
    ('gprel', *patch([(0, 7, 'q'), (4, 8, 'q')], [0x8f820000, 0xc7800004])),
    ('gprel-far', *patch([(0, 7, 'q')], [0x8f820000], '_gp = 0x200000;')),
    ('gprel-none', *patch([(0, 7, 'q')], [0x8f820000], '')),
    ('undefined', *patch([(0, 2, 'u'), (4, 2, 'w')], [0, 3])),
    ('bad-type', *patch([(0, 10, 'q')], [0])),
    ('relocatable', [ALL, one(DATA, syms=[COM])], None, ['-r']),
    ('relocatable-relocs', *patch([(0, 4, 'q'), (4, 2, '.sec:.data')], [0x0c000000, 8])[:2], ['-r']),
    ('strip-all', [ALL], script('.data : { *(.data) }'), ['-s']),
    ('discard-locals', [one(syms=[('l', '.text', 4, 0, 0, 0)])], None, ['-x']),
    ('section-address', [ALL], 'SECTIONS { .text : { *(.text) } .data : { *(.data) } }',
     ['-Ttext', '0x2000', '-Tdata=0x3000']),
    ('sort-common', [one(syms=[('c%d' % n, 'COM', 1, n, 1, 1) for n in (4, 1, 20, 7, 9)])],
     script('.bss : { *(.scommon) *(COMMON) }'), ['-sort-common', '-G0']),
    ('file-patterns', [ALL, one(DATA)],
     script('.a : { *1.o(.data) } .b : { ?.o(.data) } .c : { [.S*] *(.s*) }'), []),
    ('common-patterns', [one(syms=[COM]), one(syms=[('other', 'COM', 4, 8, 1, 1)])],
     script('.a : { *1.o(COMMON) } .b : { *(COMMON) }'), ['-G0']),
    ('given-again', [one(DATA)], script('.data : { ./0.o(.data) }'), []),
    ('registers', [one(REGINFO), one(DATA, REGINFO)], script('.b : { *(.data) *(.reginfo) }'), []),
    ('registers-together', [one(DATA, REGINFO)], 'SECTIONS { .b 0x1000 : { *(.*) } }', []),
    ('passes', [ALL], script('.data 0x200000 : { a = .; *(.data) } b = ADDR(.last);'
                             ' .last : { BYTE(a) } c = ASSERT(0, pass);'), []),
    ('selection', [one()], script('') + ' a = 1 ? 2 : 3 ? 4 : 5;', []),
    ('comparison', [one()], script('') + ' a = 1 < 2 | 4;', []),
    ('no-operator', [one()], script('') + ' a = 1 < 2;', []),
    ('settles', [one()], script('. = later; later = 0x200000;'), []),
    ('moves-back', [one()], script('. = 5;\n b = nothing;'), []),
    ('overlay-load-address', [one(DATA)],
     'SECTIONS { OVERLAY 0x1000 : AT(nothing) { .text { *(.text) } .data { *(.data) } } }', []),
    ('overlay-empty', [one()], script('OVERLAY : { .a { . = . + 1; } .b { } }'), []),
    ('implicit-assertion', [ALL], script('OVERLAY : { .a { } } x = ASSERT(0, m);'), []),
    ('own-load-address', [ALL], script('.data 0x200000 : AT(0x300000) { *(.data)'
                                       ' a = LOADADDR(.data); }'), []),
    ('same-names', [ALL], script('.data : { *(.rodata) } .data : { *(.data) }'), []),
    ('segment-address', [ALL], 'PHDRS { a 4 AT(0x100); b PT_LOAD; } ' + script(''), []),
    ('variants', [ALL], script('a : { BYTE(1) } .z : { BYTE(1) }'), []),
    ('location', [one()], script('.data : { BYTE(. * 0) }'), []),
    ('trace', [ALL, one()], script(''), ['-t']),
    ('no-keep-memory', [ALL, one()], script(''), ['-t', '-no-keep-memory']),
    ('section-symbol', *section_symbol(3)),
    ('unknown-type', *section_symbol(5)),
    ('warn-once', *patch([(0, 2, 'u'), (4, 2, 'u')], [0, 3])[:2], ['-warn-once']),
    ('vu', *patch([(0, 119, 'q'), (4, 120, 'q'), (8, 121, 'q'), (12, 122, 'q'), (16, 123, 'q')],
                  [0, 0, 0, 0, 0])),
    ('debug', [DEBUG, one(DATA)], script('.data : { *(.data) }'), []),
    ('debug-relocatable', [DEBUG], None, ['-r']),
    ('strip-debug', [DEBUG], None, ['-S']),
    ('strip-unused', [DEBUG], script(''), ['-strip-unused', '-e', '_start']),
    ('strip-unused-keep', [DEBUG], script(''), ['-strip-unused', '-e', '_start', '-u', 'unused']),
    ('strip-commons', [DEBUG, STRIPPED], script('.bss : { *(COMMON) }'),
     ['-strip-unused', '-e', '_start', '-G0']),
    ('strip-crossed', [CROSSED], script('.data : { *(.data) }'), ['-strip-unused', '-e', '_start']),
    ('debug-sections', [SECTIONS], 'SECTIONS { .text 0x1000 : { *(.text.c) *(.text.*) } }', []),
    ('whole-archive', [one(), LIBRARY], script(''),
     ['-whole-archive', '1.o', '-no-whole-archive', '1.o']),
    ('address-of-typed-section', [ALL], script('.data (NOLOAD) : { *(.data) }'), ['-Tdata=0x3000']),
    ('entry-given-last', [one(syms=[('other', '.text', 8, 0, 1, 2)])], 'ENTRY(other) ' + script(''),
     ['-e', '_start']),
    ('decimal-gp-size', [one(syms=[('a', 'COM', 4, 8, 1, 1), ('b', 'COM', 4, 10, 1, 1)])],
     script('.sbss : { *(.scommon) } .bss : { *(COMMON) }'), ['-G010']),
    ('undefined-kept', *patch([(0, 2, 'u')], [0, 3])[:2], ['-noinhibit-exec']),
    ('other-machine', [obj([TEXT], [START], mach=2)], script(''), ['-no-warn-mismatch']),
    ('discard-labels', [one(syms=[(n, '.text', 4, 0, 0, 0) for n in ('$l', '.Ll', 'l')])], script(''),
     ['-X']),
    ('constructors', [INITIAL], script('.data : { *(.data) }'), ['-collect2']),
    ('force-section', [ALL], script('.data : { *(.data) }'),
     ['-sn-force-section', '.extra', '-sn-force-section', '.more']),
    ('no-destructors', [INITIAL], script('.data : { *(.data) }'), ['-collect2', '-sn-no-dtors']),
    ('many-passes', [one()], script('. = later; later = (. & 0x4000) ? . : . + 1;'), []),
    ('short-file', [one(DATA), SHORT], script('.data : { *(.data) }'),
     ['-noinhibit-exec', '-no-keep-memory']),
    ('unknown-type-kept', *patch([(0, 10, 'q')], [0])[:2], ['-r', '-noinhibit-exec']),
    ('far-jump-relocatable', [one(DATA), FAR_JUMP], None, ['-r']),
    ('debug-other-types', [OTHER_TYPES], script(''), []),
    ('no-machine-stabs', [one(), no_machine(OTHER_STABS)], script(''), []),
    ('sorted-constructors', [one(DATA)], script('.data : { *(.data) SORT(CONSTRUCTORS) }'), []),
    ('sorted-constructors-kept', [one(DATA)],
     script('.data : { *(.data) KEEP(SORT(CONSTRUCTORS)) }'), []),
    # The directory of the output has the name of the test.
    ('include-directories', [one(), b'a = 5;\n'],
     'SEARCH_DIR(..)\nINCLUDE include-directories/1.o\n' + script(''), []),
    ('include-name', [one(), b'a = 5\n'], 'INCLUDE ./1.o\n' + script(''), []),
    ('overlays-of-one-name', [one(DATA)], 'SECTIONS { OVERLAY : { .a { . = . + 4; } .c { } } '
                                          'OVERLAY : { .c { } .b { *(.data) } } }', []),
    ('strip-equal-names', [EQUAL_NAMES], script(''), ['-strip-unused', '-e', '_start']),
    ('report-equal-names', [EQUAL_NAMES], script(''), ['-report-unused', '-e', '_start']),
    ('report-tables', [TABLE_ORDER], script('.a : { *(.a) } .b : { *(.b) }'), ['-report-unused']),
    ('small-orphans', [one(Sec('.sbss', 'S', b'', size=4, flags=0x10000007),
                           Sec('.rodata', 'r', b'\x33' * 4), syms=[SMALL])],
     script(''), ['-sn-overlays']),
    ('stabs', STABS, script(''), []),
    ('stabs-relocatable', STABS, None, ['-r']),
    ('stabs-stripped', STABS, None, ['-r', '-S']),
    ('vu-overlays', OVERLAYS, script(''), []),
    ('vu-overlays-relocatable', OVERLAYS, None, ['-r']),
    ('many-orphans', [one(*[Sec('.text.%d' % n, 't', b'\1\0\0\0') for n in range(101)])],
     script(''), []),
    ('noload-phdrs', [ALL], "PHDRS { a PT_LOAD; b PT_LOAD; }\n"
     "SECTIONS {\n  .text 0x1000 : { *(.text) } :a\n"
     "  .no (NOLOAD) : { *(.sdata) }\n  .data : { *(.data) } :b\n  .out : { *(.bss) } :NONE\n}\n", []),
    ('linkonce', [one(Sec('.gnu.linkonce.t.f', 't', bytes(8)), syms=[('f', '.gnu.linkonce.t.f', 0,
                                                                      8, 2, 2)])] * 2,
     script('.f : { *(.gnu.linkonce.t.*) }'), []),
    ('linkonce-references', [one(Sec('.gnu.linkonce.d.f', 'd', bytes(4))),
                             one(Sec('.gnu.linkonce.d.f', 'd', bytes(4),
                                     relocs=[(0, 2, 'nothing')]),
                                 syms=[('nothing', 'UND', 0, 0, 1, 0)])],
     script('.f : { *(.gnu.linkonce.d.*) }'), []),
    ('script-names', [ALL, one(DATA)], "OUTPUT_FORMAT(elf32-little)\nOUTPUT_ARCH(mips)\n"
     "SECTIONS { .text 0x1000 : { *(.text) CONSTRUCTORS }\n"
     "  .data : { *(EXCLUDE_FILE(1.o) .data) } }\n", []),
    ('full-map', [one(syms=[('l', '.text', 4, 0, 0, 0), COM])] * 2, None, ['-sn-full-map']),
    ('comment', [COMMENT], script(''), ['-comment']),
    ('strip-uncounted', [procedures(DEBUG, 0xffff, 1), one(DATA)], script(''),
     ['-strip-unused', '-e', '_start', '-noinhibit-exec']),
    ('strip-shared-tables', [shared_tables(DEBUG)], script('.data : { *(.data) }'),
     ['-strip-unused', '-e', '_start']),
    ('cut-symbols', [CUT_SYMBOL], script('.data : { *(.data) }'), ['-noinhibit-exec']),
    ('relocations-linked-to-code', [LINKED], script('.data : { *(.data) }'),
     ['-noinhibit-exec']),
    ('trace-other-symbols', [OTHER_SYMBOLS, one(DATA, syms=[('more', '.text', 0, 0, 1, 0)])],
     script('.data : { *(.data) }'), ['-t', '-no-keep-memory']),
    ('section-type-line', [ALL], 'SECTIONS { .text 0x100000 (\n\n\n1', []),
    ('stabs-empty-relocations', [header(with_stabs('a.c'), '.rel.stab', SIZE, 0)], None, ['-r']),
    ('relocations-in-two-tables', [TWICE], None, []),
    ('debug-without-symbols', [NO_SYMBOLS], script('.data : { *(.data) }'), []),
    ('debug-behind-end', [NO_DEBUG], script('.data : { *(.data) }'), []),
    ('relocations-before-symbols', [SYMBOLS_LATE], script('.data : { *(.data) }'),
     ['-noinhibit-exec']),
    ('strip-other-version', [stamped(DEBUG, 0x20a)], script('.data : { *(.data) }'),
     ['-strip-unused', '-e', '_start']),
    ('strip-defined-again', [AGAIN_DEFINED], script(''), ['-strip-unused', '-e', 'last']),
    ('relocations-linked-to-nothing', [UNLINKED], script('.data : { *(.data) }'),
     ['-noinhibit-exec']),
    ('index-of-one-member',
     [calling('_start', 'first'),
      reindexed(archive(('a.o', calling('first', 'second'), 'first'),
                        ('b.o', calling('second', 'more'), 'second')),
                ('first', 0), ('more', 0), ('second', 1))], script(''), []),
    ('debug-second-header', [second_header(DEBUG)], script('.data : { *(.data) }'),
     ['-noinhibit-exec']),
    ('full-map-other-symbols', [OTHER_SYMBOLS], script('.data : { *(.data) }'),
     ['-sn-full-map']),
    ('debug-code-class', [header(DEBUG, '.text', FLAGS, 0x80)], script('.data : { *(.data) }'),
     ['-warn-stabs']),
    ('full-map-first-symbol', [FIRST_SYMBOL], script('.data : { *(.data) }'), ['-sn-full-map']),
    ('stabs-own-strings', [OWN_STRINGS], script(''), []),
    ('relocation-before-section', [BEFORE], script('.data : { *(.data) }'), ['-noinhibit-exec']),
    ('debug-line-counts', [debug_word(DEBUG, FILES, 28, 3), debug_word(DEBUG, FILES, 28, 5)],
     script('.data : { *(.data) }'), ['-noinhibit-exec']),
    ('debug-overlapping', [OVERLAPPING], script('.data : { *(.data) }'),
     ['-noinhibit-exec']),
    ('relocations-for-large-number', [LARGE_NUMBER], None, ['-r']),
    ('name-before-table', [BEFORE_NAMES], script('.data : { *(data) }'), []),
    ('strip-grown-section', [GROWN], 'SECTIONS { .all 0x100000 : { *(*) } }', ['-strip-unused']),
    ('relocations-linked-to-relocations', [CHAINED], None, ['-r']),
    ('report-linked-relocations', [CHAINED], script('.data : { *(.data) }'),
     ['-report-unused', '-noinhibit-exec']),
    ('debug-two-files', [two_files(LINES, 4)], script(''), ['-noinhibit-exec']),
    ('relocatable-weak-first', [wanting('a', 2, 'one', 'two'), wanting('b', 1, 'two', 'one')], None,
     ['-r']),
    ('trace-include', [one(), b'INCLUDE ./2.o\n', b'value = 5;\n'], None, ['-t']),
]
