/* The symbolic debugging information of .mdebug sections.

   It is made of tables whose places in the file are in the symbolic header:
   packed line numbers, procedures, local symbols, optimization entries,
   auxiliary entries, local strings, external strings, file descriptors,
   relative file descriptors and external symbols.  Every file descriptor
   has a part of most tables.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "mdebug.h"
#include "object.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

#define MAGIC 0x7009
/* The version of the information that assemblers write.  Any other, as in the
   linker's own output, is left out. */
#define ASSEMBLER_STAMP 0x20b

/* The tables: the offsets of their count and their place in the header, and
   the sizes of their entries. */
struct table {
    unsigned count, offset, size;
};
static const struct table
    line_table = {8, 12, 1}, pdr_table = {24, 28, 52}, sym_table = {32, 36, 12},
    opt_table = {40, 44, 12}, aux_table = {48, 52, 4}, ss_table = {56, 60, 1},
    ssext_table = {64, 68, 1}, fdr_table = {72, 76, 72}, rfd_table = {80, 84, 4},
    ext_table = {88, 92, 16};

/* Offsets in a file descriptor. */
enum {
    FDR_ADR = 0, FDR_RSS = 4, FDR_ISS_BASE = 8, FDR_CB_SS = 12, FDR_ISYM_BASE = 16,
    FDR_CSYM = 20, FDR_ILINE_BASE = 24, FDR_CLINE = 28, FDR_IOPT_BASE = 32, FDR_COPT = 36,
    FDR_IPD_FIRST = 40, FDR_CPD = 42, FDR_IAUX_BASE = 44, FDR_CAUX = 48, FDR_RFD_BASE = 52,
    FDR_CRFD = 56, FDR_BITS = 60, FDR_CB_LINE_OFFSET = 64, FDR_CB_LINE = 68
};

/* Symbol types and storage classes. */
enum {
    ST_NIL = 0, ST_GLOBAL = 1, ST_STATIC = 2, ST_LABEL = 5, ST_PROC = 6, ST_END = 8,
    ST_STATIC_PROC = 14,
    ST_UNNAMED = 24             /* none of the names of the types is known for it */
};
#define ST_SECTION 4
enum {
    SC_NIL = 0, SC_TEXT = 1, SC_DATA = 2, SC_BSS = 3, SC_ABS = 5, SC_UNDEFINED = 6,
    SC_SDATA = 13, SC_SBSS = 14, SC_RDATA = 15,
    SC_COMMON = 17, SC_SCOMMON = 18, SC_INIT = 22, SC_FINI = 26
};
#define INDEX_NIL 0xfffff
/* The index of a stab is its type and this. */
#define STAB 0x8f300
#define IS_STAB(index) (((index) & 0xfff00) == STAB)

/* The sections that have a storage class. */
static const struct {
    const char *name;
    unsigned sc;
} classes[] = {
    {".text", SC_TEXT}, {".init", SC_INIT}, {".fini", SC_FINI}, {".data", SC_DATA},
    {".rodata", SC_RDATA}, {".sdata", SC_SDATA}, {".sbss", SC_SBSS}, {".bss", SC_BSS},
    {".rdata", SC_RDATA}
};

#define CORRUPT "Debug information is currupt"
/* The largest part of a table that a file descriptor may have.  One that would go around
   the end of the address space in memory is not seen to be larger, but as none. */
#define MAX_PART 0x4000000
#define WRAPPED_PART 0x90000000

/* What becomes one section of the output.  With -sn-overlays there is one for each section of
   an overlay, which is for that and what follows it in the script, and one for the rest. */
struct merged {
    unsigned part;              /* the number of the section of the overlay, or 0 */
    struct buf lines, pdrs, syms, opts, auxs, fdrs, rfds, exts;
    struct strings ss, ssext;
    uint32_t nlines;
    uint32_t *first;            /* by object, the number of its first file descriptor */
};
static struct merged *merged;
static size_t nmerged;
static struct merged *into;       /* the one being made */

static uint32_t count(const struct buf *b, const struct table *t)
{
    return (uint32_t)(b->len / t->size);
}

/* Whether there is no memory for the section of OBJ. */
static int is_too_large(const struct object *obj)
{
    return get_le32(obj->headers + obj->mdebug_index * SHDR_SIZE + 20) >= TOO_LARGE;
}

void mdebug_read(struct object *obj)
{
    const unsigned char *sh = obj->headers + obj->mdebug_index * SHDR_SIZE, *p;
    uint32_t size = get_le32(sh + 20);
    unsigned char *all;
    if (obj->mdebug_all && !is_too_large(obj))
        return;
    p = object_read(obj, get_le32(sh + 16), size);
    obj->mdebug_all = p;
    if (size >= MDEBUG_HEADER_SIZE)
        return;
    all = xcalloc(MDEBUG_HEADER_SIZE, 1);
    if (size)
        memcpy(all, p, size);
    obj->mdebug_all = all;
}

/* The string at OFFSET of the N bytes at P. */
static const char *string(const unsigned char *p, uint32_t n, uint32_t offset)
{
    return offset < n && memchr(p + offset, 0, n - offset) ? (const char *)p + offset : "";
}

/* A section of debugging information that has been read.  What is outside of it counts
   as zeros. */
struct view {
    const unsigned char *header;
    const unsigned char *p;
    uint32_t offset, size;      /* where it is in the file */
};

static struct view view_of(const struct object *obj)
{
    const unsigned char *sh = obj->headers + obj->mdebug_index * SHDR_SIZE;
    struct view v = {obj->mdebug_all, obj->mdebug_all, get_le32(sh + 16),
                     get_le32(sh + 20)};
    return v;
}

/* The offset in V of the entry I of the table T, which is not in it if it is not less
   than its size. */
static uint32_t entry_at(const struct view *v, const struct table *t, uint32_t i)
{
    return get_le32(v->header + t->offset) + i * t->size - v->offset;
}

#define MAX_ENTRY 72

/* The entry I of the table T of V.  One that is not in it as a whole is put in ROOM. */
static const unsigned char *entry(const struct view *v, const struct table *t, uint32_t i,
                                  unsigned char room[MAX_ENTRY])
{
    uint32_t at = entry_at(v, t, i), k;
    if (at < v->size && v->size - at >= t->size)
        return v->p + at;
    for (k = 0; k < t->size; k++, at++)
        room[k] = at < v->size ? v->p[at] : 0;
    return room;
}

/* The first entry of the table T of V from I on that is in it at least in part.  If there
   is none it is not there itself. */
static uint32_t first_entry(const struct view *v, const struct table *t, uint32_t i)
{
    uint32_t at = entry_at(v, t, i);
    return at < v->size ? i : i + (0 - at) / t->size;
}

/* Whether the entry I of the table T is not in V at all. */
static int is_outside(const struct view *v, const struct table *t, uint32_t i)
{
    uint32_t at = entry_at(v, t, i);
    return at >= v->size && at + (t->size - 1) >= at;
}

/* The number of file descriptors in V. */
static uint32_t count_files(const struct view *v)
{
    uint32_t n = get_le32(v->header + fdr_table.count);
    return get_le32(v->header + fdr_table.offset) && n <= MAX_OFFSET ? n : 0;
}

/* The strings of V from OFFSET on, or "". */
static const char *string_at(const struct view *v, uint32_t offset)
{
    return string(v->p, v->size, entry_at(v, &ss_table, offset));
}

/* Whether the information with the symbolic header H is of the kind that is merged. */
static int has_stamp(const unsigned char *h)
{
    return get_le16(h) == MAGIC && get_le16(h + 2) == ASSEMBLER_STAMP;
}

/* Whether the section of OBJ, which has been read, has a header. */
static int has_magic(const struct object *obj)
{
    return get_le16(obj->mdebug_all) == MAGIC;
}

static unsigned section_class(const char *name)
{
    size_t i;
    for (i = 0; i < ARRAY_SIZE(classes); i++)
        if (!strcmp(classes[i].name, name))
            return classes[i].sc;
    return SC_ABS;
}

/* Whether S is one of those whose addresses count for what is being made. */
static int is_part(const struct insec *s)
{
    return !opt.overlays || (s->slot && s->slot->out->part == into->part);
}

/* Whether the value of a symbol is an address in the section of its
   storage class. */
static int is_address(unsigned st, uint32_t index)
{
    switch (st) {
    case ST_NIL:
        return !IS_STAB(index);
    case ST_GLOBAL: case ST_STATIC: case ST_LABEL: case ST_PROC: case ST_STATIC_PROC:
    case ST_UNNAMED:
        return 1;
    default:
        return 0;
    }
}

/* The storage class of the input section S. */
static unsigned input_class(const struct insec *s)
{
    if (s->flags & SHF_EXECINSTR)
        return SC_TEXT;
    if (!(s->flags & SHF_WRITE))
        return SC_RDATA;
    if (s->flags & SHF_MIPS_GPREL)
        return s->type == SHT_NOBITS ? SC_SBSS : SC_SDATA;
    return s->type == SHT_NOBITS ? SC_BSS : SC_DATA;
}

/* Whether there is a storage class for the section S, which neither one that is not
   in memory has nor one of mixed or unknown uses. */
static int has_class(const struct insec *s)
{
    uint32_t flags = get_le32(s->obj->headers + s->index * SHDR_SIZE + 8);
    if (s->type == SHT_PROGBITS && (flags == SHF_ALLOC || flags == (SHF_ALLOC | SHF_EXECINSTR)))
        return 1;
    return (s->type == SHT_PROGBITS || s->type == SHT_NOBITS) &&
           (flags & ~(uint32_t)SHF_MIPS_GPREL) == (SHF_ALLOC | SHF_WRITE);
}

/* The section of storage class SC in OBJ.  If there are several, that of the
   symbol NAME, which may be followed by a colon and a type, or NULL.  Without a NAME it
   is an error then. */
static const struct insec *find_section(const struct object *obj, unsigned sc, const char *name)
{
    const struct insec *found = NULL;
    size_t len = name ? strcspn(name, ":") : 0;
    unsigned i;
    int n = 0;
    for (i = 1; i < obj->nsecs; i++)
        if (obj->secs[i] && has_class(obj->secs[i]) && input_class(obj->secs[i]) == sc) {
            found = obj->secs[i];
            n++;
        }
    if (n < 2)
        return found;
    if (!name)
        internal_error("A procedure has no symbol");
    for (i = 1; i < obj->nsyms; i++) {
        const unsigned char *p = (obj->given_symtab ? obj->given_symtab : obj->symtab) +
                                 i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14);
        const char *s = object_string(obj, get_le32(p));
        if (shndx < obj->nsecs && obj->secs[shndx] &&
            input_class(obj->secs[shndx]) == sc && !strncmp(s, name, len) && !s[len])
            return obj->secs[shndx];
    }
    return NULL;
}

/* The one with the lower address of the first two sections of code in OBJ, or NULL. */
static const struct insec *first_text(const struct object *obj)
{
    const struct insec *found = NULL;
    unsigned i;
    for (i = 0; i < obj->nsecs; i++) {
        const struct insec *s = obj->secs[i];
        if (!s || !has_class(s) || input_class(s) != SC_TEXT)
            continue;
        if (found)
            return s->addr < found->addr ? s : found;
        found = s;
    }
    return found;
}

/* The storage class of the function NAME that is said to be data. */
static unsigned moved_class(const char *name)
{
    if (opt.warn_stabs)
        warning(0, "Symbol %s was changed from scData to scText", name);
    return SC_TEXT;
}

/* Tell that OBJ has no symbol NAME, if there is one, but for those that name the compiler. */
static void warn_of_name(const struct object *obj, const char *name)
{
    if (opt.warn_stabs && name && strcmp(name, "gcc2_compiled.") && strcmp(name, "__gnu_compiled_c") &&
        strcmp(name, "__gnu_compiled_cplusplus"))
        warning(14, "Did not find %s in Elf sym table in file %s.", name, obj->name);
}

/* Whether OBJ has several sections of storage class SC. */
static int has_several(const struct object *obj, unsigned sc)
{
    unsigned i;
    int n = 0;
    for (i = 1; i < obj->nsecs; i++)
        n += obj->secs[i] && has_class(obj->secs[i]) && input_class(obj->secs[i]) == sc;
    return n > 1;
}

/* The section that the value of a symbol of type ST, storage class *SC and INDEX counts
   from, or NULL.  LAST is that of the last symbol that has one. */
static const struct insec *symbol_section(struct object *obj, unsigned st, unsigned *sc,
                                          uint32_t index, const char *name,
                                          const struct insec *last)
{
    const struct insec *s = NULL;
    if (!is_address(st, index))
        return NULL;
    if (index == STAB + N_SO || index == STAB + N_SOL) {
        if (*sc != SC_TEXT && !has_several(obj, *sc))
            s = find_section(obj, *sc, name);
        return s ? s : first_text(obj);
    }
    if (index == STAB + N_FUN && *sc == SC_DATA)
        *sc = moved_class(name);
    /* One without a storage class is taken for code, but only looked for if there is a
       choice. */
    if (*sc != SC_NIL || has_several(obj, SC_TEXT))
        s = find_section(obj, *sc == SC_NIL ? SC_TEXT : *sc, name);
    if (s || (*sc != SC_NIL && !has_several(obj, *sc)))
        return s;
    /* Only a label may have a name of the compiler's. */
    if (*name != '$') {
        warn_of_name(obj, name);
        return *sc == SC_TEXT || *sc == SC_NIL ? first_text(obj) : NULL;
    }
    if (st == ST_LABEL)
        return last;
    if (opt.warn_stabs)
        warning_at(object_place(obj, NULL, 0), 0,
                   "Storage class for symbol %s was not scLabel. Removing from debug data.", name);
    return NULL;
}

#define CORRUPT "Debug information is currupt"
#define NO_CLASS "Storage class not found\n"

void mdebug_place(struct object *obj, const struct insec *sec, uint32_t offset,
                 struct place *at)
{
    uint32_t nfiles, n, i, k;
    unsigned char f_room[MAX_ENTRY], p_room[MAX_ENTRY];
    struct view v;
    const unsigned char *f;
    const struct place before = msg_place;
    if (!obj->mdebug_index || !obj->mdebug_named)
        return;
    msg_place = *at;
    mdebug_read(obj);
    msg_place = before;
    if (is_too_large(obj))
        return;
    if (!has_magic(obj)) {
        error_at(*at, 0, "Could not read debug information as magic number is incorrect\n");
        return;
    }
    v = view_of(obj);
    nfiles = count_files(&v);
    if (!nfiles)
        return;
    f = entry(&v, &fdr_table, 0, f_room);
    at->file = string_at(&v, get_le32(f + FDR_ISS_BASE) + get_le32(f + FDR_RSS));
    at->line = 1;
    if (sec && !has_class(sec))
        warning_at(*at, 2004, NO_CLASS);
    if (!sec || !has_class(sec))
        return;
    /* Of each file as many symbols are looked at as the first one has. */
    n = get_le32(f + FDR_CSYM);
    if (!n)
        return;
    /* The last one that is not behind it, whatever section it is in. */
    for (i = first_entry(&v, &fdr_table, 0); i < nfiles; i++) {
        uint32_t base;
        if (is_outside(&v, &fdr_table, i))
            break;
        f = entry(&v, &fdr_table, i, f_room);
        base = get_le32(f + FDR_ISYM_BASE);
        for (k = first_entry(&v, &sym_table, base) - base; k < n; k++) {
            const unsigned char *p = entry(&v, &sym_table, base + k, p_room);
            uint32_t bits = get_le32(p + 8), index = bits >> 12;
            if (is_outside(&v, &sym_table, base + k))
                break;
            if ((bits & 0x7ff) == (ST_LABEL | input_class(sec) << 6) && index != INDEX_NIL &&
                !IS_STAB(index) && get_le32(p + 4) <= offset) {
                at->line = (int)index;
                at->file = string_at(&v, get_le32(f + FDR_ISS_BASE) + get_le32(f + FDR_RSS));
            }
        }
    }
}

/* The address of the place OFFSET of S, which is for code if CODE.  One of code that is
   left out or -1 is at -1, as is what is in another part. */
static uint32_t place_value(const struct insec *s, uint32_t offset, int code)
{
    uint32_t moved = code ? unused_moved(s->obj, offset) : offset;
    if (!is_part(s) ||
        (code && (moved == 0xffffffff || unused_is_cut(s->obj, offset))))
        return 0xffffffff;
    return s->addr + moved;
}

/* The information being merged.  It is changed on the way, which shows where tables
   overlap. */
static struct view input;
static unsigned char *input_bytes;

static void change(const struct table *t, uint32_t i, unsigned field, uint32_t value)
{
    uint32_t at = entry_at(&input, t, i) + field;
    int k;
    for (k = 0; k < 4; k++, at++, value >>= 8)
        if (at < input.size)
            input_bytes[at] = (unsigned char)value;
}

/* The size in bytes of N entries of the table T, which has 32 bits and a sign. */
static uint32_t part_size(const struct table *t, uint32_t n)
{
    uint32_t size = n * t->size;
    if (size > WRAPPED_PART)
        return 0;
    if (size > MAX_PART)
        fatal(0, CORRUPT);
    return size;
}

/* Append the SIZE bytes of the input from the entry FIRST of the table T on to B. */
static size_t add_part(struct buf *b, const struct table *t, uint32_t first, uint32_t size)
{
    uint32_t at = entry_at(&input, t, first), before = 0, there;
    size_t to = buf_put(b, NULL, size);
    if (at >= input.size) {
        before = 0 - at;
        at = 0;
    }
    if (before >= size)
        return to;
    there = input.size - at;
    if (there > size - before)
        there = size - before;
    memcpy(b->p + to + before, input.p + at, there);
    return to;
}

/* Add the local symbols of the file descriptor F of OBJ. */
static void add_syms(struct object *obj, const unsigned char *f, uint32_t text)
{
    uint32_t size = part_size(&sym_table, get_le32(f + FDR_CSYM));
    uint32_t first = get_le32(f + FDR_ISYM_BASE), iss_base = get_le32(f + FDR_ISS_BASE), i;
    const struct insec *last = NULL, *text_sec = NULL;
    for (i = first; size; i++, size -= size < sym_table.size ? size : sym_table.size) {
        unsigned char room[MAX_ENTRY];
        const unsigned char *p = entry(&input, &sym_table, i, room);
        uint32_t iss = get_le32(p), value = get_le32(p + 4), bits = get_le32(p + 8);
        uint32_t index = bits >> 12;
        unsigned st = bits & 63, sc = bits >> 6 & 31;
        const char *name = string_at(&input, iss_base + iss);
        const struct insec *s;
        if (iss > get_le32(input.header + ss_table.count))
            fatal(0, CORRUPT);
        s = symbol_section(obj, st, &sc, index, name, last);
        if (s)
            last = s;
        if (index == STAB + N_FUN && st != ST_NIL)
            text_sec = s;
        if (st == ST_NIL && text_sec && (index == STAB + N_LBRAC || index == STAB + N_RBRAC))
            value = unused_moved(text_sec->obj, value) + text_sec->addr - text;
        /* The place of a file name in code stays, even at the start of what is gone, and
           that of something of no or another storage class is not moved at all. */
        if (s && sc == SC_TEXT && (index == STAB + N_SO || index == STAB + N_SOL))
            value = s->addr + unused_moved(s->obj, value);
        else if (s)
            value = (sc == SC_TEXT) != ((s->flags & SHF_EXECINSTR) != 0) ? s->addr + value :
                                                            place_value(s, value, sc == SC_TEXT);
        iss = strings_put(&into->ss, name);
        bits = (bits & ~(uint32_t)0x7c0) | sc << 6;
        change(&sym_table, i, 0, iss);
        change(&sym_table, i, 4, value);
        change(&sym_table, i, 8, bits);
        buf_put32(&into->syms, iss);
        buf_put32(&into->syms, value);
        buf_put32(&into->syms, bits);
    }
}

/* The number of the first procedure of the file descriptor F and how many it has, of which
   4 bits each are among its flags. */
static uint32_t first_procedure(const unsigned char *f)
{
    return get_le16(f + FDR_IPD_FIRST) | (get_le32(f + FDR_BITS) >> 11 & 15) << 16;
}

static uint32_t count_procedures(const unsigned char *f)
{
    return get_le16(f + FDR_CPD) | (get_le32(f + FDR_BITS) >> 15 & 15) << 16;
}

/* The name of the procedure descriptor at P of the file descriptor F, whose symbols have
   been added, or NULL if what is where its symbol should be does not name one. */
static const char *procedure_name(const unsigned char *f, const unsigned char *p)
{
    unsigned char room[MAX_ENTRY];
    uint32_t iss = get_le32(entry(&input, &sym_table, get_le32(f + FDR_ISYM_BASE) + get_le32(p + 4),
                                  room));
    return iss >= into->ss.buf.len ? NULL : string(into->ss.buf.p, (uint32_t)into->ss.buf.len, iss);
}

/* Add the procedures of the file descriptor F of OBJ, whose addresses count from the
   section TEXT, if there is one. */
static void add_procs(const struct object *obj, const unsigned char *f, const struct insec *text)
{
    uint32_t i = first_procedure(f);
    size_t at = add_part(&into->pdrs, &pdr_table, i, part_size(&pdr_table, count_procedures(f)));
    for (; text && at < into->pdrs.len; at += pdr_table.size, i++) {
        unsigned char *p = into->pdrs.p + at;
        const char *name = procedure_name(f, p);
        const struct insec *s = find_section(obj, SC_TEXT, name);
        if (!s) {
            warn_of_name(obj, name);
            s = text;
        }
        if (s) {
            put_le32(p, s->addr - text->addr +
                     (!is_part(s) || unused_is_cut(s->obj, get_le32(p)) ?
                          0xffffffff : unused_moved(s->obj, get_le32(p))));
            change(&pdr_table, i, 0, get_le32(p));
        }
    }
}

/* Change a field of the file descriptor R, which is the entry K of the input. */
static void change_file(unsigned char *r, uint32_t k, unsigned field, uint32_t value)
{
    put_le32(r + field, value);
    change(&fdr_table, k, field, value);
}

/* Take over what the entry K of the input has other than the file descriptor R since symbols
   or procedures that lie over it have been changed.  F is what R was at first. */
static void take_changes(unsigned char *f, unsigned char *r, uint32_t k)
{
    uint32_t at = entry_at(&input, &fdr_table, k), i;
    for (i = 0; i < fdr_table.size; i++, at++)
        if (at < input.size && input.p[at] != r[i])
            f[i] = r[i] = input.p[at];
}

/* Add the file descriptor K of OBJ.  What has no part of a table keeps its place. */
static void add_file(struct object *obj, uint32_t k)
{
    unsigned char f[MAX_ENTRY], r[MAX_ENTRY];
    const struct insec *text = first_text(obj);
    uint32_t addr = text ? text->addr : 0, cb_line, copt, npdrs = count(&into->pdrs, &pdr_table);
    memcpy(f, entry(&input, &fdr_table, k, f), fdr_table.size);
    memcpy(r, f, sizeof r);
    change_file(r, k, FDR_ADR, get_le32(f + FDR_ADR) + addr);
    change_file(r, k, FDR_RSS, strings_put(&into->ss, string_at(&input, get_le32(f + FDR_ISS_BASE) +
                                                                  get_le32(f + FDR_RSS))));
    change_file(r, k, FDR_ISS_BASE, 0);
    if (get_le32(f + FDR_CSYM))
        change_file(r, k, FDR_ISYM_BASE, count(&into->syms, &sym_table));
    add_syms(obj, f, addr);
    take_changes(f, r, k);
    cb_line = get_le32(f + FDR_CB_LINE);
    copt = get_le32(f + FDR_COPT);
    if (get_le32(f + FDR_CLINE))
        change_file(r, k, FDR_ILINE_BASE, into->nlines);
    into->nlines += get_le32(f + FDR_CLINE);
    if (copt)
        change_file(r, k, FDR_IOPT_BASE, count(&into->opts, &opt_table));
    add_part(&into->opts, &opt_table, get_le32(f + FDR_IOPT_BASE), part_size(&opt_table, copt));
    change_file(r, k, FDR_IPD_FIRST, (get_le32(f + FDR_IPD_FIRST) & 0xffff0000) | (npdrs & 0xffff));
    change_file(r, k, FDR_BITS, (get_le32(f + FDR_BITS) & ~(uint32_t)0x7800) |
                                (npdrs >> 16 & 15) << 11);
    add_procs(obj, f, text);
    take_changes(f, r, k);
    if (get_le32(f + FDR_CAUX))
        change_file(r, k, FDR_IAUX_BASE, count(&into->auxs, &aux_table));
    add_part(&into->auxs, &aux_table, get_le32(f + FDR_IAUX_BASE),
             part_size(&aux_table, get_le32(f + FDR_CAUX)));
    change_file(r, k, FDR_RFD_BASE, count(&into->rfds, &rfd_table));
    add_part(&into->rfds, &rfd_table, get_le32(f + FDR_RFD_BASE),
             part_size(&rfd_table, get_le32(f + FDR_CRFD)));
    buf_put32(&into->rfds, count(&into->rfds, &rfd_table));
    change_file(r, k, FDR_CRFD, get_le32(f + FDR_CRFD) + 1);
    if (cb_line)
        change_file(r, k, FDR_CB_LINE_OFFSET, (uint32_t)into->lines.len);
    add_part(&into->lines, &line_table, get_le32(f + FDR_CB_LINE_OFFSET),
             part_size(&line_table, cb_line));
    put_le32(r + FDR_CB_SS, (uint32_t)into->ss.buf.len);
    buf_put(&into->fdrs, r, sizeof r);
}

/* The first section of OBJ that has the name of the storage class SC, or NULL. */
static struct insec *section_of_class(const struct object *obj, unsigned sc)
{
    unsigned i;
    for (i = 0; i < obj->nsecs && sc != SC_ABS; i++)
        if (obj->secs[i] && section_class(obj->secs[i]->name) == sc)
            return obj->secs[i];
    return NULL;
}

/* Find the procedure that ends first among the symbols of the file descriptor F of V, which
   is that of OBJ, from ISYM on and before END, which have signs.  The end is that of the
   storage class of the procedure begun last, which counts only if there is a section of
   that class. */
static int find_procedure(const struct object *obj, const struct view *v,
                          const unsigned char *f, uint32_t isym, uint32_t end,
                          struct procedure *p)
{
    uint32_t base = get_le32(f + FDR_ISYM_BASE), i;
    unsigned last = SC_NIL;
    struct insec *sec;
    p->name = NULL;
    for (i = first_entry(v, &sym_table, base + isym) - base; i - isym < end - isym; i++) {
        unsigned char room[MAX_ENTRY];
        const unsigned char *s = entry(v, &sym_table, base + i, room);
        uint32_t bits = get_le32(s + 8);
        unsigned st = bits & 63, sc = bits >> 6 & 31;
        if (is_outside(v, &sym_table, base + i))
            break;
        if (st == ST_PROC || st == ST_STATIC_PROC) {
            last = sc;
            sec = section_of_class(obj, sc);
            if (!sec && sc != SC_NIL)
                continue;
            p->sec = sec;
            p->name = string_at(v, get_le32(f + FDR_ISS_BASE) + get_le32(s));
            p->start = get_le32(s + 4);
        } else if (st == ST_END && sc == last) {
            p->size = get_le32(s + 4);
            return p->name != NULL;
        }
    }
    return 0;
}

size_t mdebug_procedures(struct object *obj, struct procedure **all)
{
    size_t n = 0;
    uint32_t k, i;
    struct view v;
    *all = NULL;
    if (!obj->mdebug_index)
        return 0;
    mdebug_read(obj);
    if (get_le16(obj->mdebug_all) != MAGIC || get_le16(obj->mdebug_all + 2) != ASSEMBLER_STAMP)
        return 0;
    v = view_of(obj);
    for (k = 0; k < count_files(&v) && !is_outside(&v, &fdr_table, k); k++) {
        unsigned char f_room[MAX_ENTRY], room[MAX_ENTRY];
        const unsigned char *f = entry(&v, &fdr_table, k, f_room);
        uint32_t first = first_procedure(f), many = count_procedures(f);
        for (i = 0; i < many; i++) {
            /* The symbols of each reach up to those of the next one. */
            uint32_t isym = get_le32(entry(&v, &pdr_table, first + i, room) + 4);
            uint32_t end = i + 1 < many ? get_le32(entry(&v, &pdr_table, first + i + 1, room) + 4) :
                                          get_le32(f + FDR_CSYM);
            struct procedure p;
            if ((int32_t)isym >= (int32_t)end || !find_procedure(obj, &v, f, isym, end, &p))
                continue;
            *all = grow(*all, n, sizeof **all);
            (*all)[n++] = p;
        }
    }
    return n;
}

static void add_external(const char *name, uint32_t value, unsigned st, unsigned sc,
                         uint32_t index, uint32_t ifd)
{
    buf_put16(&into->exts, 0);
    buf_put16(&into->exts, ifd);
    buf_put32(&into->exts, strings_put(&into->ssext, name));
    buf_put32(&into->exts, value);
    buf_put32(&into->exts, st | sc << 6 | index << 12);
}

/* The output sections, also those there are not. */
static void add_sections(void)
{
    uint32_t addr = 0;
    size_t i;
    for (i = 0; i < 8; i++) {
        const struct item *it;
        for (it = items; it; it = it->next)
            if (it->out && it->out->index && !strcmp(it->out->name, classes[i].name)) {
                addr = it->out->addr;
                break;
            }
        add_external(classes[i].name, addr, ST_SECTION, classes[i].sc, INDEX_NIL, 0xffff);
    }
}

/* Whether OBJ has something in the part being made. */
static int has_part(const struct object *obj)
{
    unsigned i;
    for (i = 0; opt.overlays && i < obj->nsecs; i++)
        if (obj->secs[i] && obj->secs[i]->slot && is_part(obj->secs[i]))
            return 1;
    return !opt.overlays;
}

/* The byte at OFFSET of the external strings of OBJ.  What there is not of them is as in the
   objects before. */
static char external_byte(const struct object *obj, uint32_t offset)
{
    size_t i;
    for (i = obj->number; i-- > 0;)
        if (offset < objects[i]->external_names_size)
            return (char)objects[i]->external_names[offset];
    return 0;
}

/* The external string of OBJ at OFFSET, up to the next call. */
static const char *external_name(const struct object *obj, uint32_t offset)
{
    static struct buf name;
    const uint32_t n = obj->external_names_size;
    char c;
    if (offset < n && memchr(obj->external_names + offset, 0, n - offset))
        return (const char *)obj->external_names + offset;
    name.len = 0;
    do {
        c = external_byte(obj, offset++);
        buf_put(&name, &c, 1);
    } while (c);
    return (const char *)name.p;
}

/* The external symbol NAME of OBJ, or -1.  They are mostly in the order of its symbols, so
   the one behind that found LAST is looked at first. */
static uint32_t find_external(const struct object *obj, const char *name, uint32_t last)
{
    uint32_t i;
    for (i = 0; i <= obj->nexternals; i++) {
        uint32_t k = i ? i - 1 : last + 1;
        if (k < obj->nexternals &&
            !strcmp(external_name(obj, get_le32(obj->externals + k * ext_table.size + 4)), name))
            return k;
    }
    return (uint32_t)-1;
}

/* Take what the external symbols of OBJ tell about those it defines. */
static void read_externals(struct object *obj)
{
    uint32_t last = 0;
    unsigned i;
    for (i = 0; i < obj->nsyms; i++) {
        struct symbol *y = obj->globals[i];
        const unsigned char *p;
        uint32_t k;
        if (!y)
            continue;
        k = find_external(obj, y->name, last);
        if (k == (uint32_t)-1)
            continue;
        last = k;
        if (y->obj != obj || y->script || y->kind == SYM_UNDEFINED)
            continue;
        p = obj->externals + k * ext_table.size;
        y->debug_index = get_le32(p + 12) >> 12;
        y->debug_file = get_le16(p + 2);
    }
}

/* Whether Y is in a section of another part. */
static int is_elsewhere(const struct symbol *y)
{
    return (y->kind == SYM_SECTION || y->kind == SYM_OUTSEC) && !is_part(y->sec);
}

static void add_symbol(const struct symbol *y)
{
    /* What is in another part is as undefined, but its size is told. */
    const int is_other = is_elsewhere(y);
    const struct outsec *o = y->kind == SYM_SECTION || y->kind == SYM_OUTSEC ?
                             y->sec->slot->out : NULL;
    uint32_t file = y->debug_file;
    unsigned sc = y->kind == SYM_UNDEFINED || is_other ? SC_UNDEFINED :
                  y->kind == SYM_COMMON ? (y->small ? SC_SCOMMON : SC_COMMON) :
                  o ? section_class(o->name) : SC_ABS;
    if (file != 0xffff)
        file += into->first[y->obj->number - 1];
    add_external(y->name, y->kind == SYM_COMMON || is_other ? y->size : sym_address(y),
                 y->type == STT_FUNC ? ST_PROC : ST_GLOBAL, sc, y->debug_index, file);
}

static int compare_undefined(const void *a, const void *b)
{
    const struct symbol *x = *(struct symbol *const *)a, *y = *(struct symbol *const *)b;
    return (x->wanted < y->wanted) - (x->wanted > y->wanted);
}

/* What marks the symbols that have been added to the part being made. */
static unsigned pass;

/* The undefined symbols that OBJ is the first to refer to, the last one in the
   list first. */
static void add_undefined(const struct object *obj)
{
    struct symbol **all = NULL;
    size_t n = 0, i;
    unsigned k;
    for (k = 0; k < obj->nsyms; k++) {
        struct symbol *y = obj->globals[k];
        if (y && y->kind == SYM_UNDEFINED && y->obj == obj && !y->script &&
            !y->required && y->debug_done != pass) {
            y->debug_done = pass;
            all = grow(all, n, sizeof *all);
            all[n++] = y;
        }
    }
    if (n)
        qsort(all, n, sizeof *all, compare_undefined);
    for (i = 0; i < n; i++)
        add_symbol(all[i]);
    free(all);
}

static int compare_entered(const void *a, const void *b)
{
    const struct symbol *x = *(struct symbol *const *)a, *y = *(struct symbol *const *)b;
    return (x->entered < y->entered) - (x->entered > y->entered);
}

/* Whether the entry K of the symbols of OBJ defines a global one. */
static int is_definition(const struct object *obj, unsigned k)
{
    const unsigned char *p = obj->symtab + k * SYM_SIZE;
    return get_le16(p + 14) != SHN_UNDEF && p[12] >> 4 <= STB_WEAK;
}

/* The global symbols: those of the script, and then those of each object, the last
   one first, after the undefined ones of a relocatable output. */
static void add_symbols(void)
{
    struct symbol *y, **own = NULL;
    size_t i, n = 0;
    pass++;
    for (y = symbols; y; y = y->next) {
        if (y->script ? y->kind != SYM_UNDEFINED :
                        opt.overlays && y->required && y->kind == SYM_UNDEFINED) {
            y->debug_done = pass;
            own = grow(own, n, sizeof *own);
            own[n++] = y;
        }
    }
    if (n)
        qsort(own, n, sizeof *own, compare_entered);
    for (i = 0; i < n; i++)
        add_symbol(own[i]);
    free(own);
    for (i = 0; i < nobjects; i++) {
        const struct object *obj = objects[i];
        unsigned k;
        if ((obj->member && (opt.strip_debug_lib || opt.strip_all_lib)) || !has_part(obj))
            continue;
        if (opt.relocatable || opt.overlays)
            add_undefined(obj);
        for (k = obj->nsyms; k-- > 0;) {
            y = obj->globals[k];
            if (y && y->obj == obj && y->entry == k && y->kind != SYM_UNDEFINED &&
                !y->script && y->debug_done != pass && is_definition(obj, k) &&
                (sym_kept(y) || (is_elsewhere(y) && !sym_gone(y)))) {
                y->debug_done = pass;
                add_symbol(y);
            }
        }
    }
}

void mdebug_read_externals(struct object *obj)
{
    const unsigned char *h = obj->mdebug;
    uint32_t n, offset;
    if (!has_stamp(h))
        return;
    obj->external_names = object_read(obj, get_le32(h + ssext_table.offset),
                                      get_le32(h + ssext_table.count));
    obj->external_names_size = (uint32_t)object_there;
    n = get_le32(h + ext_table.count) * ext_table.size;
    obj->externals = object_read(obj, get_le32(h + ext_table.offset), n);
    offset = (uint32_t)obj->start + get_le32(h + ext_table.offset);
    /* Of the size of so many not all is left in 32 bits, but they are looked at. */
    if (get_le32(h + ext_table.count) > n / ext_table.size && offset < obj->file->size) {
        n = (uint32_t)(obj->file->size - offset);
        obj->externals = obj->file->data + offset;
    }
    /* None that is not in the file has a name. */
    obj->nexternals = (uint32_t)(n < obj->file->size ? n : obj->file->size) / ext_table.size;
}

/* Append B to OUT, and enter it as the table T with N entries in the
   header. */
static void add_table(struct buf *out, uint32_t base, const struct table *t, const struct buf *b)
{
    uint32_t offset = b->len ? base + (uint32_t)out->len : 0;
    buf_put(out, b->p, b->len);
    put_le32(out->p + t->count, count(b, t));
    put_le32(out->p + t->offset, offset);
}

/* Whether the information of OBJ is in the output.
   That of one without sections is not, though it makes for an empty one.
 */
static int is_merged(const struct object *obj)
{
    unsigned i;
    for (i = 0; i < obj->nsecs && !obj->secs[i]; i++)
        ;
    return i < obj->nsecs && obj->mdebug;
}

int mdebug_any(void)
{
    size_t i;
    for (i = 0; i < nobjects; i++)
        if (objects[i]->mdebug)
            return 1;
    return 0;
}

/* Take a copy of the information of OBJ. */
static void take_input(const struct object *obj)
{
    input = view_of(obj);
    input_bytes = memcpy(xrealloc(input_bytes, (size_t)input.size + 1), input.p, input.size);
    input.p = input_bytes;
}

/* Tell which sections of OBJ have none, but for stabs that are merged and the mark of
   the calling convention. */
static void warn_of_classes(struct object *obj)
{
    unsigned i;
    for (i = 1; i < obj->nsecs; i++)
        if (obj->secs[i] && obj->secs[i]->slot && !has_class(obj->secs[i]) &&
            strcmp(obj->secs[i]->slot->out->name, ".mdebug.eabi64")) {
            warning(2004, NO_CLASS);
            warning_at(object_place(obj, NULL, 0), 2000,
                       "Failed to find storage class for section %s in file %s",
                       obj->secs[i]->slot->out->name, obj->name);
        }
}

static void begin(void)
{
    struct symbol *y;
    size_t k;
    nmerged = (size_t)layout_part + 1;
    merged = xcalloc(nmerged, sizeof *merged);
    for (k = 0; k < nmerged; k++) {
        merged[k].part = (unsigned)k;
        merged[k].first = xcalloc(nobjects, sizeof *merged[k].first);
        strings_put(&merged[k].ss, "");
        strings_put(&merged[k].ssext, "");
    }
    for (y = symbols; y; y = y->next) {
        y->debug_index = INDEX_NIL;
        y->debug_file = 0xffff;
    }
}

void mdebug_merge(struct object *obj)
{
    uint32_t k, n;
    size_t i;
    if (!merged)
        begin();
    if (is_merged(obj)) {
        warn_of_classes(obj);
        if (is_too_large(obj))
            fatal(0, "The debugging information of %s does not fit in memory", obj->name);
        mdebug_read(obj);
        for (i = 0; i < nmerged; i++) {
            into = &merged[i];
            into->first[obj->number - 1] = count(&into->fdrs, &fdr_table);
            if (!has_stamp(obj->mdebug_all) || !has_part(obj))
                continue;
            take_input(obj);
            n = count_files(&input);
            if (n > MAX_PART / fdr_table.size)
                fatal(0, CORRUPT);
            for (k = 0; k < n; k++)
                add_file(obj, k);
        }
    }
    if (obj->externals)
        read_externals(obj);
}

size_t mdebug_count(void)
{
    return nmerged;
}

/* The last one comes first, and that of no overlay last. */
static struct merged *merged_at(size_t i)
{
    return &merged[nmerged - 1 - i];
}

const char *mdebug_name(size_t i)
{
    const unsigned part = merged_at(i)->part;
    const struct item *it;
    /* That of the overlay is the first of its part but for those not from the script. */
    for (it = items; part && it; it = it->next)
        if (it->out && it->out->part == part && !it->out->orphan)
            return xasprintf(".mdebug.%u.%08x", part, it->out->addr);
    return ".mdebug";
}

void mdebug_finish(size_t i, struct buf *out, uint32_t offset)
{
    into = merged_at(i);
    add_sections();
    add_symbols();
    buf_put(out, NULL, MDEBUG_HEADER_SIZE);
    put_le16(out->p, MAGIC);
    buf_align(&into->lines, 4);
    add_table(out, offset, &line_table, &into->lines);
    put_le32(out->p + 4, into->lines.len ? into->nlines : 0);
    add_table(out, offset, &pdr_table, &into->pdrs);
    add_table(out, offset, &sym_table, &into->syms);
    add_table(out, offset, &opt_table, &into->opts);
    add_table(out, offset, &aux_table, &into->auxs);
    add_table(out, offset, &ss_table, &into->ss.buf);
    add_table(out, offset, &ssext_table, &into->ssext.buf);
    add_table(out, offset, &fdr_table, &into->fdrs);
    add_table(out, offset, &rfd_table, &into->rfds);
    add_table(out, offset, &ext_table, &into->exts);
}
