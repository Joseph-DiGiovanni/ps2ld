/* Leaving out what nothing refers to.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "mdebug.h"
#include "msg.h"
#include "object.h"
#include "stabs.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

/* Where the report goes. */
#define REPORT "statcov.txt"

/* A function. */
struct func {
    struct object *obj;
    struct insec *sec;
    const char *name;
    unsigned index;             /* of its symbol */
    uint32_t start, size;
    uint32_t length;            /* that up to the next one, */
    uint32_t cut;               /* and how much of it goes */
    int used;
    int in_doubt;               /* all of its section is kept */
};

static struct func *funcs;
static size_t nfuncs;

/* The sections that functions may be in: those of the objects, and of commons for
   -strip-unused-data. */
static struct insec **sections;
static size_t nsections;

static void add_func(struct object *obj, struct insec *sec, const char *name, unsigned index,
                     uint32_t start, uint32_t size)
{
    struct func *f;
    funcs = grow(funcs, nfuncs, sizeof *funcs);
    f = &funcs[nfuncs++];
    memset(f, 0, sizeof *f);
    f->obj = obj;
    f->sec = sec;
    f->name = name;
    f->index = object_table_symbol(obj, index);
    f->start = start;
    f->size = size;
}

static int is_wanted(void)
{
    return opt.strip_unused || opt.report_unused;
}

/* Those of an object for no machine do not count. */
void unused_add(struct object *obj)
{
    unsigned i;
    for (i = 0; is_wanted() && obj->has_machine && i < obj->nsyms; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14), type = p[12] & 15;
        uint32_t start = get_le32(p + 4), size = get_le32(p + 8);
        if ((type == STT_FUNC || (opt.strip_data && type < STT_FUNC)) && shndx < obj->nsecs &&
            obj->secs[shndx] && size && object_symbol_counts(obj, i))
            add_func(obj, obj->secs[shndx], object_string(obj, get_le32(p)), i, start, size);
    }
}

static void add_section(struct insec *s)
{
    sections = grow(sections, nsections, sizeof *sections);
    sections[nsections++] = s;
}

static void find_sections(void)
{
    size_t i;
    unsigned k;
    for (i = 0; i < nobjects; i++)
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k])
                add_section(objects[i]->secs[k]);
    for (i = 0; opt.strip_data && i < layout_ncommons; i++) {
        const struct symbol *y = layout_commons[i];
        add_section(y->sec);
        if (y->size)
            add_func(y->obj, y->sec, y->name, (unsigned)-1, 0, y->size);
    }
}

static int compare_funcs(const void *a, const void *b)
{
    const struct func *x = *(struct func *const *)a, *y = *(struct func *const *)b;
    return x->start != y->start ? (x->start > y->start) - (x->start < y->start) :
           (x > y) - (x < y);
}

/* Give each section the list of its functions by where they start. */
static void sort_funcs(void)
{
    size_t i;
    for (i = 0; i < nfuncs; i++) {
        struct insec *s = funcs[i].sec;
        s->funcs = grow(s->funcs, s->nfuncs, sizeof *s->funcs);
        s->funcs[s->nfuncs++] = &funcs[i];
    }
    for (i = 0; i < nsections; i++)
        if (sections[i]->nfuncs)
            qsort(sections[i]->funcs, sections[i]->nfuncs, sizeof *sections[i]->funcs,
                  compare_funcs);
}

/* Find out how much of the function I of S goes, which leaves the alignment of
   what follows alone and may be less than 0.  The next function ends it. */
static void measure(const struct insec *s, size_t i)
{
    struct func *f = s->funcs[i];
    f->length = f->size;
    if (i + 1 < s->nfuncs && s->funcs[i + 1]->start < f->start + f->size)
        f->length = s->funcs[i + 1]->start - f->start;
    f->cut = f->length & (0 - s->align);
}

/* Whether the relocations of S count.  Those of stabs that are merged do not. */
static int counts(const struct insec *s)
{
    return s->slot != NULL;
}

/* A place that a relocation or a symbol refers to. */
struct target {
    struct insec *sec;          /* or NULL */
    uint32_t value, addend;
    int whole;                  /* it uses the function of the symbol */
};

/* The word at OFFSET of S.  What of it is not in S is 0. */
static uint32_t word(const struct insec *s, uint32_t offset)
{
    uint32_t w = 0, i;
    if (s->data && offset <= s->size && s->size - offset >= 4)
        return get_le32(s->data + offset);
    for (i = 0; s->data && i < 4; i++)
        if (offset + i < s->size)
            w |= (uint32_t)s->data[offset + i] << 8 * i;
    return w;
}

static uint32_t extend(uint32_t w)
{
    return (w & 0xffff) - ((w & 0x8000) << 1);
}

static int is_gprel(unsigned type)
{
    return type == R_MIPS_GPREL16 || type == R_MIPS_LITERAL;
}

/* What the relocation I of S, which refers to a function, adds to its symbol. */
static uint32_t addend(const struct insec *s, size_t i)
{
    const unsigned char *r = s->rel + i * REL_SIZE;
    uint32_t w = word(s, get_le32(r));
    switch (get_le32(r + 4) & 0xff) {
    case R_MIPS_32:
        return w;
    case R_MIPS_26:
        return (w & 0x3ffffff) << 2;
    case R_MIPS_GPREL16:
    case R_MIPS_LITERAL:
        return extend(w) + s->obj->gp;
    default:
        while ((get_le32(s->rel + ++i * REL_SIZE + 4) & 0xff) != R_MIPS_LO16)
            ;
        return (w << 16) + extend(word(s, get_le32(s->rel + i * REL_SIZE)));
    }
}

/* The global symbol of the relocation I of S, or NULL.  One of a type that is not in the
   list has that of its name if there was one before its object was read. */
static struct symbol *rel_symbol(const struct insec *s, size_t i)
{
    const struct object *obj = s->obj;
    const unsigned sym = get_le32(s->rel + i * REL_SIZE + 4) >> 8;
    const unsigned char *p = obj->symtab + (size_t)sym * SYM_SIZE;
    struct symbol *y;
    if (sym >= obj->nsyms || (p[12] & 15) < STT_SECTION || p[12] >> 4 == STB_LOCAL)
        return sym_of(obj, sym);
    y = sym_find(object_string(obj, get_le32(p)));
    return y && y->since < obj->number ? y : NULL;
}

static struct target target(const struct insec *s, size_t i)
{
    const struct object *obj = s->obj;
    unsigned sym = get_le32(s->rel + i * REL_SIZE + 4) >> 8;
    struct target t = {NULL, 0, 0, 0};
    const struct symbol *y = rel_symbol(s, i);
    if (y) {
        t.whole = 1;
        if (y->kind == SYM_SECTION)
            t.sec = y->sec;
        t.value = y->value;
    } else {
        const unsigned char *p = sym_entry(obj, sym);
        unsigned shndx = get_le16(p + 14);
        if (shndx < obj->nsecs && p[12] >> 4 == STB_LOCAL)
            t.sec = obj->secs[shndx];
        t.value = get_le32(p + 4);
    }
    t.addend = addend(s, i);
    return t;
}

/* The global symbols that what cannot be left out refers to, in order. */
static struct symbol **needed;
static size_t nneeded;

static void need(struct symbol *y)
{
    if (y->needed)
        return;
    y->needed = 1;
    needed = grow(needed, nneeded, sizeof *needed);
    needed[nneeded++] = y;
}

/* Whether the relocation I of S is a reference to a function: an address, a
   jump or a high half that has a low one.  Those from _gp are to data. */
static int refers(const struct insec *s, size_t i)
{
    unsigned type = get_le32(s->rel + i * REL_SIZE + 4) & 0xff;
    if (type == R_MIPS_HI16)
        for (; i < s->nrel && (get_le32(s->rel + i * REL_SIZE + 4) & 0xff) != R_MIPS_LO16; i++)
            ;
    return (type == R_MIPS_32 || type == R_MIPS_26 || type == R_MIPS_HI16 ||
            (opt.strip_data && is_gprel(type))) && i < s->nrel;
}

/* The functions of which it has to be seen yet what they refer to. */
static struct func **todo;
static size_t ntodo;

static void use(struct func *f)
{
    if (!f || f->used)
        return;
    f->used = 1;
    todo = grow(todo, ntodo, sizeof *todo);
    todo[ntodo++] = f;
}

/* Whether OFFSET is in what begins at START and has SIZE bytes. */
static int is_in(uint32_t offset, uint32_t start, uint32_t size)
{
    return offset >= start && offset < start + size;
}

/* The function of S that is the last to start at OFFSET or before, if it goes on there,
   or NULL. */
static struct func *func_at(const struct insec *s, uint32_t offset)
{
    size_t from = 0, to = s ? s->nfuncs : 0;
    while (from < to) {
        size_t mid = from + (to - from) / 2;
        if (s->funcs[mid]->start <= offset)
            from = mid + 1;
        else
            to = mid;
    }
    if (!from || !is_in(offset, s->funcs[from - 1]->start, s->funcs[from - 1]->size))
        return NULL;
    return s->funcs[from - 1];
}

/* The function before (BY is -1) or behind F (1), if it has a part of F, or NULL. */
static struct func *neighbour(const struct func *f, int by)
{
    const struct insec *s = f->sec;
    struct func *const *at = bsearch(&f, s->funcs, s->nfuncs, sizeof *s->funcs, compare_funcs);
    size_t i = (size_t)(at - s->funcs);
    struct func *g;
    if (by < 0 ? !i : i + 1 == s->nfuncs)
        return NULL;
    g = s->funcs[by < 0 ? i - 1 : i + 1];
    return by < 0 ? (f->start < g->start + g->size ? g : NULL) :
                    (g->start < f->start + f->size ? g : NULL);
}

/* Complain if the relocation I of S refers to a symbol that is neither in a
   section of the link nor known by its name.  One behind the end of the table is
   undefined. */
static void check(const struct insec *s, size_t i)
{
    const unsigned char *r = s->rel + i * REL_SIZE, *p;
    unsigned sym = get_le32(r + 4) >> 8, shndx;
    p = sym_entry(s->obj, sym);
    if (p[12] >> 4 != STB_LOCAL) {
        const struct symbol *y = sym < s->obj->nsyms ? s->obj->globals[sym] : NULL;
        if (!y)
            y = sym_find(object_string(s->obj, get_le32(p)));
        /* That of a section, or of a type that is not in the list, is known if
           something before it has made it one of the output. */
        if (y && ((p[12] & 15) < STT_SECTION || y->listed))
            return;
    }
    shndx = get_le16(p + 14);
    if ((p[12] >> 4 == STB_LOCAL && shndx < s->obj->nsecs && s->obj->secs[shndx]) ||
        !refers(s, i))
        return;
    if (p[12] == (STB_LOCAL << 4 | STT_SECTION) && shndx < s->obj->nsecs) {
        warning_at(object_place(s->obj, NULL, 0), 61,
                   "Could not make reference to section '%s' from section '%s'",
                   object_section_name(s->obj, shndx), s->name);
        return;
    }
    error_at(object_place(s->obj, NULL, 0),
             p[12] >> 4 == STB_LOCAL ? 46 : 47,
             "Could not make reference to %s symbol %s",
             p[12] >> 4 == STB_LOCAL ? "local" : "global", object_string(s->obj, get_le32(p)));
}

int unused_check(struct insec *s, int is_known)
{
    struct checked *t;
    size_t k, n;
    if (!is_wanted() || !counts(s) || !s->obj->has_machine)
        return 0;
    n = object_count_relocs(s);
    s->data = object_names(s);
    if (!s->data)
        s->data = object_contents(s);
    /* What is too large for the memory refers to nothing. */
    if (s->size >= TOO_LARGE)
        return 0;
    s->checked = grow(s->checked, s->nchecked, sizeof *s->checked);
    t = &s->checked[s->nchecked++];
    t->index = s->rel_index;
    t->rel = s->rel;
    t->nrel = n;
    t->symtab = s->obj->symtab;
    t->strtab = s->obj->strtab;
    t->strsize = s->obj->strsize;
    n = s->nrel;
    s->nrel = t->nrel;
    for (k = 0; k < t->nrel; k++) {
        /* What one refers to is known to those behind it. */
        if (is_known)
            sym_add_references(s->obj, t->rel + k * REL_SIZE, 1);
        check(s, k);
    }
    s->nrel = n;
    return 1;
}

/* The function that the target T is in, or NULL. */
static struct func *target_func(const struct target *t)
{
    return func_at(t->sec, t->value + (t->whole ? 0 : t->addend));
}

/* Give S the relocations of T with their symbols, and return its own. */
static struct checked set_table(struct insec *s, struct checked t)
{
    struct checked own;
    own.index = s->rel_index;
    own.rel = s->rel;
    own.nrel = s->nrel;
    own.symtab = s->obj->symtab;
    own.strtab = s->obj->strtab;
    own.strsize = s->obj->strsize;
    s->rel = t.rel;
    s->nrel = t.nrel;
    s->obj->symtab = t.symtab;
    s->obj->strtab = t.strtab;
    s->obj->strsize = t.strsize;
    return own;
}

/* A reference of OBJ to a section as such, but for a jump, leaves in doubt what of it is
   used, unless it is code.  Use all of it.  INFO is that of the relocation. */
static void use_section(const struct object *obj, uint32_t info)
{
    const unsigned char *p = obj->symtab + (info >> 8) * SYM_SIZE;
    const struct insec *to;
    uint32_t flags;
    size_t k;
    if (info >> 8 >= obj->nsyms || (info & 0xff) == R_MIPS_26 || (p[12] & 15) != STT_SECTION)
        return;
    to = object_section(obj, get_le16(p + 14));
    if (!to)
        return;
    /* Not those of a section that is linked for names. */
    flags = get_le32(obj->headers + to->index * SHDR_SIZE + 8);
    if (to->type == SHT_PROGBITS &&
        (flags & (SHF_ALLOC | SHF_EXECINSTR | SHF_WRITE)) == (SHF_ALLOC | SHF_EXECINSTR))
        return;
    for (k = 0; k < to->nfuncs; k++) {
        to->funcs[k]->in_doubt = 1;
        use(to->funcs[k]);
    }
}

/* Use what the relocations of S within F refer to; if F is NULL, those that
   are in no function. */
static void use_table(const struct insec *s, const struct func *f)
{
    size_t i;
    for (i = 0; i < s->nrel; i++) {
        uint32_t offset = get_le32(s->rel + i * REL_SIZE);
        struct target t;
        if (func_at(s, offset) != f)
            continue;
        if (!refers(s, i))
            continue;
        t = target(s, i);
        use(target_func(&t));
        if (!f && rel_symbol(s, i) && t.sec)
            need(rel_symbol(s, i));
    }
}

/* The same with all tables of relocations for S. */
static void use_targets(struct insec *s, const struct func *f)
{
    size_t k;
    for (k = 0; k < s->nchecked; k++) {
        const struct checked own = set_table(s, s->checked[k]);
        use_table(s, f);
        set_table(s, own);
    }
}

/* Use what the relocations in the section TABLE of OBJ refer to outside of functions, and
   the sections that all of them refer to as such. */
static void use_from_table(const struct object *obj, unsigned table)
{
    const unsigned char *sh = obj->headers + table * SHDR_SIZE;
    struct insec *s = get_le32(sh + 4) == SHT_REL ? object_section(obj, get_le32(sh + 28)) : NULL;
    size_t i, k;
    for (k = 0; s && k < s->nchecked; k++) {
        struct checked own;
        if (s->checked[k].index != table)
            continue;
        own = set_table(s, s->checked[k]);
        for (i = 0; i < s->nrel; i++)
            use_section(obj, get_le32(s->rel + i * REL_SIZE + 4));
        use_table(s, NULL);
        set_table(s, own);
    }
}

/* The function a symbol is in, or NULL. */
static struct func *function_of(const struct symbol *y)
{
    return y && y->kind == SYM_SECTION ? func_at(y->sec, y->value) : NULL;
}

static void find_used(void)
{
    const struct symbol *y;
    size_t i, j;
    unsigned k;
    if (opt.entry)
        use(function_of(sym_find(opt.entry)));
    for (y = symbols; y; y = y->next)
        if (y->required)
            use(function_of(y));
    for (i = 0; i < nobjects; i++) {
        const struct object *obj = objects[i];
        for (k = 0; k < obj->nsecs; k++)
            use_from_table(obj, k);
        for (k = 0; k < obj->nloose; k++)
            for (j = 0; j < obj->loose[k].n; j++)
                use_section(obj, get_le32(obj->loose[k].rel + j * REL_SIZE + 4));
    }
    while (ntodo) {
        const struct func *f = todo[--ntodo];
        use(neighbour(f, -1));
        use(neighbour(f, 1));
        use_targets(f->sec, f);
    }
}

#define RULE "------------------------------------------------------------------\r\n"
#define HEADING "================================================\r\n"

/* What a function in use requires. */
struct required {
    const struct func **seen;
    const struct symbol **by_symbol;    /* what each call names, or NULL */
    size_t nseen;
    int any;
};

static void require(struct required *r, const struct func *f, const struct symbol *y)
{
    r->seen = grow(r->seen, r->nseen, sizeof *r->seen);
    r->by_symbol = grow(r->by_symbol, r->nseen, sizeof *r->by_symbol);
    r->by_symbol[r->nseen] = y;
    r->seen[r->nseen++] = f;
}

/* Add to R what F refers to with the relocations of its section.  Those from CALLED on are
   not there only for overlapping with it. */
static void require_targets(struct required *r, const struct func *f, size_t called)
{
    const struct insec *s = f->sec;
    size_t i, k;
    for (i = 0; i < s->nrel; i++) {
        const struct symbol *y;
        struct target t;
        if (func_at(s, get_le32(s->rel + i * REL_SIZE)) != f || !refers(s, i))
            continue;
        t = target(s, i);
        y = rel_symbol(s, i);
        r->any |= y != NULL;
        for (k = y ? called : 0; k < r->nseen; k++)
            if (r->by_symbol[k] == y && (y || r->seen[k] == target_func(&t)))
                break;
        if (!target_func(&t) || k < r->nseen)
            continue;
        r->any = 1;
        require(r, target_func(&t), y);
    }
}

/* What F refers to: those it overlaps with and each symbol it calls. */
static void report_required(FILE *out, const struct func *f)
{
    struct required r = {0};
    size_t called, k;
    int by;
    for (by = -1; by <= 1; by += 2)
        if (neighbour(f, by))
            require(&r, neighbour(f, by), NULL);
    r.any = r.nseen != 0;
    called = r.nseen;
    for (k = 0; k < f->sec->nchecked; k++) {
        const struct checked own = set_table(f->sec, f->sec->checked[k]);
        require_targets(&r, f, called);
        set_table(f->sec, own);
    }
    fputs(r.any ? " requires...\r\n" : "\r\n", out);
    for (k = 0; k < r.nseen; k++)
        fprintf(out, "    %s\r\n", r.seen[k]->name);
    free(r.by_symbol);
    free(r.seen);
}

static const char *slot_name(const struct insec *s)
{
    return s->slot && s->slot->section ? s->slot->section : "<default>";
}

static void report(FILE *out)
{
    const struct symbol *y;
    uint32_t total = 0, padding = 0;
    unsigned n = 0;
    size_t i;
    fputs(opt.strip_unused ? "Unused objects :\r\n\r\nStrip   pad\r\n" :
                             "Unused objects :\r\n\r\nStrip \r\n", out);
    for (i = nfuncs; i-- > 0;) {
        const struct func *f = &funcs[i];
        if (f->used)
            continue;
        n++;
        total += opt.strip_unused ? f->cut : f->length;
        padding += f->length - f->cut;
        if (opt.strip_unused)
            fprintf(out, "%5d %5d %s (%s) in %s[%d]\r\n", (int32_t)f->cut,
                    (int32_t)(f->length - f->cut), f->name, slot_name(f->sec), f->obj->name,
                    (int)f->index);
        else
            fprintf(out, "%5d %s in %s[%u]\r\n", (int32_t)f->length, f->name, f->obj->name,
                    f->index);
    }
    if (opt.strip_unused)
        fprintf(out, "\r\nA total of %d bytes can be saved by stripping %u unused objects.\r\n"
                "%d padding bytes will be left.\r\n", (int32_t)total, n, (int32_t)padding);
    else
        fprintf(out, "\r\nUp to a total of %d bytes will be saved by stripping %u unused "
                "objects.\r\nSome padding bytes will be left.\r\n", (int32_t)total, n);
    fputs("\r\n" HEADING "Objects that are referenced from objects that can not be stripped.\r\n"
          RULE, out);
    for (i = 0; i < nneeded; i++)
        if (function_of(needed[i]))
            fprintf(out, "%s\r\n", function_of(needed[i])->name);
    y = opt.entry ? sym_find(opt.entry) : NULL;
    if (function_of(y) && !y->needed)
        fprintf(out, "%s\r\n", function_of(y)->name);
    for (y = symbols; y; y = y->next)
        if (y->required && !y->needed && function_of(y) &&
            (!opt.entry || strcmp(y->name, opt.entry)))
            fprintf(out, "%s\r\n", function_of(y)->name);
    fputs(HEADING "Objects that have not been stripped and the object they reference.\r\n" RULE,
          out);
    for (i = nfuncs; i-- > 0;) {
        const struct func *f = &funcs[i];
        if (!f->used)
            continue;
        fprintf(out, "\r\n--------\r\n%s\r\n%s (%s) %s", f->obj->name, f->name, slot_name(f->sec),
                f->in_doubt ? " [Problem section]" : "");
        report_required(out, f);
    }
}

static void write_report(void)
{
    FILE *out = fopen(REPORT, "wb");
    if (!out)
        fatal(0, "Could not open file %s", REPORT);
    report(out);
    fclose(out);
}

/* Whether OFFSET is in the bytes that go with C, whose size may be less than 0. */
static int is_cut_out(const struct cut *c, uint32_t offset)
{
    return (int32_t)c->size > 0 && is_in(offset, c->start, c->size);
}

uint32_t unused_moved(const struct insec *s, uint32_t offset)
{
    uint32_t gone = 0;
    size_t i;
    for (i = 0; i < s->ncuts && s->cuts[i].start <= offset; i++)
        gone += is_cut_out(&s->cuts[i], offset) ? offset - s->cuts[i].start : s->cuts[i].size;
    return offset - gone;
}

/* The part that is left out of S that begins at OFFSET, or that OFFSET is in, or
   NULL. */
static struct cut *cut_at(const struct insec *s, uint32_t offset)
{
    size_t i;
    for (i = 0; i < s->ncuts; i++)
        if (is_in(offset, s->cuts[i].start, s->cuts[i].extent))
            return &s->cuts[i];
    return NULL;
}

uint32_t unused_place(const struct insec *s, uint32_t offset)
{
    const struct cut *c = cut_at(s, offset);
    return unused_moved(s, c ? c->start : offset);
}

int unused_is_cut(const struct insec *s, uint32_t offset)
{
    size_t i;
    for (i = 0; i < s->ncuts; i++)
        if (is_in(offset, s->cuts[i].start, s->cuts[i].extent) ||
            is_cut_out(&s->cuts[i], offset))
            return 1;
    return 0;
}

/* Enter the functions to leave out in their sections. */
static void add_cut(const struct func *f, uint32_t size)
{
    struct insec *s = f->sec;
    struct cut *c;
    s->cuts = grow(s->cuts, s->ncuts, sizeof *s->cuts);
    c = &s->cuts[s->ncuts++];
    c->start = f->start;
    c->size = size;
    c->extent = f->length;
    c->own = NULL;
}

static void add_cuts(void)
{
    size_t i, k;
    for (i = 0; i < nsections; i++)
        for (k = 0; k < sections[i]->nfuncs; k++)
            if (!sections[i]->funcs[k]->used)
                add_cut(sections[i]->funcs[k], sections[i]->funcs[k]->cut);
}

/* How much functions of negative sizes may add to a section. */
#define MAX_ADDED 0x4000000

/* How many bytes they add to S. */
static uint64_t added(const struct insec *s)
{
    uint64_t n = 0;
    size_t i;
    for (i = 0; i < s->ncuts; i++)
        if ((int32_t)s->cuts[i].size < 0)
            n += 0 - s->cuts[i].size;
    return n;
}

/* How many bytes before a section are kept while functions are left out. */
#define MOST_BEFORE 0x10000

unsigned char *unused_cut(const struct insec *s, const unsigned char *data, uint32_t size)
{
    int64_t room = (int64_t)(size + added(s)), left = size, before = 0;
    unsigned char *p;
    uint32_t gone = 0;
    size_t i;
    /* One that starts before the section takes what follows there, and the next one may bring
       that back. */
    for (i = 0; i + 1 < s->ncuts; gone += s->cuts[i++].size) {
        int64_t to = (int32_t)(s->cuts[i].start - gone);
        if (to < before)
            before = to < -MOST_BEFORE ? -MOST_BEFORE : to;
    }
    gone = 0;
    p = xmalloc((size_t)(room - before) + 1);
    memset(p, 0, (size_t)-before);
    p -= before;
    memset(p + size, 0, (size_t)room - size);
    memcpy(p, data, size);
    for (i = 0; i < s->ncuts; i++) {
        /* What is behind it, up to END, comes from BY further on.  Both may be before the
           start of S or behind its end. */
        int64_t to = (int32_t)(s->cuts[i].start - gone), by = (int32_t)s->cuts[i].size;
        int64_t end = left - by, from;
        to = to < before ? before : to;
        end = end < room ? end : room;
        from = to < before - by ? before - by : to;
        if (from < end)
            memmove(p + from, p + from + by, (size_t)(end - from));
        /* What would come from before the section is zeros. */
        for (; to < from && to < end; to++)
            p[to] = 0;
        left -= by;
        gone += s->cuts[i].size;
    }
    return p;
}

/* None of the relocations of a section. */
#define NONE ((size_t)-1)

/* The high half that goes with the low one of relocation I of S.  PREV and NEXT are the high
   halves of the same symbol before and behind each relocation.  One that goes with a low half
   of the same contents is preferred, and then the nearest one before it, or else behind it. */
static size_t find_high(const struct insec *s, size_t i, const size_t *prev, const size_t *next)
{
    uint32_t low = extend(word(s, s->relinfo[i].offset));
    size_t k;
    for (k = prev[i]; k != NONE; k = prev[k])
        if (s->relinfo[k].low == low)
            return k;
    for (k = next[i]; k != NONE; k = next[k])
        if (s->relinfo[k].low == low)
            return k;
    return prev[i] != NONE ? prev[i] : next[i];
}

/* Note what the relocations of S were before anything is left out. */
static void find_relinfo(struct insec *s)
{
    struct relinfo info = {0, 0, NO_LOW, 0, 0, 0, 0};
    unsigned nsyms = s->obj->nsyms, sym;
    size_t *nearest = xmalloc(((size_t)nsyms + 1) * sizeof *nearest), *prev, *next, i, k;
    prev = xmalloc(s->nrel * sizeof *prev);
    next = xmalloc(s->nrel * sizeof *next);
    s->relinfo = xcalloc(s->nrel, sizeof *s->relinfo);
    for (sym = 0; sym <= nsyms; sym++)
        nearest[sym] = NONE;
    for (i = s->nrel; i-- > 0;) {
        const unsigned char *r = s->rel + i * REL_SIZE;
        uint32_t type = get_le32(r + 4) & 0xff;
        sym = get_le32(r + 4) >> 8;
        info.offset = get_le32(r);
        info.number = (unsigned)i;
        next[i] = nearest[sym < nsyms ? sym : nsyms];
        if (type == R_MIPS_LO16) {
            info.low = extend(word(s, info.offset));
            info.low_number = info.number;
        } else if (type == R_MIPS_HI16 && info.low != NO_LOW && sym < nsyms) {
            nearest[sym] = i;
        }
        s->relinfo[i] = info;
    }
    for (sym = 0; sym <= nsyms; sym++)
        nearest[sym] = NONE;
    for (i = 0; i < s->nrel; i++) {
        struct relinfo *r = &s->relinfo[i];
        uint32_t type = get_le32(s->rel + i * REL_SIZE + 4) & 0xff;
        sym = get_le32(s->rel + i * REL_SIZE + 4) >> 8;
        prev[i] = nearest[sym < nsyms ? sym : nsyms];
        if (type == R_MIPS_LO16) {
            k = find_high(s, i, prev, next);
            r->no_high = k == NONE;
            if (k != NONE)
                r->high = word(s, s->relinfo[k].offset) << 16;
        } else if (type == R_MIPS_HI16 && r->low != NO_LOW && sym < nsyms) {
            nearest[sym] = i;
        }
    }
    free(next);
    free(prev);
    free(nearest);
    s->given_rel = s->rel;
    s->given_nrel = s->nrel;
}

/* A high half that goes before another relocation. */
struct move {
    size_t from, to;
};

static int compare_moves(const void *a, const void *b)
{
    const struct move *x = a, *y = b;
    return x->to != y->to ? (x->to > y->to) - (x->to < y->to) :
           (x->from > y->from) - (x->from < y->from);
}

/* Whether the relocation I of S stays when functions are left out.  What is left of an
   unused function is not relocated either. */
static int stays(const struct insec *s, size_t i)
{
    return !unused_is_cut(s, get_le32(s->rel + i * REL_SIZE));
}

/* The first relocation of S that stays and is a low half with the symbol and the
   contents of the relocation I, or their number. */
static size_t same_low(const struct insec *s, size_t i)
{
    uint32_t info = get_le32(s->rel + i * REL_SIZE + 4);
    uint32_t low = extend(word(s, get_le32(s->rel + i * REL_SIZE)));
    size_t k;
    for (k = 0; k < s->nrel; k++)
        if (get_le32(s->rel + k * REL_SIZE + 4) == info && stays(s, k) &&
            extend(word(s, get_le32(s->rel + k * REL_SIZE))) == low)
            break;
    return k;
}

/* A high half right before a low one that goes is moved to another such one.  Returns
   the N moves by where they go to. */
static struct move *find_moves(const struct insec *s, size_t *n)
{
    struct move *moves = NULL;
    size_t i, to;
    *n = 0;
    for (i = 1; i < s->nrel; i++) {
        if ((get_le32(s->rel + i * REL_SIZE + 4) & 0xff) != R_MIPS_LO16 ||
            (get_le32(s->rel + (i - 1) * REL_SIZE + 4) & 0xff) != R_MIPS_HI16 || stays(s, i) ||
            !stays(s, i - 1) || (to = same_low(s, i)) == s->nrel)
            continue;
        moves = grow(moves, *n, sizeof *moves);
        moves[*n].from = i - 1;
        moves[(*n)++].to = to;
    }
    if (*n)
        qsort(moves, *n, sizeof *moves, compare_moves);
    return moves;
}

/* Leave out the relocations of S that are in what is cut out of it, and move the others. */
static void cut_relocs(struct insec *s)
{
    struct relinfo *info;
    struct move *moves;
    unsigned char *rel;
    size_t *order, nmoves, i, m = 0, n = 0;
    moves = find_moves(s, &nmoves);
    for (i = 0; i < nmoves; i++)
        s->relinfo[moves[i].from].moved = 1;
    order = xcalloc(s->nrel, sizeof *order);
    for (i = 0; i < s->nrel; i++) {
        while (m < nmoves && moves[m].to == i)
            order[n++] = moves[m++].from;
        if (!s->relinfo[i].moved && stays(s, i))
            order[n++] = i;
    }
    info = xcalloc(n, sizeof *info);
    rel = xmalloc(n * REL_SIZE);
    for (i = 0; i < n; i++) {
        const unsigned char *r = s->rel + order[i] * REL_SIZE;
        info[i] = s->relinfo[order[i]];
        put_le32(rel + i * REL_SIZE, unused_moved(s, get_le32(r)));
        put_le32(rel + i * REL_SIZE + 4, get_le32(r + 4));
    }
    free(order);
    free(moves);
    if (s->rel)
        s->rel = rel;
    s->relinfo = info;
    s->nrel = n;
}

/* Whether S keeps its relocations: they are only left out of code. */
static int keeps_relocs(const struct insec *s)
{
    return !s->is_code && !opt.strip_data && s->nrel;
}

static void cut_section(struct insec *s)
{
    int64_t left = s->size;
    size_t i;
    s->full_size = s->size;
    /* Without contents a function may be larger than its section. */
    for (i = 0; i < s->ncuts; i++)
        left -= (int32_t)s->cuts[i].size;
    if ((s->type != SHT_NOBITS && s->type != SHT_DVP_OVERLAY && added(s) > MAX_ADDED) ||
        left < -(int64_t)0x80000000)
        fatal(0, "The functions of %s do not fit in %s", s->obj->name, s->name);
    s->whole = s->data != NULL || keeps_relocs(s);
    if (!keeps_relocs(s))
        cut_relocs(s);
    s->size = (uint32_t)left;
}

void unused_update(struct insec *s, const unsigned char *rel, size_t n)
{
    const uint32_t size = s->size;
    if (n != s->given_nrel || !memcmp(rel, s->given_rel, n * REL_SIZE))
        return;
    s->rel = rel;
    s->nrel = n;
    if (s->ncuts)
        s->size = s->full_size;
    find_relinfo(s);
    if (s->ncuts && !keeps_relocs(s))
        cut_relocs(s);
    s->size = size;
}

/* Move the symbols of OBJ and leave out those of what is gone.  Outside of code only
   those of the functions themselves are left out, and the others stay. */
static void move_symbols(struct object *obj)
{
    unsigned char *symtab = xmalloc((size_t)obj->nsyms * SYM_SIZE + 1);
    unsigned i;
    size_t k;
    obj->gone = xcalloc((size_t)obj->nsyms + 1, 1);
    if (obj->nsyms)
        memcpy(symtab, obj->symtab, (size_t)obj->nsyms * SYM_SIZE);
    obj->given_symtab = obj->symtab;
    obj->symtab = symtab;
    for (i = 0; i < obj->nsyms; i++) {
        unsigned char *p = symtab + i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14);
        uint32_t value = get_le32(p + 4);
        struct symbol *y = obj->globals[i];
        const struct insec *s = shndx < obj->nsecs ? obj->secs[shndx] : NULL;
        struct cut *c;
        if (!s || !s->ncuts || (p[12] & 15) == STT_SECTION)
            continue;
        /* Something else may have defined it, or another entry of the same name. */
        if (y && (y->obj != obj || y->kind != SYM_SECTION || y->entry != i))
            y = NULL;
        c = cut_at(s, value);
        /* Of several global symbols of a function the last one is its own. */
        for (k = 0; k < s->ncuts && y; k++)
            if (s->cuts[k].start == value && s->cuts[k].extent)
                s->cuts[k].own = y;
        if (!s->is_code && !opt.strip_data)
            continue;
        put_le32(p + 4, unused_moved(s, value));
        if (y) {
            y->shift = value - get_le32(p + 4);
            y->value = get_le32(p + 4);
        }
        if (!c)
            continue;
        obj->gone[i] = 1;
        if (y) {
            y->removed = y->only_mapped = 1;
            y->ahead = y->value - unused_moved(s, c->start);
            /* One that adds bytes does so behind it. */
            if ((int32_t)c->size < 0)
                y->ahead -= c->size;
        }
    }
}

/* Leave out the symbols of the functions cut out of S, from the map as well. */
static void hide_functions(const struct insec *s)
{
    size_t i;
    for (i = 0; i < s->ncuts; i++)
        if (s->cuts[i].own) {
            s->cuts[i].own->removed = 1;
            s->cuts[i].own->only_mapped = 0;
        }
}

/* Leave out the unused commons, which are sections of their own. */
static void cut_commons(void)
{
    size_t i;
    for (i = 0; i < layout_ncommons; i++)
        if (layout_commons[i]->sec->ncuts) {
            cut_section(layout_commons[i]->sec);
            layout_commons[i]->removed = 1;
        }
}

static void strip(void)
{
    size_t i;
    unsigned k;
    add_cuts();
    for (i = 0; i < nobjects; i++) {
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k] && objects[i]->secs[k]->nrel && counts(objects[i]->secs[k]))
                find_relinfo(objects[i]->secs[k]);
        for (k = 0; stabs_kept() && k < objects[i]->nstabs; k++) {
            struct insec *s = objects[i]->stabs[k], *t;
            for (t = stabs_table(s, NULL); t; t = stabs_table(s, t))
                if (t->nrel && (t != s || !counts(s))) {
                    t->data = object_contents(t);
                    find_relinfo(t);
                    /* What is left out of S takes its relocations out of all tables. */
                    if (s->ncuts && !keeps_relocs(t)) {
                        t->cuts = s->cuts;
                        t->ncuts = s->ncuts;
                        t->whole = 1;
                        cut_relocs(t);
                    }
                }
        }
    }
    for (i = 0; i < nobjects; i++) {
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k] && objects[i]->secs[k]->ncuts)
                cut_section(objects[i]->secs[k]);
        move_symbols(objects[i]);
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k])
                hide_functions(objects[i]->secs[k]);
    }
    if (opt.strip_data)
        cut_commons();
    sym_remove_marked();
}

void unused_find(void)
{
    size_t i, j;
    find_sections();
    sort_funcs();
    find_used();
    for (i = 0; i < nsections; i++)
        for (j = 0; j < sections[i]->nfuncs; j++)
            measure(sections[i], j);
    if (opt.report_unused)
        write_report();
    if (opt.strip_unused)
        strip();
}

/* The last common of OBJ that is not empty. */
static const struct symbol *last_common(const struct object *obj)
{
    size_t i;
    for (i = layout_ncommons; i-- > 0;)
        if (layout_commons[i]->obj == obj && layout_commons[i]->size)
            return layout_commons[i];
    return NULL;
}

void unused_hide_commons(void)
{
    size_t i;
    for (i = 0; opt.strip_data && i < layout_ncommons; i++) {
        struct symbol *y = layout_commons[i];
        const struct symbol *last = y->sec->ncuts ? NULL : last_common(y->obj);
        if (last && last->sec->ncuts && is_in(y->sec->addr, last->sec->addr, last->size))
            y->removed = y->only_mapped = 1;
    }
}

void unused_keep(const char *path)
{
    size_t size;
    char *name;
    unsigned char *data = read_file(path, &size);
    if (!data)
        fatal(0, "Could not find script file '%s'", path);
    if (opt.trace)
        printf("%s\n", path);
    for (name = strtok(file_text(data), " \t\r\n"); name; name = strtok(NULL, " \t\r\n"))
        sym_require(name);
}
