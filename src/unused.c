/* Leaving out what nothing refers to.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "mdebug.h"
#include "msg.h"
#include "object.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

/* Where the report goes. */
#define REPORT "statcov.txt"

/* A function. */
struct func {
    struct func *next;          /* the next one in its section */
    struct object *obj;
    struct insec *sec;
    const char *name;
    unsigned index;             /* of its symbol */
    uint32_t start, size;
    uint32_t number;            /* of its descriptor */
    uint32_t cut;               /* how much of it goes */
    int used;
    int is_extra;               /* it is not found by an address: its section is smaller
                                   without it, but nothing is moved */
    struct symbol *own;         /* that of its start */
};

static struct func *funcs;
static size_t nfuncs;
/* Those that are in no section. */
static struct func *others;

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
    f->index = index;
    f->start = start;
    f->size = size;
}

/* The procedures of the debugging information.  They reach to the next one of their
   section. */
static void find_funcs(struct object *obj)
{
    struct procedure *p;
    size_t k, n;
    n = mdebug_procedures(obj, &p);
    obj->first_func = nfuncs;
    obj->nfuncs = n;
    for (k = 0; k < n; k++) {
        add_func(obj, p[k].sec, p[k].name, (unsigned)k, p[k].start, p[k].size);
        funcs[nfuncs - 1].number = p[k].number;
        funcs[nfuncs - 1].is_extra = p[k].is_extra;
        /* Less than 0 if the next one is before it, in another source file. */
        funcs[nfuncs - 1].cut = k + 1 < n && p[k + 1].sec == p[k].sec ?
                                p[k + 1].start - p[k].start : p[k].size;
    }
    free(p);
}

int unused_counts(const struct insec *s)
{
    return (opt.strip_unused || opt.report_unused) && s->slot;
}

/* A place that a relocation or a symbol refers to. */
struct target {
    struct insec *sec;          /* or NULL */
    uint32_t value, addend;
    int global;                 /* it is a global symbol, whose function it uses
                                   whatever the addend */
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
    default:
        while ((get_le32(s->rel + ++i * REL_SIZE + 4) & 0xff) != R_MIPS_LO16)
            ;
        return (w << 16) + extend(word(s, get_le32(s->rel + i * REL_SIZE)));
    }
}

static struct target target(const struct insec *s, size_t i)
{
    const struct object *obj = s->obj;
    unsigned sym = get_le32(s->rel + i * REL_SIZE + 4) >> 8;
    struct target t = {NULL, 0, 0, 0};
    const struct symbol *y = sym_of(obj, sym);
    if (y) {
        t.global = 1;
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

/* Whether the relocation I of S is a reference to a function: an address, a
   jump or a high half that has a low one. */
static int refers(const struct insec *s, size_t i)
{
    unsigned type = get_le32(s->rel + i * REL_SIZE + 4) & 0xff;
    if (type == R_MIPS_HI16)
        for (; i < s->nrel && (get_le32(s->rel + i * REL_SIZE + 4) & 0xff) != R_MIPS_LO16; i++)
            ;
    return (type == R_MIPS_32 || type == R_MIPS_26 || type == R_MIPS_HI16) && i < s->nrel;
}

/* Whether OFFSET is in the SIZE bytes at START, whose end has 32 bits. */
static int is_in(uint32_t offset, uint32_t start, uint32_t size)
{
    return offset >= start && offset < start + size;
}

/* The functions of which it has to be seen yet what they refer to. */
static struct func **todo;
static size_t ntodo;

static void use(const struct insec *s, uint32_t offset)
{
    struct func *f;
    for (f = s ? s->funcs : others; f; f = f->next) {
        if (f->is_extra || !is_in(offset, f->start, f->size))
            continue;
        if (!f->used) {
            f->used = 1;
            todo = grow(todo, ntodo, sizeof *todo);
            todo[ntodo++] = f;
        }
        break;
    }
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
    if ((p[12] >> 4 == STB_LOCAL && object_section(s->obj, shndx)) || !refers(s, i))
        return;
    error(0, "Could not make reference to %s symbol %s", p[12] >> 4 == STB_LOCAL ? "local" : "global",
          object_string(s->obj, get_le32(p)));
}

void unused_check(const struct insec *s, size_t first)
{
    size_t k;
    for (k = first; unused_counts(s) && k < s->nrel; k++)
        check(s, k);
}

/* Use what the relocations of S within F refer to; if F is NULL, those that
   are in no function.  One that is in several is of the first of them. */
static void use_targets(const struct insec *s, const struct func *f)
{
    size_t i;
    for (i = 0; i < s->nrel; i++) {
        uint32_t offset = get_le32(s->rel + i * REL_SIZE);
        const struct func *g;
        struct target t;
        if (f && !is_in(offset, f->start, f->size))
            continue;
        for (g = s->funcs; g && (g->is_extra || !is_in(offset, g->start, g->size)); g = g->next)
            ;
        if (g != f || !refers(s, i))
            continue;
        t = target(s, i);
        use(t.sec, t.value + (t.global ? 0 : t.addend));
    }
}

static void use_symbol(const struct symbol *y)
{
    if (y && y->kind == SYM_SECTION)
        use(y->sec, y->value);
}

static void find_used(void)
{
    const struct symbol *y;
    size_t i;
    unsigned k;
    if (opt.entry)
        use_symbol(sym_find(opt.entry));
    for (y = symbols; y; y = y->next)
        if (y->required)
            use_symbol(y);
    for (i = 0; i < nobjects; i++)
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k] && unused_counts(objects[i]->secs[k]))
                use_targets(objects[i]->secs[k], NULL);
    while (ntodo) {
        const struct func *f = todo[--ntodo];
        if (f->sec)
            use_targets(f->sec, f);
    }
}

static void report(FILE *out)
{
    uint32_t total = 0;
    size_t i;
    fputs("Unused functions :\r\n\r\n", out);
    for (i = 0; i < nfuncs; i++) {
        if (funcs[i].used)
            continue;
        total += opt.strip_unused ? funcs[i].cut : funcs[i].size;
        fprintf(out, "%s in %s\r\n", funcs[i].name, funcs[i].obj->name);
    }
    fprintf(out, "\r\nTotal %d bytes can be saved by stripping 0 unused functions\r\n\r\n",
            (int)total);
}

static void write_report(void)
{
    FILE *out = fopen(REPORT, "wb");
    if (!out)
        fatal(0, "Could not open file %s", REPORT);
    report(out);
    fclose(out);
}

/* How much functions of negative sizes may add to a section. */
#define MAX_ADDED 0x4000000

/* The most that S has while its functions are left out one by one. */
size_t unused_room(const struct insec *s)
{
    const struct func *f;
    int64_t size = s->full_size, room = size;
    for (f = s->funcs; f; f = f->next) {
        size -= f->used || (f->is_extra && (int32_t)f->cut > 0) ? 0 : (int32_t)f->cut;
        room = size > room ? size : room;
    }
    room = room < s->full_size + (int64_t)MAX_ADDED ? room : s->full_size + (int64_t)MAX_ADDED;
    return (size_t)room;
}

/* Where the place OFFSET of the code of OBJ is after leaving out functions.  Each that is
   not behind it moves it by its size.  Sets GONE if one of them has it. */
static uint32_t moved(const struct object *obj, uint32_t offset, int *gone)
{
    const struct func *f = funcs + obj->first_func;
    uint32_t by = 0;
    size_t i;
    *gone = 0;
    for (i = 0; obj->is_cut && i < obj->nfuncs; i++, f++)
        if (f->sec && !f->used && !f->is_extra && f->start <= offset) {
            if (is_in(offset, f->start, f->cut)) {
                by += offset - f->start;
                *gone = 1;
            } else {
                by += f->cut;
            }
        }
    return offset - by;
}

uint32_t unused_moved(const struct object *obj, uint32_t offset)
{
    int gone;
    return moved(obj, offset, &gone);
}

int unused_is_cut(const struct object *obj, uint32_t offset)
{
    int gone;
    moved(obj, offset, &gone);
    return gone;
}

uint32_t unused_cut(const struct insec *s, unsigned char *p)
{
    const struct func *f;
    unsigned char *all = NULL, *start = p;
    int64_t room = (int64_t)unused_room(s), size = s->full_size, before = 0;
    uint32_t gone = 0;
    /* What is moved before the start of S may come back from there. */
    for (f = s->funcs; f; f = f->next)
        before -= !f->used && !f->is_extra && (int32_t)f->cut < 0 ? (int32_t)f->cut : 0;
    if (before) {
        before = before < MAX_ADDED ? before : MAX_ADDED;
        all = xcalloc((size_t)(before + room), 1);
        p = all + before;
        memcpy(p, start, s->full_size);
    }
    for (f = s->funcs; f; f = f->next) {
        /* What is behind it, up to END, comes from BY further on.  Both may be before the
           start of S or behind its end. */
        int64_t to = (int32_t)(f->start - gone), by = (int32_t)f->cut, end = size - by, from;
        if (f->used || f->is_extra)
            continue;
        to = to < -before ? -before : to;
        end = end < room ? end : room;
        from = to < -before - by ? -before - by : to;
        /* Nor is there anything behind the room. */
        if (from < end && end + by > room) {
            int64_t none = room - by > from ? room - by : from;
            memmove(p + from, p + (from + by), (size_t)(none - from));
            memset(p + none, 0, (size_t)(end - none));
        } else if (from < end) {
            memmove(p + from, p + (from + by), (size_t)(end - from));
        }
        /* What would come from further before is zeros. */
        for (; to < from && to < end; to++)
            p[to] = 0;
        size -= by;
        gone += f->cut;
    }
    if (all)
        memcpy(start, p, (size_t)room);
    free(all);
    return (uint32_t)size;
}

/* Work out what is left of S. */
static void cut_section(struct insec *s)
{
    const struct func *f;
    int64_t left = s->size;
    for (f = s->funcs; f; f = f->next)
        left -= f->used ? 0 : (int32_t)f->cut;
    s->full_size = s->size;
    /* What is left has 32 bits. */
    if ((int32_t)left > (int64_t)unused_room(s))
        fatal(0, "The functions of %s do not fit in its code", s->obj->name);
    s->size = (uint32_t)left;
}

/* Move the symbols of the code of OBJ and leave out those of what is gone.  Each function
   gets that of its start. */
static void move_symbols(struct object *obj)
{
    unsigned char *symtab = xmalloc((size_t)obj->nsyms * SYM_SIZE + 1);
    unsigned i;
    struct func *f;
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
        uint32_t to;
        if (!s || (p[12] & 15) == STT_SECTION)
            continue;
        /* Something else may have defined it, or another entry of the same name. */
        if (y && (y->obj != obj || y->kind != SYM_SECTION || y->entry != i))
            y = NULL;
        for (f = y ? s->funcs : NULL; f; f = f->next)
            if (!f->used && f->start == value)
                f->own = y;
        if (!(s->flags & SHF_EXECINSTR))
            continue;
        to = !s->is_cut && unused_is_cut(obj, value) ? 0xffffffff : unused_moved(obj, value);
        put_le32(p + 4, to);
        if (y) {
            y->mapped = value - to;
            y->value = to;
        }
        if (!unused_is_cut(obj, value))
            continue;
        obj->gone[i] = 1;
        if (y)
            y->removed = y->only_mapped = 1;
    }
}

/* The commons of an object whose first function goes are only in the map. */
static void remove_commons(struct object *obj)
{
    struct symbol *y;
    if (!unused_is_cut(obj, 0))
        return;
    obj->lost_commons = 1;
    for (y = symbols; y; y = y->next)
        if (y->obj == obj && y->kind == SYM_SECTION && !y->sec->obj) {
            y->removed = y->only_mapped = 1;
            y->mapped = y->value + 1;
            y->value = 0xffffffff;
        }
}

/* Take the functions cut out of S out of the map, which loses just one symbol for each,
   even if nothing of the function goes. */
static void hide_functions(const struct insec *s)
{
    const struct func *f;
    for (f = s->funcs; f; f = f->next)
        if (f->own) {
            f->own->removed = 1;
            f->own->only_mapped = 0;
        }
}

static void strip(void)
{
    size_t i;
    unsigned k;
    for (i = 0; i < nfuncs; i++)
        if (funcs[i].sec && !funcs[i].used)
            funcs[i].sec->is_cut = funcs[i].obj->is_cut = 1;
    for (i = 0; i < nobjects; i++) {
        if (!objects[i]->is_cut)
            continue;
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k] && objects[i]->secs[k]->is_cut)
                cut_section(objects[i]->secs[k]);
        move_symbols(objects[i]);
        for (k = 0; k < objects[i]->nsecs; k++)
            if (objects[i]->secs[k])
                hide_functions(objects[i]->secs[k]);
        remove_commons(objects[i]);
    }
    sym_remove_marked();
}

/* By object and number. */
static int compare_numbers(const void *a, const void *b)
{
    const struct func *x = *(struct func *const *)a, *y = *(struct func *const *)b;
    if (x->obj != y->obj || x->number == y->number)
        return (x > y) - (x < y);
    return (x->number > y->number) - (x->number < y->number);
}

/* List the functions of each section in the order of their numbers. */
static void link_funcs(void)
{
    struct func **order = xmalloc((nfuncs + 1) * sizeof *order);
    size_t i;
    for (i = 0; i < nfuncs; i++)
        order[i] = &funcs[i];
    qsort(order, nfuncs, sizeof *order, compare_numbers);
    for (i = nfuncs; i-- > 0;) {
        struct func **list = order[i]->sec ? &order[i]->sec->funcs : &others;
        order[i]->next = *list;
        *list = order[i];
    }
    free(order);
}

void unused_find(void)
{
    size_t i;
    for (i = 0; i < nobjects; i++)
        find_funcs(objects[i]);
    link_funcs();
    find_used();
    if (opt.report_unused)
        write_report();
    if (opt.strip_unused)
        strip();
}

