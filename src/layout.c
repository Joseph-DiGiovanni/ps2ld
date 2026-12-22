/* Placing input sections in output sections, and giving them addresses.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "msg.h"
#include "object.h"
#include "sym.h"
#include "util.h"

struct outsec *layout_new_outsec(const char *name)
{
    struct outsec *o = xcalloc(1, sizeof *o);
    o->name = name;
    o->tail = &o->stmts;
    o->rest.out = o;
    o->align = 1;
    o->type = SHT_NOBITS;
    return o;
}

struct outsec *layout_find(const char *name)
{
    const struct item *i;
    for (i = items; i; i = i->next)
        if (i->out && !strcmp(i->out->name, name))
            return i->out;
    return NULL;
}

/* The register information of the output: the masks of the general and
   the coprocessors' registers, and the global pointer, which is 0 unless
   something is relative to it. */
unsigned char layout_reginfo[REGINFO_SIZE];

void layout_set_gp(uint32_t gp)
{
    put_le32(layout_reginfo + REGINFO_SIZE - 4, gp);
}

/* Note that O holds a section of TYPE and FLAGS.  Of several types that of
   register information counts, then that of an overlay, and no bits last. */
static void add_contents(struct outsec *o, uint32_t type, uint32_t flags)
{
    static const uint32_t order[] = {
        SHT_NOBITS, SHT_PROGBITS, SHT_DVP_OVERLAY, SHT_MIPS_REGINFO
    };
    size_t i;
    for (i = ARRAY_SIZE(order); i-- > 0 && order[i] != o->type;)
        if (order[i] == type)
            o->type = type;
    o->filled = 1;
    o->has_overlay |= type == SHT_DVP_OVERLAY;
    o->flags |= flags;
}

static void append_section(struct slot *t, struct insec *s)
{
    t->secs = grow(t->secs, t->nsecs, sizeof *t->secs);
    t->secs[t->nsecs++] = s;
    s->slot = t;
}

static void add_to_slot(struct slot *t, struct insec *s)
{
    append_section(t, s);
    add_contents(t->out, s->type, s->flags);
    t->out->has_data |= s->type == SHT_PROGBITS || s->type == SHT_MIPS_REGINFO;
}

static int slot_matches_file(const struct slot *t, const struct object *obj)
{
    size_t i;
    if (!obj)
        return !t->file || !strcmp(t->file, "*");
    if (t->file && !match_file(t->file, obj->path))
        return 0;
    for (i = 0; i < t->nexclude; i++)
        if (match_file(t->exclude[i], obj->path))
            return 0;
    return 1;
}

/* The first slot of the script for a section NAME of OBJ. */
static struct slot *find_slot(const struct object *obj, const char *name)
{
    const struct item *i;
    const struct stmt *s;
    for (i = items; i; i = i->next)
        if (i->out)
            for (s = i->out->stmts; s; s = s->next)
                if (s->kind == STMT_SLOT && match_section(s->slot->section, name) &&
                    slot_matches_file(s->slot, obj))
                    return s->slot;
    return NULL;
}

/* Whether the orphan made for S belongs with the output section OUT by name: ".vudata"
   does with ".data", whose first character does not count.  Without a name for that the
   strings behind both names are what is compared. */
static int is_variant(const struct insec *s, const struct outsec *out)
{
    size_t n = strlen(s->name), m = strlen(out->name);
    const char *a, *b;
    if (m)
        return m < n && !strcmp(s->name + n - m + 1, out->name + 1);
    a = s->obj ? object_next_section_name(s->obj, s->name) : "";
    b = object_next_section_name(out->named_by, out->name);
    return n && a && b && !strcmp(a, b);
}

/* An output section for S, which nothing in the script takes.  It goes
   after the first run of output sections of the script with the same type
   and flags, or after the first one S is a variant of by name.
   Without one it goes to the end.
 */
static struct outsec *add_orphan(const struct insec *s)
{
    struct outsec *o = layout_new_outsec(s->name);
    struct item *new = xcalloc(1, sizeof *new), **i, **at = NULL;
    o->orphan = 1;
    o->named_by = s->obj;
    new->out = o;
    for (i = &items; *i; i = &(*i)->next) {
        const struct outsec *p = (*i)->out;
        if (!p)
            continue;
        if (!p->orphan && p->type == s->type && p->flags == s->flags)
        {
            at = &(*i)->next;
        } else if (at) {
            break;
        }
    }
    for (i = &items; *i && !at; i = &(*i)->next)
        if ((*i)->out && is_variant(s, (*i)->out))
            at = &(*i)->next;
    if (!at)
        at = i;
    new->next = *at;
    *at = new;
    /* One made for a common is not in memory until it holds any. */
    add_contents(o, s->type, s->obj ? s->flags : 0);
    return o;
}

/* The slot for the section S. */
static struct slot *take_slot(const struct insec *s)
{
    struct slot *t = s->type == SHT_DVP_OVERLAY ? NULL : find_slot(s->obj, s->name);
    struct outsec *o;
    if (t)
        return t;
    o = layout_find(s->name);
    if (!o)
        o = add_orphan(s);
    return &o->rest;
}

int layout_overlays;

int layout_has_slot(const struct insec *s)
{
    return find_slot(s->obj, s->name) != NULL;
}

void layout_place(struct insec *s)
{
    layout_overlays |= s->type == SHT_DVP_OVERLAY;
    add_to_slot(take_slot(s), s);
}

void layout_place_reginfo(struct insec *s)
{
    struct slot *t = find_slot(s->obj, s->name);
    struct insec *first;
    size_t i;
    for (i = 0; i < REGINFO_SIZE - 4 && i < s->size; i++)
        layout_reginfo[i] |= s->data[i];
    if (!t)
        return;
    s->flags = 0;
    if (!t->nsecs) {
        s->obj = NULL;
        s->label = "REGINFO";
        add_to_slot(t, s);
        return;
    }
    add_contents(t->out, s->type, 0);
    first = t->secs[0];
    if (s->size > first->size) {
        first->grown += s->size - first->size;
        first->size = s->size;
    }
}

static struct insec common_section(int small)
{
    struct insec s = {0};
    s.name = small ? ".scommon" : "COMMON";
    s.label = "COMMON";
    s.type = SHT_NOBITS;
    s.flags = SHF_WRITE | SHF_ALLOC | (small ? SHF_MIPS_GPREL : 0);
    return s;
}

struct slot *layout_common_slot(const struct object *obj, int small)
{
    struct insec s = common_section(small);
    struct slot *t = find_slot(obj, s.name);
    if (!t)
        t = find_slot(obj, small ? ".sbss" : ".bss");
    if (!t)
        t = take_slot(&s);
    /* Its output section is of small data even if this one is not placed there
       in the end. */
    t->out->flags |= s.flags & SHF_MIPS_GPREL;
    return t;
}

static void place_common(struct symbol *c)
{
    struct insec *s = xmalloc(sizeof *s);
    *s = common_section(c->small);
    s->size = c->size;
    s->align = c->align;
    add_to_slot(layout_common_slot(c->obj, c->small), s);
    c->kind = SYM_SECTION;
    c->sec = s;
    c->value = 0;
}

/* What symbols of SIZE bytes are sorted by: those that fit into 1, 2, 4 and 8
   bytes come first, then the larger ones. */
static unsigned size_class(uint32_t size)
{
    return size > 8 ? 16 : size > 4 ? 8 : size > 2 ? 4 : size > 1 ? 2 : 1;
}

static int compare_commons(const void *a, const void *b)
{
    const struct symbol *x = *(struct symbol *const *)a, *y = *(struct symbol *const *)b;
    unsigned c = size_class(x->size), d = size_class(y->size);
    return c != d ? (c > d) - (c < d) : (x->index > y->index) - (x->index < y->index);
}

static void place_commons(void)
{
    struct symbol *s, **all = NULL;
    size_t i, n = 0;
    for (s = symbols; s; s = s->next)
        if (s->kind == SYM_COMMON) {
            all = grow(all, n, sizeof *all);
            s->index = (unsigned)n;
            all[n++] = s;
        }
    if (opt.sort_common && n)
        qsort(all, n, sizeof *all, compare_commons);
    for (i = 0; i < n; i++)
        place_common(all[i]);
    free(all);
}

/* Define the symbols of PROVIDE that something refers to that is not weak. */
static void provide(struct stmt *s)
{
    struct symbol *y;
    if (!s || s->kind != STMT_ASSIGN || !s->provide)
        return;
    y = sym_find(s->provide);
    if (y && y->kind == SYM_UNDEFINED && y->listed && y->bind != STB_WEAK) {
        s->sym = y;
        sym_assign(y);
        s->provide = NULL;
    }
}

void layout_place_own(void)
{
    const struct item *i;
    struct stmt *s;
    for (i = items; i; i = i->next) {
        provide(i->assign);
        if (i->out)
            for (s = i->out->stmts; s; s = s->next)
                provide(s);
    }
    if (!opt.relocatable || opt.force_common)
        place_commons();
}

/* The location counter, the output section it is in, whether anything has moved in this pass, and the place of
   the first expression in it that has no value, or whose value the location
   counter cannot take. */
static uint32_t dot;
static struct outsec *in;
static int changed;
static struct place failed;

/* What the values of this pass and their changes come to.  A pass like one before it means
   that there is no end. */
static uint64_t trace;

static void note(uint32_t v, int is_new)
{
    trace = (trace ^ v ^ (uint64_t)is_new << 32) * 0x100000001b3;
    changed |= is_new;
}

static void set(uint32_t *p, uint32_t v)
{
    note(v, *p != v);
    *p = v;
}

struct insec *layout_anchor(struct outsec *o)
{
    const struct stmt *s = o->stmts;
    struct slot *t;
    while (s && s->kind != STMT_SLOT)
        s = s->next;
    t = s ? s->slot : &o->rest;
    if (!t->nsecs) {
        struct insec *c = xcalloc(1, sizeof *c);
        c->label = "COMMON";
        c->type = SHT_NOBITS;
        c->align = 1;
        append_section(t, c);
        note(0, 1);
    }
    return t->secs[0];
}

/* What the value of S counts from. */
static void set_section(struct stmt *s, struct insec *sec)
{
    note(0, sec != s->sec);
    s->sec = sec;
}

static void no_value(struct place at)
{
    note(1, 0);
    if (!failed.file)
        failed = at;
}

static void check_values(void)
{
    if (failed.file)
        fatal("Could not evaluate expression at %s(%d)", failed.file, failed.line);
}

/* The value of E, or OTHER if it has none. */
static uint32_t eval(const struct expr *e, struct place at, uint32_t other)
{
    struct value v;
    if (expr_eval(e, dot, in, &v))
        return v.v;
    no_value(at);
    return other;
}

uint32_t layout_eval(const struct expr *e, struct place at)
{
    uint32_t v = eval(e, at, 0);
    check_values();
    return v;
}

static void assign(struct stmt *s)
{
    struct value v;
    if (s->provide)
        return;
    if (!expr_eval(s->expr, dot, in, &v)) {
        no_value(s->place);
        return;
    }
    if (s->sym) {
        set_section(s, v.sec);
        s->sym->sec = s->sec;
        set(&s->value, v.sec ? v.v - v.sec->addr : v.v);
        s->sym->value = s->value;
        s->sym->kind = v.sec ? SYM_OUTSEC : SYM_ABSOLUTE;
        return;
    }
    /* It only moves forward. */
    if (v.v < dot)
        no_value(s->place);
    else
        dot = v.v;
    set(&s->value, v.v);
}

/* Find the alignment of the slot T of O, and of O itself. */
static void align_slot(struct outsec *o, struct slot *t)
{
    size_t i;
    t->align = 1;
    for (i = 0; i < t->nsecs; i++)
        t->align = max_of(t->align, t->secs[i]->align);
    o->align = max_of(o->align, t->align);
}

static void align_outsec(struct outsec *o)
{
    const struct stmt *s;
    for (s = o->stmts; s; s = s->next)
        if (s->kind == STMT_SLOT)
            align_slot(o, s->slot);
    align_slot(o, &o->rest);
}

static void layout_slot(struct slot *t)
{
    size_t i;
    set(&t->addr, dot);
    for (i = 0; i < t->nsecs; i++) {
        struct insec *s = t->secs[i];
        dot = align_up(dot, s->align);
        set(&s->addr, dot);
        dot += s->size;
    }
    set(&t->size, dot - t->addr);
}

static void layout_outsec(struct outsec *o)
{
    struct overlay *v = o->overlay;
    struct stmt *s;
    uint32_t back = dot, end;
    if (v)
        dot = v->addr;
    if (o->has_overlay)
        dot = 0;
    else if (o->addr_expr)
        dot = eval(o->addr_expr, o->place, dot);
    else
        dot = align_up(dot, o->align);
    in = o;
    set(&o->addr, dot);
    in = NULL;
    set(&o->lma, o->at_expr ? eval(o->at_expr, o->place, o->lma) : o->addr);
    in = o;
    for (s = o->stmts; s; s = s->next) {
        set(&s->addr, dot);
        if (s->kind == STMT_ASSIGN) {
            assign(s);
        } else if (s->kind == STMT_DATA) {
            set(&s->value, eval(s->expr, s->place, 0));
            dot += s->width;
        } else if (s->kind == STMT_SLOT) {
            layout_slot(s->slot);
        }
        s->end = dot;
    }
    layout_slot(&o->rest);
    end = dot;
    dot = o->addr;
    in = NULL;
    set(&o->size, end - o->addr);
    if (v)
        v->end = max_of(v->end, end);
    dot = v ? back : end;
}

static void begin_overlay(struct overlay *v)
{
    v->addr = v->addr_expr ? eval(v->addr_expr, v->place, dot) : dot;
    dot = v->addr;
    v->end = v->addr;
}

uint32_t layout_end;

/* More passes than any layout that settles takes. */
#define MAX_PASSES 0x400000

void layout_run(void)
{
    const struct item *i;
    struct overlay *v = NULL;
    int passes = 0, next = 1;
    uint64_t seen = 0;
    for (i = items; i; i = i->next)
        if (i->out)
            align_outsec(i->out);
    do {
        changed = 0;
        failed.file = NULL;
        trace = 0;
        dot = 0;
        in = NULL;
        for (i = items; i; i = i->next) {
            if (i->assign) {
                assign(i->assign);
            } else if (i->begin) {
                v = i->begin;
                begin_overlay(v);
            } else if (i->end) {
                dot = v->end;
                v = NULL;
            } else {
                i->out->overlay = v;
                layout_outsec(i->out);
            }
        }
        if (changed && (++passes == MAX_PASSES || trace == seen))
            fatal("The addresses of the sections depend on each other");
        if (passes == next) {
            seen = trace;
            next *= 2;
        }
    } while (changed);
    layout_end = dot;
    check_values();
}
