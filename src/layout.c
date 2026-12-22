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

unsigned layout_part;

struct outsec *layout_new_outsec(const char *name)
{
    struct outsec *o = xcalloc(1, sizeof *o);
    o->name = name;
    o->tail = &o->stmts;
    o->rest.out = o;
    o->align = 1;
    o->type = SHT_NOBITS;
    o->part = layout_part;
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
   register information counts, then that of an overlay, and that of the table of
   them and no bits last. */
static void add_contents(struct outsec *o, uint32_t type, uint32_t flags)
{
    static const uint32_t order[] = {
        SHT_NOBITS, SHT_STRTAB, SHT_DVP_OVERLAY_TABLE, SHT_PROGBITS, SHT_DVP_OVERLAY,
        SHT_MIPS_REGINFO
    };
    size_t i;
    o->mixed |= o->filled && o->type != type;
    for (i = ARRAY_SIZE(order); i-- > 0 && order[i] != o->type;)
        if (order[i] == type)
            o->type = type;
    o->filled = 1;
    o->has_nobits |= type == SHT_NOBITS;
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
    t->has_small |= (s->flags & SHF_MIPS_GPREL) != 0;
    if (s->type == SHT_PROGBITS || s->type == SHT_MIPS_REGINFO)
        t->out->has_data = t->out->has_sections = 1;
}

static int slot_matches_file(const struct slot *t, const struct object *obj)
{
    size_t i;
    if (!obj)
        return !t->nexclude && (!t->file || !strcmp(t->file, "*"));
    if (t->file && !match_file(t->file, obj->file->path))
        return 0;
    for (i = 0; i < t->nexclude; i++)
        if (match_file(t->exclude[i], obj->file->path))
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

/* What sections hold, in the order they are best laid out in. */
enum class { CLASS_CODE, CLASS_CONST, CLASS_DATA, CLASS_SDATA, CLASS_SBSS, CLASS_BSS };

/* Whether sections of TYPE are taken for ones without contents.  Those of the
   overlays of the vector units and their table are. */
static int is_empty(uint32_t type)
{
    return type != SHT_PROGBITS && type != SHT_MIPS_REGINFO;
}

static enum class classify(uint32_t type, uint32_t flags)
{
    if (flags & SHF_EXECINSTR)
        return CLASS_CODE;
    if (!(flags & SHF_WRITE))
        return CLASS_CONST;
    if (flags & SHF_MIPS_GPREL)
        return is_empty(type) ? CLASS_SBSS : CLASS_SDATA;
    return is_empty(type) ? CLASS_BSS : CLASS_DATA;
}

/* What the output sections before a place are. */
struct before {
    int over;                   /* one is not code */
    int data;                   /* one holds data that are not small, */
    int small_bss;              /* and one small data without contents */
};

/* Whether an orphan of class C goes before the output section O: once there is
   anything else the code is over, and once there are data the constants are. */
static int goes_before(enum class c, const struct outsec *o, const struct before *b)
{
    int small = (o->flags & SHF_MIPS_GPREL) != 0, nobits = !o->has_sections;
    int is_code = o->flags & SHF_EXECINSTR && !b->over;
    int is_writable = o->flags & SHF_WRITE && o->flags & SHF_ALLOC;
    int is_const = !is_writable && !b->data;
    /* One of small commons only has no flags of memory yet; code goes behind it. */
    if (!(o->flags & SHF_ALLOC) && (!small || c == CLASS_CODE))
        return 0;
    switch (c) {
    case CLASS_CODE:
        return !(o->flags & SHF_EXECINSTR);
    case CLASS_CONST:
        return !is_code && is_writable;
    case CLASS_DATA:
    case CLASS_SDATA:
        return !is_code && !is_const && (small || nobits);
    default:
        return !small && (nobits || b->small_bss);
    }
}

static void note_before(struct before *b, const struct outsec *o)
{
    uint32_t flags = b->over ? o->flags & ~(uint32_t)SHF_EXECINSTR : o->flags;
    b->data |= classify(o->type, flags) == CLASS_DATA;
    /* These do not have to be writable, and may be code. */
    b->small_bss |= o->flags & SHF_MIPS_GPREL && !o->has_sections;
    b->over |= !(o->flags & SHF_EXECINSTR);
}

/* The place for the orphan S among the classes. */
static struct item **place_by_class(const struct insec *s)
{
    enum class c = classify(s->type, s->flags);
    struct item **i, **end = NULL;
    struct before b = {0};
    for (i = &items; *i; i = &(*i)->next) {
        const struct outsec *o = (*i)->out;
        if (!o)
            continue;
        if (o->filled || o->flags) {
            if (goes_before(c, o, &b))
                return end ? end : &items;
            if (o->flags & SHF_ALLOC)
                note_before(&b, o);
        }
        end = &(*i)->next;
    }
    return c < CLASS_SBSS ? end : NULL;
}

/* An output section for S, which nothing in the script takes.  It goes
   after the first run of output sections of the script with the same type
   and flags, or after the first one S is a variant of by name.
   Without one it goes before the sections of the classes laid out after
   its own, or to the end.
 */
static struct outsec *add_orphan(const struct insec *s)
{
    const int is_forced = !s->obj && s->type == SHT_PROGBITS;
    struct outsec *o = layout_new_outsec(s->name);
    struct item *new = xcalloc(1, sizeof *new), **i, **at = NULL;
    static unsigned n;
    /* Those that overlay each other do not count. */
    if (s->type != SHT_DVP_OVERLAY && n++ == 100) {
        warning(25, "Lots of sections are not found in linker script. eg %s", s->name);
        n = 0;
    }
    o->orphan = 1;
    o->named_by = s->obj;
    new->out = o;
    for (i = &items; *i; i = &(*i)->next) {
        const struct outsec *p = (*i)->out;
        if (!p)
            continue;
        if ((s->obj || is_forced) && !p->orphan && p->filled && !p->mixed && p->type == s->type &&
            p->flags == s->flags)
        {
            if (!at)
                o->like = p;
            at = &(*i)->next;
        } else if (at) {
            break;
        }
    }
    for (i = &items; *i && !at; i = &(*i)->next)
        if ((*i)->out && is_variant(s, (*i)->out))
            at = &(*i)->next;
    if (!at)
        at = place_by_class(s);
    if (!at) {
        warning(26, "Unable to find a similar section to \"%s\". Adding it to end of link.",
                s->name);
        /* It is in no program header of the script. */
        o->has_phdr = 1;
    }
    if (!at)
        at = i;
    new->next = *at;
    *at = new;
    add_contents(o, s->type, s->flags);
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

int layout_has_slot(const struct insec *s)
{
    return find_slot(s->obj, s->name) != NULL;
}

void layout_place(struct insec *s)
{
    if (s->names)
        layout_place(s->names);
    add_to_slot(take_slot(s), s);
    if (s->names && !s->slot->out->names)
        s->slot->out->names = s->names->slot->out;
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

struct symbol **layout_commons;
size_t layout_ncommons;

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
    layout_commons = all;
    layout_ncommons = n;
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

/* Sections that are in the output even if nothing is in them. */
static struct insec **forced;
static size_t nforced;

void layout_force(const char *name)
{
    struct insec *s = xcalloc(1, sizeof *s);
    s->name = name;
    s->type = SHT_PROGBITS;
    forced = grow(forced, nforced, sizeof *forced);
    forced[nforced++] = s;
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
    while (nforced-- > 0)
        if (!layout_find(forced[nforced]->name))
            add_orphan(forced[nforced]);
}

/* The location counter, the output section it is in, whether anything has moved in this
   pass, and the place of the first expression in it that has no value, or whose value
   the location counter cannot take. */
static uint32_t dot;
static struct outsec *in;
static int changed;
/* The passes that are over. */
static int passes;
/* Whether the next pass moves something: the symbols of the load addresses of an
   overlay, which go by the names of its sections, are assigned before its size is known. */
static int changes;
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
        fatal_at(failed, 0, "Could not evaluate expression.");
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
        uint32_t value = v.sec ? v.v - v.sec->addr : v.v;
        if (in && (v.sec || value != s->value))
            in->anchored = 1;
        set_section(s, v.sec);
        s->sym->sec = s->sec;
        set(&s->value, value);
        s->sym->value = s->value;
        s->sym->kind = v.sec ? SYM_OUTSEC : SYM_ABSOLUTE;
        return;
    }
    /* It only moves forward, and stays where it is outside of a section. */
    if (v.v >= dot)
        dot = v.v;
    else if (in)
        no_value(s->place);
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
    /* The slot is aligned as a whole. */
    dot = align_up(dot, t->align);
    set(&t->addr, dot);
    for (i = 0; i < t->nsecs; i++) {
        struct insec *s = t->secs[i];
        if (!s->align)
            internal_error("The alignment of a section is zero");
        dot = align_up(dot, s->align);
        set(&s->addr, dot);
        dot += s->size;
    }
    set(&t->size, dot - t->addr);
}

/* What the last pass has assigned to the symbols of the load address of an output section
   that are not 0 puts something in it.  They go by its name. */
static void anchor_loaded(void)
{
    const struct item *i;
    const struct outsec *named;
    for (i = items; i; i = i->next)
        if (i->out && i->out->overlay && i->out->overlay->has_symbols) {
            named = layout_find(i->out->name);
            i->out->anchored |= named->lma || named->size;
        }
}

/* Whether O, of SIZE bytes, takes no memory and so is not in the address space. */
static int is_apart(const struct outsec *o, uint32_t size)
{
    return size && !(o->flags & SHF_ALLOC) && !o->has_nobits;
}

static void layout_outsec(struct outsec *o)
{
    struct overlay *v = o->overlay;
    struct stmt *s;
    uint32_t back = dot, end, lma;
    int apart = is_apart(o, o->size);
    if (v)
        dot = v->addr;
    if (o->addr_expr)
        dot = eval(o->addr_expr, o->place, dot);
    else if (apart)
        dot = 0;
    else
        dot = align_up(dot, o->align);
    in = o;
    set(&o->addr, dot);
    in = NULL;
    lma = v ? align_up(v->lma, o->align) : o->addr;
    set(&o->lma, o->at_expr ? eval(o->at_expr, o->place, o->lma) : lma);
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
    if (v && v->has_symbols && !o->orphan && o->size != end - o->addr && layout_find(o->name) == o)
        changes = 1;
    set(&o->size, end - o->addr);
    if (v) {
        v->lma = o->lma;
        if (!apart) {
            v->end = max_of(v->end, end);
            v->lma += o->size;
        }
    }
    dot = v || (apart && !o->addr_expr) ? back : end;
}

static void begin_overlay(struct overlay *v)
{
    struct value lma;
    v->addr = align_up(v->addr_expr ? eval(v->addr_expr, v->place, dot) : dot, v->align);
    dot = v->addr;
    v->lma = v->addr;
    /* That of a symbol alone counts from its section. */
    if (v->at_expr && expr_eval(v->at_expr, dot, NULL, &lma))
        v->lma = lma.v - (lma.sec ? lma.sec->addr : 0);
    v->end = v->addr;
}

static uint32_t slot_flags(const struct slot *t)
{
    uint32_t flags = t->has_small ? SHF_MIPS_GPREL : 0;
    size_t i;
    for (i = 0; i < t->nsecs; i++)
        flags |= t->secs[i]->flags;
    return flags;
}

/* Take back the flags of commons that ended up elsewhere, and count the
   data of the script. */
static void settle_flags(struct outsec *o)
{
    const struct stmt *s;
    if (o->has_values && (o->type == SHT_NOBITS || o->type == SHT_STRTAB ||
                          o->type == SHT_DVP_OVERLAY_TABLE))
        o->type = SHT_PROGBITS;
    if (o->orphan)
        return;
    o->flags = slot_flags(&o->rest) | (o->has_values ? SHF_ALLOC : 0);
    for (s = o->stmts; s; s = s->next)
        if (s->kind == STMT_SLOT)
            o->flags |= slot_flags(s->slot);
}

uint32_t layout_end;

/* More passes than any layout that settles takes. */
#define MAX_PASSES 0x400000

void layout_run(void)
{
    const struct item *i;
    struct overlay *v = NULL;
    int next = 1;
    uint64_t seen = 0;
    for (i = items; i; i = i->next)
        if (i->begin) {
            v = i->begin;
            v->align = 1;
        } else if (i->end) {
            v = NULL;
        } else if (i->out) {
            settle_flags(i->out);
            align_outsec(i->out);
            if (v)
                v->align = max_of(v->align, i->out->align);
        }
    do {
        changed = changes;
        changes = 0;
        failed.file = NULL;
        trace = (uint64_t)changed;
        if (passes)
            anchor_loaded();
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
            fatal(0, "The addresses of the sections depend on each other");
        if (passes == next) {
            seen = trace;
            next *= 2;
        }
    } while (changed);
    layout_end = dot;
    check_values();
}
