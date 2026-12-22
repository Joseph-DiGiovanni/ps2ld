/* The global symbols.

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

struct symbol *symbols;
static struct symbol **symbols_tail = &symbols;

static struct symbol **table;
static size_t table_size, count;

static void rehash(void)
{
    struct symbol **old = table, *s, *next;
    size_t size = table_size, i;
    table_size = size ? size * 2 : 1024;
    table = xcalloc(table_size, sizeof *table);
    for (i = 0; i < size; i++)
        for (s = old[i]; s; s = next) {
            unsigned h = str_hash(s->name) & (unsigned)(table_size - 1);
            next = s->hash_next;
            s->hash_next = table[h];
            table[h] = s;
        }
    free(old);
}

struct symbol *sym_find(const char *name)
{
    struct symbol *s;
    if (!table)
        return NULL;
    for (s = table[str_hash(name) & (unsigned)(table_size - 1)]; s; s = s->hash_next)
        if (!strcmp(s->name, name))
            return s;
    return NULL;
}

struct symbol *sym_get(const char *name)
{
    struct symbol *s = sym_find(name);
    unsigned h;
    if (s)
        return s;
    if (count++ == table_size)
        rehash();
    s = xcalloc(1, sizeof *s);
    s->name = name;
    s->bind = STB_GLOBAL;
    s->since = (unsigned)nobjects;
    h = str_hash(name) & (unsigned)(table_size - 1);
    s->hash_next = table[h];
    table[h] = s;
    return s;
}

/* Enter S in the list of symbols. */
static void list_symbol(struct symbol *s)
{
    if (s->listed)
        return;
    s->listed = 1;
    *symbols_tail = s;
    symbols_tail = &s->next;
}

/* The number of symbols of the script and of -u. */
static unsigned nentered;

void sym_require(const char *name)
{
    struct symbol *s;
    /* The location counter is always there. */
    if (!strcmp(name, "."))
        return;
    s = sym_get(name);
    if (!s->script && !s->required)
        s->entered = ++nentered;
    s->references++;
    s->required = 1;
    list_symbol(s);
}

void sym_remove_marked(void)
{
    struct symbol **p = &symbols;
    while (*p)
        if ((*p)->removed && !(*p)->only_mapped) {
            (*p)->index = 0;
            *p = (*p)->next;
        } else {
            p = &(*p)->next;
        }
    symbols_tail = p;
}

int sym_gone(const struct symbol *s)
{
    return s->removed && !s->only_mapped;
}

int sym_defined(const char *name)
{
    const struct symbol *s = sym_find(name);
    return s && s->kind != SYM_UNDEFINED && s->kind != SYM_COMMON && !sym_gone(s);
}

uint32_t sym_address(const struct symbol *s)
{
    return s->kind == SYM_SECTION || s->kind == SYM_OUTSEC ? s->sec->addr + s->value :
           s->kind == SYM_ABSOLUTE ? s->value : 0;
}

uint32_t output_address(const struct insec *s)
{
    return s->addr - (opt.relocatable && s->slot ? s->slot->out->addr : 0);
}

uint32_t sym_output_address(const struct symbol *s)
{
    if (opt.relocatable) {
        if (s->kind == SYM_SECTION)
            return output_address(s->sec) + s->value;
        if (s->kind == SYM_OUTSEC)
            return s->sec->addr - s->sec->slot->out->addr + s->value;
    }
    return sym_address(s);
}

int sym_value(const char *name, struct value *r)
{
    const struct symbol *s = sym_find(name);
    if (!s || (s->kind == SYM_UNDEFINED && !s->listed))
        return 0;
    r->v = sym_address(s) - s->ahead;
    r->sec = (s->kind == SYM_SECTION || s->kind == SYM_OUTSEC) && s->sec->slot ? s->sec : NULL;
    return 1;
}

int sym_kept(const struct symbol *s)
{
    return !s->removed;
}

int sym_strong(const char *name, struct value *r)
{
    const struct symbol *s = sym_find(name);
    return s && s->bind != STB_WEAK && sym_defined(name) && sym_value(name, r);
}

void sym_assign(struct symbol *s)
{
    list_symbol(s);
    if (!s->script)
        s->entered = ++nentered;
    s->script = 1;
    s->kind = SYM_ABSOLUTE;
    s->type = STT_OBJECT;
}

/* The place in the source of the definition of S.  Another one of its name before it in the
   same section counts instead unless that is weak or of an odd binding. */
static struct place first_place(const struct symbol *s)
{
    struct object *obj = s->kind == SYM_ABSOLUTE ? NULL : s->obj;
    uint32_t value = s->value;
    unsigned i;
    object_load_symbols(obj);
    for (i = 1; obj && s->sec && i < obj->nsyms; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        if (object_section(obj, get_le16(p + 14)) == s->sec && p[12] >> 4 <= STB_GLOBAL &&
            !strcmp(object_string(obj, get_le32(p)), s->name)) {
            value = get_le32(p + 4);
            break;
        }
    }
    return object_place(obj, s->sec, value);
}

static void multiply_defined(const struct symbol *s, struct object *obj,
                             const unsigned char *p)
{
    unsigned shndx = get_le16(p + 14);
    const struct insec *sec = shndx < obj->nsecs ? obj->secs[shndx] : NULL;
    uint32_t value = get_le32(p + 4);
    struct place first;
    warning_at(object_place(obj, sec, value), 19, "Symbol '%s' multiply defined.", s->name);
    first = first_place(s);
    if (s->script)
        warning_at(first, 0, "...First in assignment in script");
    else
        warning_at(first, 0, "...First in %s", s->obj->name);
    warning_at(object_place(obj, sec, value), 0, "...and now in %s.", obj->name);
}

/* Tell that OBJ has the common S, too. */
static void warn_common(const struct symbol *s, struct object *obj)
{
    warning_at(object_place(obj, 0, 0), 20, "Common symbol %s is multiply defined", s->name);
    object_load_symbols(s->obj);
    warning_at(object_place(s->obj, 0, 0), 0, "...First defined in %s", s->obj->name);
}

/* A definition of S in OBJ: the symbol at P of its symbol table. */
static void define(struct symbol *s, struct object *obj, const unsigned char *p)
{
    unsigned shndx = get_le16(p + 14);
    struct insec *sec = object_section(obj, shndx);
    if (opt.warn_common && s->kind == SYM_COMMON)
        warn_common(s, obj);
    if (s->small && p[12] >> 4 != STB_WEAK &&
        !(sec && (sec->flags & SHF_MIPS_GPREL || (sec->slot && sec->slot->has_small)))) {
        object_load_symbols(s->obj);
        warning_at(object_place(s->obj, 0, 0), 16,
                   "Symbol %s not defined in a small data section but could be short referenced.",
                   s->name);
        warning_at(object_place(obj, 0, 0), 0, "...Defined in %s", obj->name);
    }
    list_symbol(s);
    s->bind = p[12] >> 4;
    s->type = p[12] & 15;
    s->other = p[13];
    s->value = get_le32(p + 4);
    s->size = get_le32(p + 8);
    s->obj = obj;
    s->entry = (unsigned)((p - obj->symtab) / SYM_SIZE);
    s->sec = sec;
    s->kind = sec ? SYM_SECTION : SYM_ABSOLUTE;
}

/* A common S of OBJ: the symbol at P of its symbol table.  Of several the
   largest counts.
   One in small data takes the place of one that is not, whatever its size.
 */
static void add_common(struct symbol *s, struct object *obj, const unsigned char *p, int small)
{
    uint32_t align = get_le32(p + 4), size = get_le32(p + 8);
    if (obj->has_machine && size <= opt.gpsize)
        small = 1;
    if (!opt.relocatable || opt.force_common)
        layout_common_slot(obj, small)->has_small |= small;
    if (s->kind != SYM_UNDEFINED && s->kind != SYM_COMMON)
        return;
    if (opt.warn_common && s->kind == SYM_COMMON)
        warn_common(s, obj);
    if (!align && !small)
        for (align = 16; align > size; align /= 2)
            ;
    if (s->kind == SYM_COMMON && small <= s->small && size <= s->size)
        return;
    if (s->kind == SYM_COMMON && small < s->small) {
        if (opt.warn_common)
            warn_common(s, obj);
        internal_error("A common of small data cannot leave it");
    }
    list_symbol(s);
    s->kind = SYM_COMMON;
    s->bind = STB_GLOBAL;
    s->type = p[12] & 15;
    s->other = p[13];
    s->obj = obj;
    s->entry = (unsigned)((p - obj->symtab) / SYM_SIZE);
    s->small = small;
    s->size = size;
    s->align = align;
}

/* Whether the entry P of a symbol table is a symbol for other objects.  The
   sections are not, whatever their binding. */
static int is_global(const unsigned char *p)
{
    return p[12] >> 4 != STB_LOCAL && (p[12] & 15) <= STT_FUNC;
}

const unsigned char *sym_entry(const struct object *obj, unsigned i)
{
    static const unsigned char none[SYM_SIZE];
    return i < obj->nsyms ? obj->symtab + i * SYM_SIZE : none;
}

struct symbol *sym_of(const struct object *obj, unsigned i)
{
    const unsigned char *p = sym_entry(obj, i);
    if (p[12] >> 4 == STB_LOCAL)
        return NULL;
    if (obj->globals[i])
        return obj->globals[i];
    return (p[12] & 15) == STT_SECTION ? NULL : sym_find(object_string(obj, get_le32(p)));
}

void sym_add_object(struct object *obj)
{
    unsigned i;
    obj->globals = xcalloc(obj->nsyms, sizeof *obj->globals);
    for (i = 0; i < obj->nsyms; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14);
        struct symbol *s;
        if (!is_global(p))
            continue;
        s = sym_get(object_string(obj, get_le32(p)));
        /* One that is undefined is the one named so when something refers to it. */
        if (!object_symbol_counts(obj, i) || (shndx == SHN_UNDEF && !object_section(obj, shndx)) ||
            shndx == SHN_MIPS_SUNDEFINED)
            continue;
        obj->globals[i] = s;
        if (shndx == SHN_COMMON || (shndx == SHN_MIPS_SCOMMON && obj->has_machine)) {
            add_common(s, obj, p, shndx == SHN_MIPS_SCOMMON);
        } else if ((p[12] >> 4 != STB_GLOBAL && p[12] >> 4 != STB_WEAK) ||
                   (shndx != SHN_ABS && !object_section(obj, shndx))) {
            /* It is in nothing that is linked. */
        } else if (s->kind == SYM_UNDEFINED || s->kind == SYM_COMMON ||
                   (s->bind == STB_WEAK && p[12] >> 4 != STB_WEAK)) {
            define(s, obj, p);
        } else if (p[12] >> 4 != STB_WEAK) {
            multiply_defined(s, obj, p);
        }
    }
}

void sym_add_references(struct object *obj, const unsigned char *rel, size_t n)
{
    for (; n > 0; n--, rel += REL_SIZE) {
        unsigned sym = get_le32(rel + 4) >> 8;
        const unsigned char *p = obj->symtab + sym * SYM_SIZE;
        struct symbol *y;
        if (sym >= obj->nsyms || (!obj->globals[sym] && !is_global(p)))
            continue;
        if (!obj->globals[sym])
            obj->globals[sym] = sym_get(object_string(obj, get_le32(p)));
        y = obj->globals[sym];
        y->references++;
        /* It has to be defined if anything needs it that is not weak, whose symbol it is then. */
        if (y->kind == SYM_UNDEFINED && (!y->listed || y->bind == STB_WEAK)) {
            if (p[12] >> 4 != STB_WEAK)
                y->obj = NULL;
            y->bind = p[12] >> 4;
        }
        if (!y->obj) {
            static unsigned n;
            y->obj = obj;
            y->wanted = ++n;
        }
        list_symbol(y);
    }
}

