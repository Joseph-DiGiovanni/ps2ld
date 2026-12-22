/* Writing the map file.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "map.h"
#include "msg.h"
#include "object.h"
#include "sym.h"
#include "util.h"

/* Write NAME, whose lines end like those of the map. */
static void put_name(FILE *f, const char *name)
{
    for (; *name; name++) {
        if (*name == '\n')
            putc('\r', f);
        putc(*name, f);
    }
}

/* A line of the map: NAME in the column of LEVEL. */
static void line(FILE *f, uint32_t addr, uint32_t size, uint32_t align, int level,
                 const char *name)
{
    fprintf(f, "%08x %08x %5x %*s", addr, size, align, level * 8, "");
    put_name(f, name);
    fputs("\r\n", f);
}

static void symbol(FILE *f, uint32_t addr, const struct symbol *y)
{
    int own = y->sec && !y->sec->obj;
    int by_other = opt.full_map && !own && y->kind != SYM_ABSOLUTE;
    line(f, addr, y->size, by_other ? (unsigned)y->other : y->align, 3, y->name);
}

static void slot(FILE *f, const struct slot *t, const char *name)
{
    size_t i, k;
    line(f, t->addr, t->size, t->align, 1, name);
    for (i = 0; i < t->nsecs; i++) {
        const struct insec *s = t->secs[i];
        line(f, s->addr, s->size, s->align, 2, s->obj ? s->obj->name : s->label);
        for (k = 0; k < s->nsyms; k++)
            symbol(f, sym_address(s->syms[k]) - s->syms[k]->ahead, s->syms[k]);
    }
}

static void list_symbol(struct symbol *y)
{
    struct insec *s = y->sec;
    s->syms = grow(s->syms, s->nsyms, sizeof *s->syms);
    s->syms[s->nsyms++] = y;
}

/* Add the symbol I of OBJ to those of S, which is the section that it is in. */
static void list_entry(const struct object *obj, unsigned i, struct insec *s)
{
    const unsigned char *p = obj->symtab + i * SYM_SIZE;
    const char *name = object_string(obj, get_le32(p));
    struct symbol *y = obj->globals[i];
    /* What something else has defined is listed too. */
    if (y && y->obj == obj && y->entry == i && y->sec == s && !y->script) {
        list_symbol(y);
        return;
    }
    if ((p[12] & 15) == STT_SECTION || !strcmp(name, "gcc2_compiled.") ||
        !strcmp(name, "__gnu_compiled_c"))
        return;
    y = xcalloc(1, sizeof *y);
    y->name = name;
    y->kind = SYM_SECTION;
    y->sec = s;
    y->value = get_le32(p + 4);
    y->size = get_le32(p + 8);
    y->other = p[13];
    list_symbol(y);
}

/* Add the symbols that OBJ defines in its sections, in its order.  One that is linked twice
   has them twice. */
static void list_all(const struct object *obj)
{
    struct insec *s;
    unsigned i;
    for (i = 0; i < obj->nsyms; i++)
        if (!obj->gone || !obj->gone[i])
            for (s = object_section(obj, get_le16(obj->symtab + i * SYM_SIZE + 14)); s; s = s->other)
                list_entry(obj, i, s);
}

/* Give each section the list of the symbols in it. */
static void collect_symbols(void)
{
    static int done;
    struct symbol *y;
    if (done)
        return;
    done = 1;
    if (opt.full_map) {
        size_t i;
        for (i = 0; i < nobjects; i++)
            if (object_has_symtab(objects[i]))
                list_all(objects[i]);
        for (y = symbols; y; y = y->next)
            if (y->sec && !y->sec->obj)
                list_symbol(y);
        return;
    }
    for (y = symbols; y; y = y->next)
        if (y->sec)
            list_symbol(y);
}

static void write_map(FILE *f)
{
    const struct item *i;
    const struct stmt *s;
    const struct symbol *y;
    int any = 0;
    fputs("Address  Size     Align Out     In      File    Symbol\r\n"
          "=================================================================\r\n", f);
    collect_symbols();
    for (y = symbols; y; y = y->next)
        if (y->kind == SYM_UNDEFINED) {
            if (!any)
                fputs("UNDEFINED\r\n", f);
            any = 1;
            fprintf(f, "%48s", "");
            put_name(f, y->name);
            fputs(" \r\n", f);
        }
    for (i = items; i; i = i->next) {
        const struct outsec *o = i->out;
        if (!o)
            continue;
        line(f, o->addr, o->size, o->align, 0, o->name);
        for (s = o->stmts; s; s = s->next)
            if (s->kind == STMT_SLOT)
                slot(f, s->slot, s->slot->section);
        slot(f, &o->rest, "<default>");
    }
    for (y = symbols; y; y = y->next)
        if (y->kind == SYM_ABSOLUTE)
            symbol(f, y->value, y);
}

void map_write(void)
{
    FILE *f = create_file(opt.map, "wb");
    if (!f)
        fatal(0, "Could not open map file %s", opt.map);
    write_map(f);
    fclose(f);
    input_overwrite(opt.map, NULL);
}
