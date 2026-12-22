/* The log of -debug: the steps of the link and the script as it has been read.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <time.h>

#include "expr.h"
#include "layout.h"
#include "link.h"
#include "log.h"
#include "msg.h"
#include "object.h"

static FILE *file;

void log_open(const char *path)
{
    if (file)
        return;
    file = create_file(path, "w");
    if (!file)
        fatal(57, "Could not open debug output file %s", path);
    /* The path of the program is not told. */
    fputs("argv[0]=\"\"\n", file);
}

void log_arguments(int n, char **args)
{
    int i;
    if (!file)
        return;
    fputs("\n\nProcess command line :\n\n", file);
    for (i = 0; i < n; i++)
        fprintf(file, "%s ", args[i]);
    fputs("\n\n", file);
}

void log_step(const char *next)
{
    static int before;
    int now;
    if (!file)
        return;
    now = (int)(clock() / (CLOCKS_PER_SEC / 1000));
    fprintf(file, "\n\n /***  %+9d ms (%d ms) %s ***/\n\n", now - before, now, next);
    before = now;
}

void log_undefined(const char *name)
{
    if (file)
        fprintf(file, "\n\nvoid %s(void){}; /* Fiddle code to satify link */\n", name);
}

static void write_section(const struct insec *s)
{
    if (s->obj)
        fprintf(file, "/* %s(%s) base = 0x%x size = 0x%x */\n", s->obj->name, s->name,
                (unsigned)s->addr, (unsigned)s->size);
    else
        fprintf(file, "/* %s */\n", s->label);
}

static void write_slot(const struct slot *t)
{
    size_t i;
    fprintf(file, "\t\t%s(", t->file_written ? t->file_written : "*");
    if (t->nexclude) {
        fputs("EXCLUDE_FILE(", file);
        for (i = 0; i < t->nexclude; i++)
            fprintf(file, "%s ", t->exclude_written[i]);
        fputc(')', file);
    }
    fprintf(file, "%s)\n", t->section);
    for (i = 0; i < t->nsecs; i++)
        write_section(t->secs[i]);
    fputc('\n', file);
}

static void write_assignment(const struct stmt *s)
{
    if (s->is_provide) {
        fprintf(file, "PROVIDE(%s, ", s->provide ? s->provide : s->sym->name);
        expr_write(s->expr, file);
        fputc(')', file);
        return;
    }
    fprintf(file, "%s = ", s->sym ? s->sym->name : ".");
    expr_write(s->expr, file);
    fputc(';', file);
}

static void write_statement(const struct stmt *s)
{
    switch (s->kind) {
    case STMT_ASSIGN:
        write_assignment(s);
        fputs(" \n", file);
        break;
    case STMT_SLOT:
        write_slot(s->slot);
        break;
    case STMT_DATA:
        fputs(s->width == 1 ? "BYTE(" : s->width == 2 ? "SHORT(" : s->width == 4 ? "LONG(" :
              "(S)QUAD(", file);
        expr_write(s->expr, file);
        fputs(") \n", file);
        break;
    case STMT_FILL:
        fprintf(file, "FILL(%d) \n", (int)s->value);
        break;
    }
}

/* What follows the statements of an output section or of an overlay. */
static void write_options(const char *region, int has_phdr, const struct phdr *p, uint32_t fill)
{
    /* Without one the last one goes on. */
    static const struct phdr *last;
    if (has_phdr)
        last = p;
    fputc(' ', file);
    if (region)
        fprintf(file, "> %s ", region);
    if (last)
        fprintf(file, ": %s ", last->name);
    if (fill)
        fprintf(file, "FILL(%d) ", (int)fill);
    fputs("\n\n", file);
}

static void write_outsec(const struct outsec *o)
{
    const struct stmt *s;
    fprintf(file, "%s ", o->name);
    if (o->addr_expr && !o->overlay)
        expr_write(o->addr_expr, file);
    fprintf(file, " %s%s: ", o->kind ? o->kind : "", o->kind ? " " : "");
    if (o->overlay) {
        fputs("AT(", file);
        expr_write(expr_number(o->lma), file);
        fputs(") ", file);
    } else if (o->at_expr) {
        fputs("AT(", file);
        expr_write(o->at_expr, file);
        fputs(") ", file);
    }
    fputs("{\n\n", file);
    if (o->load_start)
        write_statement(o->load_start);
    for (s = o->stmts; s; s = s->next)
        write_statement(s);
    if (o->load_stop)
        write_statement(o->load_stop);
    fputs(o->orphan ? "}\n" : "\n}\n", file);
    write_options(o->region, o->has_phdr, o->phdr, o->fill);
}

static void write_overlay(const struct overlay *v)
{
    fputs("OVERLAY", file);
    if (v->addr_expr)
        expr_write(v->addr_expr, file);
    fputs(" : ", file);
    if (v->no_cross_refs)
        fputs("NOCROSSREFS ", file);
    if (v->at_expr) {
        fputs("AT(", file);
        expr_write(v->at_expr, file);
        fputs(") ", file);
    }
    fputs("{ \n", file);
}

void log_statements(void)
{
    const struct item *i;
    if (!file)
        return;
    fputs(" ************                     Statements ************ \n", file);
    for (i = items; i; i = i->next) {
        if (i->begin) {
            write_overlay(i->begin);
        } else if (i->end) {
            fputc('}', file);
            write_options(i->end->region, i->end->has_phdr, i->end->phdr, i->end->fill);
        } else if (i->out) {
            write_outsec(i->out);
        } else if (!i->is_load_symbol) {
            write_assignment(i->assign);
            fputs(i->assign->is_provide ? " \n" : "\n\n", file);
        }
    }
    fputs(" ************             End of statements. ************ \n", file);
}
