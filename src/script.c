/* Linker scripts: reading them into items and statements.

   The language is that of GNU linker scripts, less a few commands.  What
   can be done while the script is read is (files are taken, options set);
   the rest is kept in the order it was written, which is the order of the
   output, for the layout to go through.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "lex.h"
#include "msg.h"
#include "object.h"
#include "script.h"
#include "sym.h"
#include "util.h"

struct item *items;
static struct item **items_tail = &items;
struct phdr *phdrs;
int script_seen;

static void script_commands(void);

static struct region {
    struct region *next;
    const char *name;
} *regions;

/* Words that cannot be the names of symbols, files or sections. */
static const char *const keywords[] = {
    "ABSOLUTE", "ADDR", "ALIGN", "ASSERT", "AT", "BLOCK", "BYTE", "CONSTRUCTORS", "COPY",
    "CREATE_OBJECT_SYMBOLS", "DEFINED", "DSECT", "ENTRY",
    "EXCLUDE_FILE",
    "EXTERN", "FILEHDR", "FILL", "FLAGS", "FLOAT", "FORCE_COMMON_ALLOCATION", "GROUP", "HLL",
    "INCLUDE", "INFO", "INPUT", "KEEP", "LENGTH", "LOADADDR", "LONG", "MAP", "MAX", "MEMORY",
    "MIN", "NEXT", "NOCROSSREFS", "NOFLOAT", "NOLOAD",
    "NONE",
    "ORIGIN", "OUTPUT", "OUTPUT_ARCH", "OUTPUT_FORMAT", "OVERLAY", "PHDRS", "PROVIDE", "PT_DYNAMIC",
    "PT_INTERP", "PT_LOAD", "PT_NOTE", "PT_NULL", "PT_PHDR", "PT_SHLIB", "QUAD", "SEARCH_DIR",
    "SECTIONS", "SHORT", "SIZEOF", "SIZEOF_HEADERS", "SORT", "SQUAD", "STARTUP", "SYSLIB",
    "TARGET", "VERSION", "l", "len", "o", "org", "sizeof_headers",
};

static int compare_keyword(const void *a, const void *b)
{
    return strcmp(a, *(const char *const *)b);
}

int script_keyword(const char *word)
{
    return bsearch(word, keywords, ARRAY_SIZE(keywords), sizeof *keywords, compare_keyword) !=
           NULL;
}

/* Whether the current word is a name that is not a keyword. */
static int is_name(void)
{
    return lex_token == T_NAME && (lex_quoted || !script_keyword(lex_text));
}

static void expect(int token, const char *what)
{
    if (lex_token != token)
        fatal(0, "%s", what);
    lex_next();
}

static char *take_name(void)
{
    char *s = lex_text;
    lex_next();
    return s;
}

static int is_assignment(int token)
{
    return token == '=' || (token >= T_ADDSET && token <= T_SHRSET);
}

/* The operator an assignment operator combines the old value with. */
static int assignment_operator(int token)
{
    static const int ops[] = {'+', '-', '*', '/', '&', '|', T_SHL, T_SHR};
    return token == '=' ? 0 : ops[token - T_ADDSET];
}

static struct stmt *new_stmt(int kind)
{
    struct stmt *s = xcalloc(1, sizeof *s);
    s->kind = kind;
    s->place = msg_place;
    return s;
}

/* An assignment to NAME, whose operator is the current word. */
static struct stmt *assignment(const char *name)
{
    struct stmt *s = new_stmt(STMT_ASSIGN);
    int op = assignment_operator(lex_token);
    lex_next();
    if (strcmp(name, ".")) {
        s->sym = sym_get(name);
        sym_assign(s->sym);
    }
    s->expr = expr_parse();
    if (op)
        s->expr = expr_binary(op, expr_symbol(name), s->expr);
    if (lex_token != ';' && lex_token != ',')
        fatal(0, "Syntax error in assignment");
    s->place = msg_place;
    lex_next();
    return s;
}

static struct stmt *provide(void)
{
    struct stmt *s = new_stmt(STMT_ASSIGN);
    const char *name;
    lex_next();
    expect('(', "Missing (");
    if (!is_name())
        fatal(0, "PROVIDE's operand must be a name");
    name = take_name();
    expect('=', "Missing =");
    s->provide = name;
    s->is_provide = 1;
    s->expr = expr_parse();
    s->place = msg_place;
    expect(')', "Expecting )");
    if (lex_token != ';' && lex_token != ',')
        fatal(0, "Syntax error in PROVIDE");
    lex_next();
    return s;
}

static struct item *add_item(void)
{
    struct item *i = xcalloc(1, sizeof *i);
    *items_tail = i;
    items_tail = &i->next;
    return i;
}

static void add_stmt(struct outsec *o, struct stmt *s)
{
    *o->tail = s;
    o->tail = &s->next;
}

static int is_file_name(void)
{
    return is_name() || lex_token == T_FILE;
}

/* Whether the current word is a name or a pattern, which "*" and "?" are as
   well. */
static int is_pattern(void)
{
    return is_file_name() || lex_token == T_PATTERN || lex_token == '*' || lex_token == '?';
}

/* The pattern that is the current word. */
static const char *take_pattern(void)
{
    const char *s = lex_token == '*' ? "*" : lex_token == '?' ? "?" : lex_text;
    lex_next();
    return s;
}

static const char *file_name(const char *command)
{
    const char *s;
    lex_next();
    expect('(', "Missing (");
    if (!is_file_name())
        fatal(0, "%s operand must be a file name", command);
    s = take_name();
    expect(')', "Missing )");
    return s;
}

static int is_wildcard(const char *s)
{
    return strpbrk(s, "*?") != NULL;
}

/* One slot for the sections of files FILE that match SECTION. */
static void add_slot(struct outsec *o, const char *file, const char *section,
                     const char **exclude, size_t nexclude, int keep)
{
    struct stmt *s = new_stmt(STMT_SLOT);
    struct slot *t = xcalloc(1, sizeof *t);
    size_t i;
    t->out = o;
    t->file = file ? file_pattern(file) : NULL;
    t->exclude = xcalloc(nexclude + 1, sizeof *t->exclude);
    for (i = 0; i < nexclude; i++)
        t->exclude[i] = file_pattern(exclude[i]);
    t->exclude_written = xcalloc(nexclude + 1, sizeof *t->exclude_written);
    for (i = 0; i < nexclude; i++)
        t->exclude_written[i] = exclude[i];
    t->nexclude = nexclude;
    t->file_written = file;
    t->section = section;
    t->keep = keep;
    s->slot = t;
    add_stmt(o, s);
}

/* Read on over the comma that may be behind an item of a list. */
static void skip_comma(void)
{
    if (lex_token != ',')
        return;
    lex_next();
    if (lex_token == ')' || lex_token == ']' || lex_token == '}')
        fatal(0, "Missing item after comma");
}

/* The files of EXCLUDE_FILE. */
static void exclude_files(const char ***files, size_t *n)
{
    lex_next();
    expect('(', "Missing (");
    while (is_file_name() || lex_token == T_PATTERN) {
        const char *name = take_pattern();
        *files = grow(*files, *n, sizeof **files);
        (*files)[(*n)++] = name;
    }
    if (lex_token != ')')
        fatal(5, "Unexpected token");
    lex_next();
}

/* A list of section patterns up to CLOSE.  The FILE is taken for each of
   them. */
static void section_list(struct outsec *o, const char *file, int close, int keep)
{
    const char **exclude = NULL;
    size_t nexclude = 0;
    int take = file && !is_wildcard(file);
    while (lex_token != close) {
        const char *section;
        int sorted = lex_is("SORT");
        if (file && lex_is("EXCLUDE_FILE")) {
            exclude_files(&exclude, &nexclude);
            skip_comma();
            continue;
        }
        if (sorted) {
            lex_next();
            expect('(', "Missing (");
        }
        if (!is_pattern())
            fatal(0, "Illegal item in file name list");
        if (take)
            input_file(file, 0, 0);
        section = take_pattern();
        add_slot(o, file, section, exclude, nexclude, keep);
        if (sorted)
            expect(')', "Missing )");
        skip_comma();
    }
    lex_next();
}

static int is_input_spec(void)
{
    return is_pattern() || lex_token == '[' || lex_is("SORT");
}

/* FILE (SECTIONS) or [SECTIONS] */
static void input_spec(struct outsec *o, int keep)
{
    const char *file;
    int whole = is_name();      /* the name of a file may stand alone */
    if (lex_token == '[') {
        lex_next();
        section_list(o, NULL, ']', keep);
        return;
    }
    if (lex_is("SORT")) {
        lex_next();
        expect('(', "Missing (");
        if (lex_is("CONSTRUCTORS")) {
            /* There are none, whatever their order. */
            if (!keep)
                warning(22, "SORT(CONSTRUCTORS) illegal as a KEEP operand - ignored");
            lex_next();
            expect(')', "Missing )");
            return;
        }
        if (!is_pattern())
            fatal(0, "Illegal operand for SORT");
        file = take_pattern();
        expect(')', "Missing )");
    } else {
        file = take_pattern();
    }
    if (lex_token == '(') {
        lex_next();
        section_list(o, file, ')', keep);
    } else if (whole) {
        if (!is_wildcard(file))
            input_file(file, 0, 0);
        add_slot(o, file, "*", NULL, 0, keep);
    } else {
        fatal(35, "Expecting ( after file specification");
    }
}

/* Add the statement S for WIDTH bytes of data with the VALUE. */
static void add_data(struct outsec *o, struct stmt *s, unsigned width, struct expr *value)
{
    s->width = width;
    s->expr = value;
    add_stmt(o, s);
    o->has_data = o->has_values = 1;
}

static void data(struct outsec *o, unsigned width)
{
    struct stmt *s;
    struct expr *value;
    lex_next();
    expect('(', "Missing (");
    s = new_stmt(STMT_DATA);
    value = expr_parse();
    expect(')', "Expecting ) after operand");
    add_data(o, s, width, value);
}

static const struct {
    const char *name;
    unsigned width;
} data_commands[] = {
    {"BYTE", 1}, {"SHORT", 2}, {"LONG", 4}, {"QUAD", 8}, {"SQUAD", 8}
};

/* One statement of the output section O. */
static void section_stmt(struct outsec *o)
{
    size_t i;
    for (i = 0; i < ARRAY_SIZE(data_commands); i++)
        if (lex_is(data_commands[i].name)) {
            data(o, data_commands[i].width);
            return;
        }
    if (lex_token == ';') {
        lex_next();
    } else if (lex_is("PROVIDE")) {
        add_stmt(o, provide());
    } else if (lex_is("FILL")) {
        struct stmt *s = new_stmt(STMT_FILL);
        lex_next();
        expect('(', "Missing (");
        s->value = expr_parse_constant();
        expect(')', "Expecting ) after FILL operand");
        add_stmt(o, s);
    } else if (lex_is("KEEP")) {
        lex_next();
        expect('(', "Missing (");
        if (!is_input_spec())
            fatal(0, "Syntax error in section specification");
        input_spec(o, 1);
        expect(')', "Missing )");
    } else if (lex_is("CREATE_OBJECT_SYMBOLS")) {
        lex_next();
    } else if (lex_is("CONSTRUCTORS")) {
        lex_next();
    } else if (is_name() && is_assignment(lex_peek())) {
        const char *name = take_name();
        add_stmt(o, assignment(name));
    } else if (is_input_spec()) {
        input_spec(o, 0);
    } else {
        fatal(0, "Syntax error in section specification");
    }
}

static struct outsec *new_outsec(const char *name)
{
    struct outsec *o = layout_new_outsec(name);
    o->place = msg_place;
    return o;
}

static const char *memory_region(void)
{
    const struct region *r;
    lex_next();
    if (!is_name())
        fatal(0, "Expected memory spec after >");
    for (r = regions; r && strcmp(r->name, lex_text); r = r->next)
        ;
    if (!r)
        fatal(0, "%s is not a recognised memory region", lex_text);
    lex_next();
    return r->name;
}

/* What may follow the statements of an output section, in this order: its
   memory region, which has no effect and which those of an overlay have not, its
   program headers and its fill.  O is NULL for the overlay V, whose program header
   is that of what follows it. */
static void section_options(struct outsec *o, struct overlay *v, int in_overlay)
{
    if (lex_token == '>' && !in_overlay)
        *(o ? &o->region : &v->region) = memory_region();
    while (lex_token == ':') {
        struct phdr *p = NULL;
        lex_next();
        if (!lex_is("NONE")) {
            if (!is_name())
                fatal(0, "%s",
                      in_overlay ? "Program header name expected" : "Expected name after :");
            for (p = phdrs; p && strcmp(p->name, lex_text); p = p->next)
                ;
            if (!p)
                fatal(44, "%s is not a recognised program header", lex_text);
        }
        lex_next();
        if (o) {
            o->has_phdr = 1;
            o->phdr = p;
        } else {
            v->has_phdr = 1;
            v->phdr = p;
        }
    }
    if (lex_token == '=') {
        uint32_t fill;
        lex_next();
        fill = expr_parse_constant();
        *(o ? &o->fill : &v->fill) = fill;
    }
    if (lex_token == ',')
        lex_next();
}

static void section_body(struct outsec *o, int in_overlay)
{
    if (lex_token != '{')
        fatal(37, "Missing {");
    lex_next();
    while (lex_token != '}')
        section_stmt(o);
    lex_next();
    section_options(o, NULL, in_overlay);
}

/* Whether the current word, a parenthesis, begins the type of an output
   section.  All types mean that it is not loaded. */
static int begins_type(void)
{
    static const char *const types[] = {"NOLOAD", "DSECT", "COPY", "INFO", "OVERLAY"};
    size_t i;
    for (i = 0; i < ARRAY_SIZE(types); i++)
        if (lex_next_is(types[i]))
            return 1;
    return lex_peek() == ')';
}

/* An AT operand.  MESSAGE is that of a missing parenthesis. */
static void at_operand(struct expr **at, const char *message)
{
    lex_next();
    expect('(', "Missing (");
    *at = expr_parse();
    expect(')', message);
}

static void section_type(struct outsec *o)
{
    if (lex_token == '(') {
        int type = begins_type();
        lex_next();
        if (!type)
            fatal(0, "ScriptError in section type");
        if (lex_token != ')') {
            o->noload = 1;
            o->kind = lex_is("DSECT") ? "DEST" : lex_text;
            lex_next();
        }
        expect(')', "Missing )");
    }
}

/* The addresses of -Ttext, -Tdata and -Tbss. */
static struct {
    const char *name, *addr;
} addresses[] = {{".text", NULL}, {".data", NULL}, {".bss", NULL}};

void script_section_address(const char *name, const char *text)
{
    size_t i;
    for (i = 0; i < ARRAY_SIZE(addresses); i++)
        if (!strcmp(addresses[i].name + 1, name))
            addresses[i].addr = text;
}

/* The address given for SECTION, or NULL.  It is read only when it is used.
   TYPED sections cannot have one. */
static struct expr *given_address(const char *section, int typed)
{
    struct expr *e;
    size_t i;
    for (i = 0; i < ARRAY_SIZE(addresses); i++)
        if (!strcmp(addresses[i].name, section) && addresses[i].addr) {
            lex_push(xasprintf("Comamnd line %s address definition", section + 1),
                     addresses[i].addr);
            msg_place.line = 0;
            if (typed)
                fatal(42, "Syntax error in expression");
            e = expr_parse();
            if (lex_token != T_END)
                fatal(0, "Did not reach end of expression");
            lex_pop();
            return e;
        }
    return NULL;
}

/* The output section NAME: [ADDRESS] [(TYPE)] : [AT(LMA)] { ... } */
static void output_section(const char *name)
{
    struct outsec *o = new_outsec(name);
    const int typed = lex_token == '(' && begins_type();
    if (lex_token != ':' && !typed)
        o->addr_expr = expr_parse();
    else
        o->addr_expr = given_address(name, typed);
    section_type(o);
    expect(':', "Expecting :");
    if (lex_is("AT"))
        at_operand(&o->at_expr, "Missing ) after AT operand");
    add_item()->out = o;
    section_body(o, 0);
}

/* The assignments of the symbols that bound the sections of the overlay
   being read in the memory they are loaded to. */
static struct item *load_symbols, **load_symbols_tail = &load_symbols;

/* Add the symbol __load_WHICH_NAME of the overlay section O, where NAME is
   the section's name without its punctuation. */
static void load_symbol(struct outsec *o, const char *which)
{
    char *name = xasprintf("__load_%s_%s", which, o->name), *to = strchr(name + 7, '_') + 1;
    const char *from;
    struct item *i;
    struct stmt *s;
    if (opt.relocatable)
        return;
    i = xcalloc(1, sizeof *i);
    s = new_stmt(STMT_ASSIGN);
    for (from = to; *from; from++)
        if (*from == '_' || (*from >= '0' && *from <= '9') ||
            (lower(*from) >= 'a' && lower(*from) <= 'z'))
            *to++ = *from;
    *to = 0;
    s->sym = sym_get(name);
    sym_assign(s->sym);
    s->expr = expr_load_address(o->name, !strcmp(which, "stop"));
    i->assign = s;
    *(o->load_start ? &o->load_stop : &o->load_start) = s;
    i->is_load_symbol = 1;
    *load_symbols_tail = i;
    load_symbols_tail = &i->next;
}

static void overlay(void)
{
    struct overlay *v = xcalloc(1, sizeof *v);
    v->place = msg_place;
    v->has_symbols = !opt.relocatable;
    lex_next();
    if (lex_token != ':')
        v->addr_expr = expr_parse();
    expect(':', "Expected :");
    if (lex_is("NOCROSSREFS")) {
        v->no_cross_refs = 1;
        lex_next();
    }
    if (lex_is("AT"))
        at_operand(&v->at_expr, "Missing ) after AT operand)");
    expect('{', "Expected {");
    add_item()->begin = v;
    while (lex_token != '}') {
        struct outsec *o;
        if (!is_name())
            fatal(0, "Expected overlay section name");
        if (opt.overlays)
            layout_part++;
        o = new_outsec(take_name());
        add_item()->out = o;
        load_symbol(o, "start");
        /* With -sn-overlays each section begins with a number of its own. */
        if (opt.overlays)
            add_data(o, new_stmt(STMT_DATA), 4, expr_number(o->part));
        section_body(o, 1);
        load_symbol(o, "stop");
    }
    lex_next();
    add_item()->end = v;
    section_options(NULL, v, 0);
    *items_tail = load_symbols;
    while (*items_tail)
        items_tail = &(*items_tail)->next;
    load_symbols = NULL;
    load_symbols_tail = &load_symbols;
}

static void entry(void)
{
    lex_next();
    expect('(', "Missing (");
    if (!is_name())
        fatal(0, "Expecting name in ENTRY");
    opt.entry = lex_text;
    sym_require(lex_text);
    lex_next();
    expect(')', "Missing )");
}

static void sections(void)
{
    lex_next();
    expect('{', "Missing {");
    while (lex_token != '}') {
        if (lex_is("ENTRY")) {
            entry();
        } else if (lex_is("PROVIDE")) {
            add_item()->assign = provide();
        } else if (lex_is("OVERLAY")) {
            overlay();
        } else if (is_name()) {
            const char *name = take_name();
            if (is_assignment(lex_token))
                add_item()->assign = assignment(name);
            else
                output_section(name);
        } else {
            fatal(41, "Syntax error");
        }
    }
    lex_next();
}

static void memory_field(const char *const names[3], const char *what)
{
    if (!lex_is(names[0]) && !lex_is(names[1]) && !lex_is(names[2]))
        fatal(0, "Expected %s", what);
    lex_next();
    expect('=', "Missing =");
    expr_parse_constant();
}

/* The regions of memory.  Only their names count. */
static void memory(void)
{
    static const char *const origin[] = {"ORIGIN", "org", "o"};
    static const char *const length[] = {"LENGTH", "len", "l"};
    lex_next();
    expect('{', "Missing {");
    do {
        struct region *r;
        if (!is_name())
            fatal(0, "Expected name for memory region");
        for (r = regions; r; r = r->next)
            if (!strcmp(r->name, lex_text))
                fatal(0, "Memory region name replicated");
        r = xcalloc(1, sizeof *r);
        r->name = take_name();
        r->next = regions;
        regions = r;
        if (lex_token == '(') {
            if (lex_skip("rwxailRWXAIL!") != ')')
                fatal(0, "Unknown attribute specified");
            lex_next();
            lex_next();
        }
        expect(':', "Expected :");
        memory_field(origin, "ORIGIN");
        if (lex_token == ',')
            lex_next();
        memory_field(length, "LENGTH");
        skip_comma();
    } while (lex_token != '}');
    lex_next();
}

static void program_header(void)
{
    static const char *const types[] = {
        "PT_NULL", "PT_LOAD", "PT_DYNAMIC", "PT_INTERP", "PT_NOTE", "PT_SHLIB", "PT_PHDR"
    };
    struct phdr *p, **tail;
    size_t i;
    if (!is_name())
        fatal(0, "Expecting name in PHDRS list");
    for (tail = &phdrs; *tail; tail = &(*tail)->next)
        if (!strcmp((*tail)->name, lex_text))
            fatal(0, "Phdr name replication");
    p = xcalloc(1, sizeof *p);
    p->name = take_name();
    *tail = p;
    for (i = 0; i < ARRAY_SIZE(types) && !lex_is(types[i]); i++)
        ;
    if (i < ARRAY_SIZE(types)) {
        p->type = (uint32_t)i;
        lex_next();
    } else {
        p->type = expr_parse_constant();
    }
    while (lex_token != ';') {
        if (lex_is("FILEHDR") || lex_is("PHDRS")) {
            lex_next();
        } else if (lex_is("AT")) {
            lex_next();
            expect('(', "Missing (");
            p->at = expr_parse_constant();
            expect(')', "Expected ) after AT operand");
        } else if (lex_is("FLAGS")) {
            lex_next();
            expect('(', "Missing (");
            p->flags = expr_parse_constant();
            expect(')', "Missing ) after FLAGS operand");
        } else {
            fatal(0, "Unknown PHDRS qualifier specified");
        }
    }
    lex_next();
}

static void program_headers(void)
{
    lex_next();
    expect('{', "Missing {");
    while (lex_token != '}')
        program_header();
    lex_next();
}

/* A list of files, those of INPUT or of GROUP. */
static void file_list(const char *command, int is_group)
{
    lex_next();
    expect('(', "Missing (");
    if (is_group)
        input_start_group();
    while (lex_token != ')') {
        if (lex_token == '-') {
            /* -lNAME */
            if (!lex_next_behind('l') || lex_quoted || !is_file_name())
                fatal(0, "Illegal item in %s list", command);
            input_library(lex_text);
            lex_next();
        } else if (is_file_name()) {
            if (is_group)
                input_archive(lex_text);
            else
                input_file(lex_text, 1, 0);
            lex_next();
        } else {
            fatal(0, "Illegal item in %s list", command);
        }
        skip_comma();
    }
    lex_next();
    if (is_group)
        input_end_group();
}

static void extern_symbols(void)
{
    lex_next();
    expect('(', "Missing (");
    while (lex_token != ')') {
        if (!is_name())
            fatal(0, "EXTERN operands must be names");
        /* The symbol is all that follows the name to the end of the script. */
        sym_require(xstrdup(lex_rest()));
        lex_next();
        skip_comma();
    }
    lex_next();
}

static void no_cross_references(void)
{
    lex_next();
    expect('(', "Missing (");
    while (lex_token != ')') {
        if (!is_name())
            fatal(0, "NOCROSSREFS operands must be names");
        if (!layout_find(lex_text))
            fatal(0, "Unknown section specified in NOCROSSREFS list");
        lex_next();
        skip_comma();
    }
    lex_next();
}

static void include(void)
{
    size_t size;
    const char *path;
    unsigned char *text;
    lex_next();
    if (!is_file_name())
        fatal(0, "ProcessInclude file name expected");
    text = read_file(lex_text, &size);
    if (!text)
        fatal(0, "Could not open include file");
    /* Messages have it as it is written. */
    path = lex_text;
    if (opt.trace)
        printf("%s\n", path);
    lex_next();
    lex_push(path, file_text(text));
    script_commands();
    lex_pop();
}

/* A command that has a name for its operand and no effect. */
static void ignored_name(const char *command, int format)
{
    int quoted;
    lex_next();
    expect('(', "Missing (");
    if (!is_name())
        fatal(0, "%s operand must be a name", command);
    quoted = lex_quoted;
    lex_next();
    if (format && lex_token == ',') {
        int i;
        for (i = 0; i < 2; i++) {
            expect(',', "Missing ,");
            if (!is_name())
                fatal(0, quoted ? "%s's operands must be names" : "%s operand must be a name",
                      command);
            lex_next();
        }
    }
    if (lex_token != ')')
        fatal(0, format ? "Expecting ) after OUTPUT_FORMAT operand" : "Missing )");
    warning(format ? 23 : 24, "%s ignored", command);
    lex_next();
}

static void script_commands(void)
{
    static const char *const unsupported[] = {
        "HLL", "SYSLIB", "TARGET", "VERSION"
    };
    size_t i;
    while (lex_token != T_END) {
        for (i = 0; i < ARRAY_SIZE(unsupported); i++)
            if (lex_is(unsupported[i]))
                fatal(0, "%s not supported", unsupported[i]);
        if (lex_token == ';') {
            lex_next();
        } else if (lex_is("SECTIONS")) {
            sections();
        } else if (lex_is("MEMORY")) {
            memory();
        } else if (lex_is("PHDRS")) {
            program_headers();
        } else if (lex_is("ENTRY")) {
            entry();
        } else if (lex_is("INPUT")) {
            file_list("INPUT", 0);
        } else if (lex_is("GROUP")) {
            file_list("GROUP", 1);
        } else if (lex_is("STARTUP")) {
            input_first(file_name("STARTUP"));
        } else if (lex_is("SEARCH_DIR")) {
            input_add_directory(file_name("SEARCH_DIR"));
        } else if (lex_is("OUTPUT")) {
            const char *name = file_name("OUTPUT");
            if (!opt.output)
                opt.output = name;
        } else if (lex_is("MAP")) {
            const char *name = file_name("MAP");
            if (!opt.map)
                opt.map = name;
        } else if (lex_is("INCLUDE")) {
            include();
        } else if (lex_is("EXTERN")) {
            extern_symbols();
        } else if (lex_is("NOCROSSREFS")) {
            no_cross_references();
        } else if (lex_is("OUTPUT_FORMAT")) {
            ignored_name("OUTPUT_FORMAT", 1);
        } else if (lex_is("OUTPUT_ARCH")) {
            ignored_name("OUTPUT_ARCH", 0);
        } else if (lex_is("FLOAT") || lex_is("NOFLOAT")) {
            lex_next();
        } else if (lex_is("FORCE_COMMON_ALLOCATION")) {
            opt.force_common = 1;
            lex_next();
        } else if (lex_is("PROVIDE")) {
            add_item()->assign = provide();
        } else if (is_name()) {
            const char *name = take_name();
            if (!is_assignment(lex_token))
                fatal(0, "Expecting assignment operator");
            add_item()->assign = assignment(name);
        } else {
            fatal(41, "Syntax error");
        }
    }
}

void script_read(const char *file, const char *text)
{
    script_seen = 1;
    lex_push(file, text);
    script_commands();
    lex_pop();
}

void script_read_default(void)
{
    static const char text[] =
        "SECTIONS\n"
        "{\n"
        "  .reginfo 0 : { *(.reginfo) }\n"
        "  .init 0 : { *(.init) }\n"
        "  .text 0 : { *(.text) }\n"
        "  .fini 0 : { *(.fini) }\n"
        "  .rodata 0 : { *(.rodata) *(.rdata) }\n"
        "  .data 0 : { *(.data) }\n"
        "  .lit8 0 : { *(.lit8) }\n"
        "  .lit4 0 : { *(.lit4) }\n"
        "  .sdata 0 : { *(.sdata) }\n"
        "  .sbss 0 : { *(.sbss) *(.scommon) }\n"
        "  .bss 0 : { *(.bss) *(COMMON) }\n"
        "}\n";
    /* It stays the text being read, which messages are about. */
    lex_push("<Default Script>", text);
    script_commands();
}

void script_defsym(const char *text)
{
    /* The "=" needs no spaces and the ";" may be left out. */
    char *p = xmalloc(strlen(text) * 3 + 2), *to = p;
    for (; *text; text++) {
        if (*text == '=')
            *to++ = ' ';
        *to++ = *text;
        if (*text == '=')
            *to++ = ' ';
    }
    *to++ = ';';
    *to = 0;
    text = p;
    lex_push("Command line defsym", text);
    script_commands();
    lex_pop();
    msg_place = (struct place){"Command line defsym", 1};
}
