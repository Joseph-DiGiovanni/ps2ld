/* ps2ld: a linker for the Emotion Engine of the PlayStation 2.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "collect.h"
#include "layout.h"
#include "map.h"
#include "msg.h"
#include "object.h"
#include "output.h"
#include "script.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

struct options opt;

static int verbose, stats;

/* Whether the files that follow are in a group. */
static int in_group;

static void usage(void)
{
    printf("ps2ld version " VERSION " @ %s\n", msg_program);
    printf("\nUsage : ps2ld [options] <files>\n");
}

static void print_version(void)
{
    printf("Version " VERSION " @ %s\n", msg_program);
}

/* What an option does. */
enum action {
    IGNORE, NOT_IMPLEMENTED, SET, CLEAR, HELP, PRINT_VERSION, START_GROUP, END_GROUP, OUTPUT, MAP, SCRIPT,
    ENTRY, UNDEFINED, GPSIZE, LIBRARY, LIBRARY_FILE, LIBRARY_PATH, PATH, DEFSYM, JUST_SYMBOLS,
    RETAIN, SECTION_ADDRESS,
};

/* How an option takes its operand.  All options can be written with one or
   two dashes. */
enum form {
    FLAG,                       /* -NAME */
    VALUE,                      /* -NAME OPERAND, -NAME=OPERAND */
    LETTER                      /* -NAME OPERAND, -NAMEOPERAND */
};

static const struct option {
    const char *name;
    enum form form;
    enum action action;
    int *flag;
} option_table[] = {
    {.name = "(", .action = START_GROUP}, {.name = "start-group", .action = START_GROUP},
    {.name = ")", .action = END_GROUP}, {.name = "end-group", .action = END_GROUP},
    {.name = "output", .form = VALUE, .action = OUTPUT},
    {.name = "Map", .form = VALUE, .action = MAP},
    {.name = "script", .form = VALUE, .action = SCRIPT},
    {.name = "entry", .form = VALUE, .action = ENTRY},
    {.name = "undefined", .form = VALUE, .action = UNDEFINED},
    {.name = "gpsize", .form = VALUE, .action = GPSIZE},
    {.name = "library", .form = VALUE, .action = LIBRARY_FILE},
    {.name = "library-path", .form = VALUE, .action = LIBRARY_PATH},
    {.name = "defsym", .form = VALUE, .action = DEFSYM},
    {.name = "just-symbols", .form = VALUE, .action = JUST_SYMBOLS},
    {.name = "retain-symbols-file", .form = VALUE, .action = RETAIN},
    {.name = "Ttext", .form = VALUE, .action = SECTION_ADDRESS},
    {.name = "Tdata", .form = VALUE, .action = SECTION_ADDRESS},
    {.name = "Tbss", .form = VALUE, .action = SECTION_ADDRESS},
    {.name = "help", .action = HELP},
    {.name = "v", .action = PRINT_VERSION}, {.name = "version", .action = PRINT_VERSION},
    {.name = "V", .action = PRINT_VERSION},
    {.name = "verbose", .action = SET, .flag = &verbose},
    {.name = "stats", .action = SET, .flag = &stats},
    {.name = "t", .action = SET, .flag = &opt.trace},
    {.name = "trace", .action = SET, .flag = &opt.trace},
    {.name = "M", .action = IGNORE}, {.name = "print-map", .action = IGNORE},
    {.name = "r", .action = SET, .flag = &opt.relocatable},
    {.name = "i", .action = SET, .flag = &opt.relocatable},
    {.name = "Ur", .action = SET, .flag = &opt.relocatable},
    {.name = "relocateable", .action = SET, .flag = &opt.relocatable},
    {.name = "d", .action = SET, .flag = &opt.force_common},
    {.name = "dc", .action = SET, .flag = &opt.force_common},
    {.name = "dp", .action = SET, .flag = &opt.force_common},
    {.name = "s", .action = SET, .flag = &opt.strip_all},
    {.name = "strip-all", .action = SET, .flag = &opt.strip_all},
    {.name = "S", .action = SET, .flag = &opt.strip_debug},
    {.name = "strip-debug", .action = SET, .flag = &opt.strip_debug},
    {.name = "x", .action = SET, .flag = &opt.discard_locals},
    {.name = "discard-all", .action = SET, .flag = &opt.discard_locals},
    {.name = "sort-common", .action = SET, .flag = &opt.sort_common},
    {.name = "warn-common", .action = SET, .flag = &opt.warn_common},
    {.name = "strip-unused", .action = SET, .flag = &opt.strip_unused},
    {.name = "report-unused", .action = SET, .flag = &opt.report_unused},
    {.name = "no-keep-memory", .action = SET, .flag = &opt.no_keep_memory},
    {.name = "N", .action = IGNORE}, {.name = "omagic", .action = IGNORE},
    {.name = "n", .action = IGNORE}, {.name = "nmagic", .action = IGNORE},
    {.name = "export-dynamic", .action = IGNORE}, {.name = "E", .action = IGNORE},
    {.name = "oformat", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "EL", .action = IGNORE}, {.name = "g", .action = IGNORE},
    {.name = "O", .action = IGNORE}, {.name = "qmagic", .action = IGNORE},
    {.name = "Qy", .action = IGNORE}, {.name = "collect2", .action = SET, .flag = &opt.collect},
    {.name = "X", .action = SET, .flag = &opt.discard_labels},
    {.name = "discard-locals", .action = SET, .flag = &opt.discard_labels},
    {.name = "no-warn-mismatch", .action = SET, .flag = &opt.any_object},
    {.name = "noinhibit-exec", .action = SET, .flag = &opt.keep_output},
    {.name = "whole-archive", .action = SET, .flag = &opt.whole_archive},
    {.name = "no-whole-archive", .action = CLEAR, .flag = &opt.whole_archive},
    {.name = "warn-constructors", .action = IGNORE}, {.name = "warn-multiple-gp", .action = IGNORE},
    {.name = "warn-once", .action = SET, .flag = &opt.warn_once}, {.name = "warn-section-align", .action = IGNORE},
    {.name = "cref", .action = IGNORE},
    {.name = "trace-symbol", .form = VALUE, .action = IGNORE},
    {.name = "assert", .form = VALUE, .action = IGNORE},
    {.name = "debug", .form = VALUE, .action = IGNORE},
    {.name = "EB", .action = NOT_IMPLEMENTED}, {.name = "Bdynamic", .action = NOT_IMPLEMENTED},
    {.name = "dy", .action = NOT_IMPLEMENTED}, {.name = "Bstatic", .action = NOT_IMPLEMENTED},
    {.name = "dn", .action = NOT_IMPLEMENTED}, {.name = "non_shared", .action = NOT_IMPLEMENTED},
    {.name = "Bsymbolic", .action = NOT_IMPLEMENTED}, {.name = "relax", .action = NOT_IMPLEMENTED},
    {.name = "shared", .action = NOT_IMPLEMENTED}, {.name = "Bshareable", .action = NOT_IMPLEMENTED},
    {.name = "split-by-file", .action = NOT_IMPLEMENTED},
    {.name = "task-link", .action = NOT_IMPLEMENTED},
    {.name = "traditional-format", .action = NOT_IMPLEMENTED},
    {.name = "embedded-relocs", .action = NOT_IMPLEMENTED},
    {.name = "architecture", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "auxiliary", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "format", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "filter", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "soname", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "rpath", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "rpath-link", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "dynamic-linker", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "split-by-reloc", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "version-script", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "wrap", .form = VALUE, .action = NOT_IMPLEMENTED},
    {.name = "o", .form = LETTER, .action = OUTPUT},
    {.name = "T", .form = LETTER, .action = SCRIPT},
    {.name = "e", .form = LETTER, .action = ENTRY},
    {.name = "u", .form = LETTER, .action = UNDEFINED},
    {.name = "G", .form = LETTER, .action = GPSIZE},
    {.name = "l", .form = LETTER, .action = LIBRARY},
    {.name = "L", .form = LETTER, .action = LIBRARY_PATH},
    {.name = "R", .form = LETTER, .action = JUST_SYMBOLS},
    {.name = "Y", .form = LETTER, .action = PATH},
    {.name = "y", .form = LETTER, .action = IGNORE},
    {.name = "z", .form = LETTER, .action = IGNORE},
    {.name = "A", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "b", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "c", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "f", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "F", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "h", .form = LETTER, .action = NOT_IMPLEMENTED},
    {.name = "m", .form = LETTER, .action = NOT_IMPLEMENTED},
};

/* The option ARG and the operand that is part of it, or NULL. */
static const struct option *find_option(const char *arg, const char **operand)
{
    const char *name = arg + (arg[1] == '-' ? 2 : 1), *equals = strchr(name, '=');
    size_t i;
    *operand = NULL;
    for (i = 0; i < ARRAY_SIZE(option_table); i++)
        if (!strcmp(name, option_table[i].name))
            return &option_table[i];
    if (equals)
        for (i = 0; i < ARRAY_SIZE(option_table); i++)
            if (option_table[i].form == VALUE &&
                strlen(option_table[i].name) == (size_t)(equals - name) &&
                !strncmp(name, option_table[i].name, (size_t)(equals - name))) {
                *operand = equals + 1;
                return &option_table[i];
            }
    for (i = 0; i < ARRAY_SIZE(option_table); i++)
        if (option_table[i].form == LETTER && *name == *option_table[i].name) {
            *operand = name + 1;
            return &option_table[i];
        }
    return NULL;
}

/* Read the script PATH, whose inputs are not those that -whole-archive is for. */
static void read_script(const char *path)
{
    const int whole = opt.whole_archive;
    size_t size;
    char *found;
    unsigned char *text = input_find(path, &found, &size);
    if (!text)
        fatal(31, "Could not find script file %s", path);
    opt.whole_archive = 0;
    script_read(found, file_text(text));
    opt.whole_archive = whole;
}

/* The operand of the option NAME, a decimal number. */
static uint32_t gpsize(const char *name, const char *operand)
{
    uint32_t n = 0;
    if (*operand < '0' || *operand > '9')
        fatal(0, "Illegal operand for option %s", name);
    for (; *operand >= '0' && *operand <= '9'; operand++)
        n = n * 10 + (uint32_t)(*operand - '0');
    return n;
}

static void apply(const struct option *o, const char *arg, const char *operand)
{
    switch (o->action) {
    case IGNORE:
        break;
    case NOT_IMPLEMENTED:
        fatal(0, "Option %s not implemented", arg);
    case SET:
        *o->flag = 1;
        break;
    case CLEAR:
        *o->flag = 0;
        break;
    case HELP:
        usage();
        break;
    case PRINT_VERSION:
        print_version();
        break;
    case START_GROUP:
        input_start_group();
        in_group = 1;
        break;
    case END_GROUP:
        input_end_group();
        in_group = 0;
        break;
    case OUTPUT:
        opt.output = operand;
        break;
    case MAP:
        opt.map = operand;
        break;
    case SCRIPT:
        read_script(operand);
        break;
    case ENTRY:
        opt.entry = operand;
        break;
    case UNDEFINED:
        sym_require(operand);
        break;
    case GPSIZE:
        opt.gpsize = gpsize(o->name, operand);
        break;
    case LIBRARY:
        input_library(operand);
        break;
    case LIBRARY_FILE:
        input_archive(operand);
        break;
    case LIBRARY_PATH:
        input_add_directory(operand);
        break;
    case PATH:
        input_set_directory(operand);
        break;
    case DEFSYM:
        script_defsym(operand);
        break;
    case JUST_SYMBOLS:
        input_just_symbols(operand);
        break;
    case RETAIN:
        output_retain(operand);
        break;
    case SECTION_ADDRESS:
        script_section_address(o->name + 1, operand);
        break;
    }
}

static void read_options(int argc, char **argv)
{
    int i;
    for (i = 0; i < argc; i++) {
        const char *arg = argv[i], *operand;
        const struct option *o;
        if (*arg != '-') {
            input_file(arg, 1, in_group);
            continue;
        }
        o = find_option(arg, &operand);
        if (!o)
            fatal(0, "Unrecognised option %s", arg);
        if (o->form != FLAG && !operand) {
            if (++i == argc)
                fatal(0, "Missing operand for option %s", arg);
            operand = argv[i];
        }
        apply(o, arg, operand);
    }
}

int main(int argc, char **argv)
{
    msg_program = argv[0];
    setvbuf(stderr, NULL, _IOFBF, BUFSIZ);
    opt.gpsize = 8;
    atexit(output_discard);
    read_options(argc - 1, argv + 1);
    if (!opt.output)
        opt.output = DEFAULT_OUTPUT;
    if (!script_seen)
        script_read_default();
    if (!input_any()) {
        error(38, "No input files");
        return 1;
    }
    input_read_all();
    input_search_archives();
    if (opt.collect)
        collect_tables();
    layout_place_own();
    if (opt.report_unused || opt.strip_unused)
        unused_find();
    layout_run();
    if (opt.map)
        map_write();
    output_write();
    if (msg_errors)
        return 1;
    if (verbose)
        printf("Linking complete\nMax allocated = 0x%08lx bytes\n", (unsigned long)memory_used);
    if (stats)
        printf("Maximum memory allocated = %lu Kbytes\n", (unsigned long)(memory_used / 1024));
    return 0;
}
