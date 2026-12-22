/* Messages: warnings, errors and the place they are about.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "msg.h"

int msg_errors;
struct place msg_place = {"Command line", 0};
const char *msg_program = "ps2ld";

/* Messages about another place leave none for those after them. */
static const struct place unknown_place = {"Unknown source file", 1};

void msg_banner(FILE *f)
{
    fprintf(f, "ps2ld " VERSION " @ %s\n", msg_program);
}

static void banner(void)
{
    static int done;
    if (!done)
        msg_banner(stderr);
    done = 1;
}

/* Print one message at once. */
static void message(struct place at, const char *kind, int code, const char *fmt, va_list ap)
{
    fflush(stdout);
    banner();
    if (at.line)
        fprintf(stderr, "%s(%d) : %s", at.file, at.line, kind);
    else
        fprintf(stderr, "%s : %s", at.file, kind);
    if (code)
        fprintf(stderr, "L%04d:", code);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* Define the function NAME for messages of KIND at PLACE, which does
   AFTER once the message is printed. */
#define MESSAGE(name, kind, params, last, place, after) \
    void name params \
    { \
        va_list ap; \
        va_start(ap, last); \
        message(place, kind, code, last, ap); \
        va_end(ap); \
        after; \
    }

MESSAGE(warning, "warning: ", (int code, const char *fmt, ...), fmt, msg_place, (void)0)
MESSAGE(warning_at, "warning: ", (struct place at, int code, const char *fmt, ...), fmt, at,
        msg_place = unknown_place)
MESSAGE(error, "error: ", (int code, const char *fmt, ...), fmt, msg_place, msg_errors++)
MESSAGE(error_at, "error: ", (struct place at, int code, const char *fmt, ...), fmt, at,
        (msg_place = unknown_place, msg_errors++))
NORETURN MESSAGE(fatal, "Fatal Error: ", (int code, const char *fmt, ...), fmt, msg_place,
                  exit(1))
NORETURN MESSAGE(fatal_at, "Fatal Error: ", (struct place at, int code, const char *fmt, ...),
                  fmt, at, exit(1))

void internal_error(const char *text)
{
    fflush(stdout);
    banner();
    fprintf(stderr, "ps2ld : Internal Error : %s\n", text);
    exit(1);
}
