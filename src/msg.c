/* Messages: warnings, errors and the place they are about.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "msg.h"

int msg_errors;
struct place msg_place = {"Command line", 0};

/* Print one message at once. */
static void message(struct place at, const char *kind, const char *fmt, va_list ap)
{
    fflush(stdout);
    if (at.line)
        fprintf(stderr, "%s(%d) : %s", at.file, at.line, kind);
    else
        fprintf(stderr, "%s : %s", at.file, kind);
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
        message(place, kind, last, ap); \
        va_end(ap); \
        after; \
    }

MESSAGE(warning, "Warning : ", (const char *fmt, ...), fmt, msg_place, (void)0)
MESSAGE(error, "Error : ", (const char *fmt, ...), fmt, msg_place, msg_errors++)
NORETURN MESSAGE(fatal, "Fatal Error : ", (const char *fmt, ...), fmt, msg_place, exit(1))

void internal_error(const char *text)
{
    fflush(stdout);
    fprintf(stderr, "ps2ld : Internal Error : %s\n", text);
    exit(1);
}
