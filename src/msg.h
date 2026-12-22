/* Messages: warnings, errors and the place they are about.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef MSG_H
#define MSG_H

#include <stdio.h>

/* The version whose links are reproduced. */
#define VERSION "1.0.0.292"

#ifdef __GNUC__
#define NORETURN __attribute__((noreturn))
#else
#define NORETURN
#endif

/* The number of errors so far, which decides the exit status. */
extern int msg_errors;

/* A line of a file, or of no file when LINE is 0. */
struct place {
    const char *file;
    int line;
};

/* The place in the text being read: a line of a script, or the command
   line.  Messages are about it unless they are given another. */
extern struct place msg_place;

void warning(const char *fmt, ...);
void error(const char *fmt, ...);
/* An error that ends the program. */
NORETURN void fatal(const char *fmt, ...);

/* A link that cannot be carried out. */
NORETURN void internal_error(const char *text);

#endif
