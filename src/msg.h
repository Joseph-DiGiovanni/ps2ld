/* Messages: warnings, errors and the place they are about.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef MSG_H
#define MSG_H

#include <stdio.h>

/* The version whose links are reproduced. */
#define VERSION "2.3.7.513"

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

/* The program's path, for the line that comes before the first message. */
extern const char *msg_program;
/* Print that line to F. */
void msg_banner(FILE *f);

/* CODE is the number of the message, or 0 for one that has none. */
void warning(int code, const char *fmt, ...);
void error(int code, const char *fmt, ...);
/* What the system said was wrong last, which some errors tell. */
enum { NO_SUCH_FILE = 2, NO_MEMORY = 8, NEGATIVE_SEEK = 131, NO_ACCESS = 998 };
extern int system_error;
void error_of_system(void);
/* An error that ends the program. */
NORETURN void fatal(int code, const char *fmt, ...);
void warning_at(struct place at, int code, const char *fmt, ...);
void error_at(struct place at, int code, const char *fmt, ...);
NORETURN void fatal_at(struct place at, int code, const char *fmt, ...);

/* A link that cannot be carried out. */
NORETURN void internal_error(const char *text);

#endif
