/* The log of -debug: the steps of the link and the script as it has been read.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef LOG_H
#define LOG_H

/* Write a log to PATH, unless there is one. */
void log_open(const char *path);

/* These do nothing without a log.  The N arguments ARGS of a response file are read: */
void log_arguments(int n, char **args);
/* A step has ended, and with NEXT begins the next one. */
void log_step(const char *next);
/* The script, with where the sections are. */
void log_statements(void);
/* The undefined symbol NAME is referred to. */
void log_undefined(const char *name);

#endif
