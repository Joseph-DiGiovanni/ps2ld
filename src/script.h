/* Linker scripts: reading them into items and statements.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef SCRIPT_H
#define SCRIPT_H

#include "link.h"

int script_keyword(const char *word);

/* Read the script TEXT of FILE. */
void script_read(const char *file, const char *text);
/* Read the script used when none is given. */
void script_read_default(void);
/* Whether a script has been read. */
extern int script_seen;
/* Read TEXT, "NAME VALUE", as an assignment of -defsym. */
void script_defsym(const char *text);
/* Have output sections called ".NAME" that the scripts read later give no
   address at the address TEXT. */
void script_section_address(const char *name, const char *text);

#endif
