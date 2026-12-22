/* Writing the output file.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef OUTPUT_H
#define OUTPUT_H

/* The output file if none is given. */
#define DEFAULT_OUTPUT "a.out"

void output_write(void);
/* Leave no output behind, not even an old one, unless it has been written. */
void output_discard(void);

/* Keep only the local symbols that are listed in the file PATH. */
void output_retain(const char *path);

#endif
