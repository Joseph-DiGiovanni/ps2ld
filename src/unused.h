/* Leaving out what nothing refers to.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef UNUSED_H
#define UNUSED_H

#include "link.h"

/* Enter the functions of OBJ, whose symbols have just been read, if it is to be found what
   is unused, */
void unused_add(struct object *obj);
/* and then complain about the relocations of S, which have just been read, that refer to
   nothing.  Returns 0 if they do not count.  Otherwise their references have been entered if
   IS_KNOWN says that they have symbols. */
int unused_check(struct insec *s, int is_known);
/* Find what is unused and leave it out or report it, as the options say. */
void unused_find(void);

/* Where the place OFFSET of S is after leaving out what is unused, and
   whether that is left out. */
uint32_t unused_moved(const struct insec *s, uint32_t offset);
/* The same for a place that is referred to: one in a function that is left out is where that
   began, even if its bytes stay for the alignment. */
uint32_t unused_place(const struct insec *s, uint32_t offset);
int unused_is_cut(const struct insec *s, uint32_t offset);
/* Take the relocations of S, which functions have been left out of, from the N at REL, which
   may be others than before. */
void unused_update(struct insec *s, const unsigned char *rel, size_t n);
/* What is left of the SIZE bytes DATA of S. */
unsigned char *unused_cut(const struct insec *s, const unsigned char *data, uint32_t size);

/* Once there are addresses, leave the commons that are where the last one of the same object
   would be, if that is left out, out of the symbols. */
void unused_hide_commons(void);

/* Keep the symbols listed in the file PATH. */
void unused_keep(const char *path);
#endif
