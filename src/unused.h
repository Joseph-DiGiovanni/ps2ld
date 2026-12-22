/* Leaving out what nothing refers to.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef UNUSED_H
#define UNUSED_H

#include "link.h"

/* Whether it is to be found what is unused and the relocations of S count for that.  Those
   of tables of overlays and of stabs that are merged do not. */
int unused_counts(const struct insec *s);
/* If it is to be found what is unused, complain about the relocations of OBJ, which
   has just been read, that refer to nothing. */
void unused_check(const struct insec *s, size_t first);
/* Find what is unused and leave it out or report it, as the options say. */
void unused_find(void);

/* Where the place OFFSET of the code of OBJ is after leaving out what is unused, and
   whether that is left out.  Its sections are not told apart. */
uint32_t unused_moved(const struct object *obj, uint32_t offset);
int unused_is_cut(const struct object *obj, uint32_t offset);
/* Leave out the functions of S from its contents P, for which there have to be so many
   bytes.  Each is taken out by itself, and one of a negative size moves what is behind it
   up.  Returns how many are left. */
size_t unused_room(const struct insec *s);
uint32_t unused_cut(const struct insec *s, unsigned char *p);

#endif
