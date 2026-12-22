/* The debugging information of .stab sections.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef STABS_H
#define STABS_H

#include "link.h"
#include "util.h"

/* Whether an object has a .stab section that the script says nothing about.  Then those
   of all objects are merged. */
extern int stabs_wanted;

/* Whether stabs are merged, even if the script takes all of them and the output has none. */
int stabs_kept(void);
/* Whether there are merged stabs in the output. */
int stabs_any(void);

/* Merge the section S of stabs, whose contents P have been relocated, with those of the
   objects before it. */
void stabs_merge(struct insec *s, const unsigned char *p);

/* The stabs S with the table of relocations that follows that of T, or with the first one
   if T is NULL.  Those with the last one are S itself, behind which there is NULL. */
struct insec *stabs_table(struct insec *s, const struct insec *t);

/* The merged stabs and their strings. */
extern struct buf stabs;
extern struct strings stabs_strings;
/* Complete them. */
void stabs_finish(void);

#endif
