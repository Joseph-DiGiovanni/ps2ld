/* Placing input sections in output sections, and giving them addresses.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef LAYOUT_H
#define LAYOUT_H

#include "link.h"

/* With -sn-overlays the number of sections of overlays so far. */
extern unsigned layout_part;
struct outsec *layout_new_outsec(const char *name);
/* The first output section NAME, or NULL. */
struct outsec *layout_find(const char *name);

/* The register information of all objects. */
extern unsigned char layout_reginfo[];
/* Say there that the global pointer is GP. */
void layout_set_gp(uint32_t gp);

/* Whether the script has a slot for S. */
int layout_has_slot(const struct insec *s);
/* Put S in the slot that takes it. */
void layout_place(struct insec *s);
/* Add the registers that S says its object uses.  One section holds those of all
   objects: the first of the slot, which grows to the size of S. */
void layout_place_reginfo(struct insec *s);
/* The slot that takes the commons of OBJ, or those of small data. */
struct slot *layout_common_slot(const struct object *obj, int small);
/* Have the output section NAME even if nothing is in it. */
void layout_force(const char *name);
/* The commons that have been placed, in that order. */
extern struct symbol **layout_commons;
extern size_t layout_ncommons;
/* Place what the linker allocates itself. */
void layout_place_own(void);
/* What a symbol that is assigned an address in the output section O belongs to:
   the first thing its first slot takes, or a common of no size made for it as
   soon as something uses the location counter in O. */
struct insec *layout_anchor(struct outsec *o);
/* Work out the addresses. */
void layout_run(void);
/* The location counter behind them. */
extern uint32_t layout_end;

#endif
