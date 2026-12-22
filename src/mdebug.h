/* The symbolic debugging information of .mdebug sections.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef MDEBUG_H
#define MDEBUG_H

#include "msg.h"
#include "util.h"

struct insec;
struct object;

/* Read the external symbols of the information of OBJ, whose header has been read. */
void mdebug_read_externals(struct object *obj);

/* Whether any object has symbolic debugging information. */
int mdebug_any(void);

/* Merge the symbolic debugging information of OBJ, whose sections have their addresses,
   with that of the objects before it. */
void mdebug_merge(struct object *obj);

/* How many sections of the output that makes, and the name of the number I. */
size_t mdebug_count(void);
const char *mdebug_name(size_t i);
/* Add the contents of that one to OUT, which is written to the file at OFFSET. */
void mdebug_finish(size_t i, struct buf *out, uint32_t offset);

/* Find the source line of OFFSET in the section SEC of OBJ.  *AT is
   left alone if OBJ has no such information. */
void mdebug_place(struct object *obj, const struct insec *sec, uint32_t offset,
                 struct place *at);

#endif
