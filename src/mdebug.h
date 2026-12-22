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

/* Add what has been merged to OUT, which is written to the file at OFFSET. */
void mdebug_finish(struct buf *out, uint32_t offset);

#endif
