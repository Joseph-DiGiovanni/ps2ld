/* Relocating the contents of sections.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef RELOC_H
#define RELOC_H

#include "link.h"

/* Apply the relocations of S to its bytes at P. */
void relocate(struct insec *s, unsigned char *p);

#endif
