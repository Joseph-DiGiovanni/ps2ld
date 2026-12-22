/* The tables of constructors and destructors.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef COLLECT_H
#define COLLECT_H

/* Add an object with the symbols __CTOR_LIST__ and __DTOR_LIST__ of the tables of the
   functions that construct and destroy the static data of the files, if there are any. */
void collect_tables(void);

#endif
