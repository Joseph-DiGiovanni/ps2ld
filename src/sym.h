/* The global symbols.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef SYM_H
#define SYM_H

#include "link.h"

/* The symbols in the order they were first defined or needed by a
   relocation.  Others are not in the output. */
extern struct symbol *symbols;

/* The symbol NAME, made undefined if it is new. */
struct symbol *sym_get(const char *name);
/* Make NAME a symbol that has to be found. */
void sym_require(const char *name);
/* Take the symbols marked as removed out of the list. */
void sym_remove_marked(void);
/* The symbol NAME, or NULL. */
struct symbol *sym_find(const char *name);
int sym_defined(const char *name);

/* The address of a symbol that has one. */
uint32_t sym_address(const struct symbol *s);
/* The address of S and of a section in the output, where those of a
   relocatable file are relative to their sections. */
uint32_t sym_output_address(const struct symbol *s);
uint32_t output_address(const struct insec *s);
/* The value of the symbol NAME in an expression, which is 0 for a common that is
   not allocated and for an undefined symbol that something refers to.  Returns 0
   if it has none. */
int sym_value(const char *name, struct value *r);

/* Likewise if it is defined and is not weak. */
int sym_strong(const char *name, struct value *r);

/* Whether S is that of a function that is left out. */
int sym_gone(const struct symbol *s);
/* Whether S is in the symbols of the output.  One that is left out would be at -1,
   and so any that is there is left out too. */
int sym_kept(const struct symbol *s);

/* Make S a symbol of the script. */
void sym_assign(struct symbol *s);

/* The entry I of the symbol table of OBJ.  There are zeros behind its end. */
const unsigned char *sym_entry(const struct object *obj, unsigned i);

/* The global symbol that the entry I of the symbol table of OBJ means, or NULL
   if it is a local one or there is none of its name. */
struct symbol *sym_of(const struct object *obj, unsigned i);

/* Enter the global symbols of OBJ. */
void sym_add_object(struct object *obj);
/* Enter the symbols that the N relocations at REL of OBJ refer to. */
void sym_add_references(struct object *obj, const unsigned char *rel, size_t n);

#endif
