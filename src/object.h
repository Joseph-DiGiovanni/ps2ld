/* Input files: objects and archives.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef OBJECT_H
#define OBJECT_H

#include <stdio.h>

#include "link.h"
#include "msg.h"

/* Take the input file PATH as given on the command line or in the
   script: an object, an archive or a script.  Unless AGAIN, one that has
   been given is not taken again.  That of STARTUP comes first unless IN_GROUP. */
void input_file(const char *path, int again, int in_group);
/* Read the file before the others that is given later as PATH. */
void input_first(const char *path);
/* Take the file PATH if it is an archive. */
void input_archive(const char *path);
/* Take the library NAME of -l, looked for in the directories of -L. */
void input_library(const char *name);
/* Take the file PATH for an object of which nothing is used, and whether there was
   one. */
void input_just_symbols(const char *path);
extern int input_symbols;
/* The contents of the file PATH, sought in the directories, or NULL.  *FOUND
   is its full path. */
unsigned char *input_find(const char *path, char **found, size_t *size);
void input_add_directory(const char *dir);
/* Look in DIR instead of the current directory. */
void input_set_directory(const char *dir);
/* Between these an archive is searched again for what the others need. */
void input_start_group(void);
void input_end_group(void);
/* Take the members of the archives that define what is undefined. */
void input_search_archives(void);
/* Read the files taken. */
void input_read_all(void);
/* Add the object NAME of the linker itself, which is the SIZE bytes at DATA. */
void input_own(const char *name, unsigned char *data, size_t size);
/* Whether any file has been taken. */
int input_any(void);
/* The file PATH is written now.  OUTPUT is what there is of it, or NULL for all but its end.
   An input of that path is read from there. */
void input_overwrite(const char *path, const struct buf *output);

const char *object_string(const struct object *obj, uint32_t offset);
/* The section I of OBJ if it is one that can have symbols, or NULL. */
struct insec *object_section(const struct object *obj, unsigned i);
/* The name of the section I of OBJ, which is one it has. */
const char *object_section_name(const struct object *obj, unsigned i);
/* The string behind NAME in the names of the sections of OBJ, or NULL. */
const char *object_next_section_name(const struct object *obj, const char *name);
/* Read the SIZE bytes at OFFSET of OBJ, and how many of the last ones read this way are in
   the file.  The others are 0. */
extern size_t object_there;
const unsigned char *object_read(const struct object *obj, uint32_t offset, size_t size);
/* Whether S has the names of overlays by a link to a section of another type, which are neither
   read nor written. */
int object_is_empty(const struct insec *s);
/* How many bytes there is room for where the contents of sections are read to, or OWN_ROOM
   if there is memory for each. */
#define OWN_ROOM ((size_t)-1)
extern size_t object_room;
/* Read the contents of S, which is one of an object. */
const unsigned char *object_contents(const struct insec *s);
/* The contents of S if they are in memory as the names of the symbols or sections of its object,
   or NULL. */
const unsigned char *object_names(const struct insec *s);
/* The strings in the section that S links to, of which there are SIZE bytes.  The contents
   of S itself are at P. */
const char *object_linked_strings(const struct insec *s, const unsigned char *p, size_t *size);
/* Complain that there is no memory for the contents of S, and return zeros. */
const unsigned char *object_no_contents(const struct insec *s);
/* Read its relocations again. */
void object_read_relocs(struct insec *s);
/* Whether the symbol SYM of OBJ is one of those that define something, */
int object_symbol_counts(const struct object *obj, unsigned sym);
/* and its number in the table that it is from. */
unsigned object_table_symbol(const struct object *obj, unsigned sym);
/* The number that the symbol SYM of a relocation has among those of OBJ that are in the output:
   those of a table that only relocations use have the numbers of the others. */
unsigned object_own_symbol(const struct object *obj, unsigned sym);
/* The number of those that its table has by the size its header gives them. */
size_t object_count_relocs(const struct insec *s);
/* Read the symbols of OBJ again, which are not kept with -no-keep-memory.  They are as they
   were unless something has been written over them. */
void object_reread_symbols(struct object *obj);
/* Have them in memory, where they stay until they are read again. */
void object_load_symbols(struct object *obj);
/* Whether its table of symbols is one by its type and not only by its use. */
int object_has_symtab(const struct object *obj);
/* The place in the source of the byte OFFSET of section SEC of OBJ, for
   messages. */
struct place object_place(struct object *obj, const struct insec *sec, uint32_t offset);

/* The full path of PATH. */
char *full_path(const char *path);
/* Open the file PATH to be written, or return NULL. */
FILE *create_file(const char *path, const char *mode);
/* Remove the file PATH, but no directory. */
void remove_file(const char *path);
/* The pattern PATH as files are matched with it: one that begins with "." or ".." is
   for the current directory. */
const char *file_pattern(const char *path);
/* Whether PATTERN matches the name of a section.  Up to its first "*" case
   counts, and "?" is any character. */
int match_section(const char *pattern, const char *name);
/* Whether PATTERN matches the last components of PATH. */
int match_file(const char *pattern, const char *path);

#endif
