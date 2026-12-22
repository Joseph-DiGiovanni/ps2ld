/* What a link is made of: objects and their sections, symbols, and the
   output sections the script puts them in.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef LINK_H
#define LINK_H

#include <stddef.h>
#include <stdint.h>

#include "expr.h"
#include "msg.h"

struct options {
    const char *output;         /* the file to write */
    const char *map;            /* the map file, or NULL */
    const char *entry;          /* the entry point's symbol, or NULL */
    uint32_t gpsize;            /* the largest common in small data */
    int warn_once;              /* -warn-once */
    int relocatable;            /* -r */
    int strip_all;              /* -s */
    int strip_debug;            /* -S */
    int discard_locals;         /* -x */
    int overlays;               /* -sn-overlays */
    int collect;                /* -collect2 */
    int no_dtors;               /* -sn-no-dtors: -collect2 finds no destructors */
    int any_object;             /* -no-warn-mismatch: of any kind and machine */
    int discard_labels;         /* -X: the local symbols that begin with ".L" */
    int sort_common;
    int warn_common;
    int trace;
    int whole_archive;          /* for the inputs that follow */
    int keep_output;            /* -noinhibit-exec */
    int strip_data;             /* -strip-unused-data: data as well as functions */
    int strip_unused;
    int report_unused;
    int no_keep_memory;
    int force_common;           /* allocate commons even with -r */
    int keep_comment;           /* -comment */
    int full_map;               /* -sn-full-map */
    int strip_debug_lib;        /* -S-lib */
    int strip_all_lib;          /* -s-lib */
    int warn_stabs;
};
extern struct options opt;

struct slot;
struct outsec;

/* A section of an object, or memory the linker allocates itself: a
   common symbol or the register information. */
struct symbol;

/* A part of a section that is left out. */
struct cut {
    uint32_t start, size;       /* the bytes that go */
    uint32_t extent;            /* the size of the function, whose symbols go */
    struct symbol *own;         /* that of the function */
};

/* What a relocation is like where functions are left out. */
struct relinfo {
    uint32_t offset;            /* where it was, */
    unsigned number;            /* and which one */
    uint32_t low;               /* the low half that goes with a high one, */
    unsigned low_number;        /* and the number of its relocation */
    uint32_t high;              /* the high half that goes with a low one, */
    int no_high;                /* and whether there is none for its symbol */
    int moved;                  /* it goes before another one */
};

/* A table of relocations with the symbols that the object had when it was read. */
struct checked {
    unsigned index;             /* the section it is from */
    const unsigned char *rel;
    size_t nrel;
    const unsigned char *symtab;
    const char *strtab;
    size_t strsize;
};

/* No low half; sign-extended ones are never this. */
#define NO_LOW 0x10000u

struct insec {
    const char *name;
    struct object *obj;         /* NULL for one of the linker's own */
    const char *label;          /* what the map calls one of those */
    unsigned index;             /* in the object */
    uint32_t type, flags, size, align;
    int is_code;                /* by its header; names of a table have no flags */
    uint32_t full_size;         /* what it was before functions were left out */
    uint32_t grown;             /* how much of the size is behind the contents */
    const unsigned char *data;  /* NULL until they are read */
    unsigned rel_index;         /* the section with its relocations, or 0 */
    const unsigned char *rel;   /* the relocations of the object */
    size_t nrel;
    struct checked *checked;    /* those that count for finding what is used */
    size_t nchecked;
    int whole;                  /* its functions are cut out once it is relocated */
    struct relinfo *relinfo;    /* what leaving out functions changes for each
                                   of them, or NULL */
    const unsigned char *given_rel; /* the relocations before that, */
    size_t given_nrel;          /* and how many */
    unsigned char *dropped;     /* those that a relocatable output is without */
    struct insec *more;         /* of stabs, the same ones with the tables before this one, or
                                   of one of these the one with the next of them */
    struct insec *names;        /* of a table of overlays, the section with their names */
    struct insec *other;        /* the same one if it is linked twice, as names as well, or
                                   NULL */
    struct slot *slot;          /* where it is placed, or NULL */
    uint32_t addr;
    struct func **funcs;        /* the functions in it, for -strip-unused */
    size_t nfuncs;
    struct cut *cuts;           /* what that leaves out, in ascending order */
    size_t ncuts;
    struct symbol **syms;       /* the global symbols defined in it */
    size_t nsyms;
    const unsigned char *symtab;    /* what the table of symbols of the object was when it
                                       was relocated, */
    const char *strtab;             /* and its strings, */
    size_t strsize;                 /* so many */
};

/* The last offset in a file that can be reached. */
#define MAX_OFFSET 0x7fffffff
/* So many bytes are too many for the memory. */
#define TOO_LARGE 0x6bb40001
/* The most that can be asked for. */
#define MOST_MEMORY 0xffffffe0

/* A file that is read. */
struct file {
    const char *path;
    unsigned char *data;
    size_t size;
    size_t at;                  /* where reading goes on */
    const struct buf *output;   /* what there is of the output if that is this file */
};

struct rels {
    const unsigned char *rel;
    size_t n;
};

struct object {
    struct file *file;          /* that it is in, */
    size_t start;               /* from here on */
    const char *member;         /* its name in the archive, or NULL */
    const char *name;           /* how messages and the map name it */
    unsigned number;            /* how many there are up to it */
    int has_machine;            /* it is for a MIPS and not for no machine */
    int big_endian;             /* its headers and relocations are, but not its symbols */
    const unsigned char *headers;   /* its section headers */
    struct insec **secs;        /* by section index; NULL if not placed */
    unsigned nsecs;
    struct insec **placed;      /* its sections in the order of the output */
    size_t nplaced;
    unsigned names_index;       /* the section with the names of all, */
    const char *secnames;       /* and those */
    size_t secnames_size;
    const unsigned char *symtab;
    unsigned symtab_index;      /* the section it is from */
    int loaded;                 /* it is in memory for a message with -no-keep-memory */
    unsigned lost;              /* the section of its symbols or their strings that is not in
                                   memory any more, or 0 */
    unsigned *symbases;         /* if there are more, by section the number of the first
                                   symbol of each and 1, or 0, */
    unsigned *symused;          /* and how many of them define something */
    const unsigned char *given_symtab;  /* that before functions were left out */
    unsigned nsyms;
    unsigned nused;             /* the first of them that define something */
    const char *strtab;
    uint32_t gp;                /* its global pointer */
    size_t strsize;
    const unsigned char *local_symtab;  /* that with the local symbols of the output, */
    const char *local_strtab;           /* and its strings */
    size_t local_strsize;
    struct symbol **globals;    /* by symbol index, NULL for local ones */
    unsigned *locals;           /* the indexes of those in a relocatable output */
    unsigned char *gone;        /* which of those are left out, or NULL */
    struct rels *loose;         /* the relocations of sections that are not linked */
    size_t nloose;
    struct insec **stabs;       /* its sections of stabs, whatever their type */
    size_t nstabs;
    const unsigned char *mdebug;    /* its symbolic header */
    unsigned mdebug_index;          /* the section it is from */
    const unsigned char *mdebug_all;    /* all of that, once it has been read */
    const unsigned char *externals, *external_names;
    uint32_t external_names_size;   /* how many bytes of them are in the file */
    uint32_t nexternals;
    int mdebug_named;               /* its name is that of such a section, too */
};

extern struct object **objects;
extern size_t nobjects;

enum symkind {
    SYM_UNDEFINED,
    SYM_COMMON,                 /* not yet allocated: SIZE and ALIGN */
    SYM_SECTION,                /* VALUE bytes into SEC */
    SYM_OUTSEC,                 /* likewise, but assigned in OUT */
    SYM_ABSOLUTE
};

struct symbol {
    const char *name;
    struct symbol *hash_next, *next;
    enum symkind kind;
    uint32_t value, size, align;
    struct insec *sec;
    unsigned char bind, type, other;
    int small;                  /* a common of small data */
    int script;                 /* assigned in the script */
    unsigned references;        /* relocations that refer to it, and options */
    int reported;               /* it has been said not to be defined */
    int required;               /* it has to be found */
    unsigned entered;           /* the number of the assignment or the -u that
                                   made it one of the script or a required one */
    int needed;                 /* by what cannot be left out */
    unsigned since;             /* the number of the object that was read when it was new, or 0 */
    int removed;                /* it is not to be in the output */
    int only_mapped;            /* it is removed, but not from the map */
    uint32_t ahead;             /* what the map takes from its value */
    uint32_t shift;             /* how far down leaving out functions moved it */
    int listed;                 /* it is in the list of symbols */
    struct object *obj;         /* that defines it, or relocates with it first */
    unsigned wanted;            /* the number of those that relocations refer to, by when OBJ did */
    unsigned entry;             /* the symbol of that object that defines it */
    unsigned index;             /* in the output's symbol table */
    uint32_t debug_index, debug_file;   /* in the debugging information of its object */
    unsigned debug_done;
};

/* The input sections one file pattern and section pattern of the script
   take, in the order they are placed. */
struct slot {
    struct outsec *out;
    const char *file;           /* pattern, or NULL for any file */
    const char **exclude;       /* patterns of files left out */
    const char *file_written, **exclude_written;    /* both as the script has them */
    size_t nexclude;
    const char *section;        /* pattern; NULL for the sections of the
                                   output section's name that no slot
                                   takes */
    int keep;
    struct insec **secs;
    size_t nsecs;
    int has_small;              /* a section of small data is in it, or a small
                                   common was meant for it */
    uint32_t addr, size, align;
};

struct stmt {
    struct stmt *next;
    enum { STMT_ASSIGN, STMT_SLOT, STMT_DATA, STMT_FILL } kind;
    struct place place;
    /* An assignment.  A NULL symbol is the location counter. */
    struct symbol *sym;
    const char *provide;        /* the symbol of a PROVIDE, until it is wanted */
    int is_provide;
    struct expr *expr;          /* the value assigned, or of the data */
    struct slot *slot;
    unsigned width;             /* of data, in bytes */
    uint32_t value;             /* of data, a fill or the location counter */
    struct insec *sec;          /* what the value of a symbol counts from, or NULL */
    uint32_t addr, end;         /* the location counter before and after */
};

struct phdr {
    struct phdr *next;
    const char *name;
    uint32_t type, flags;
    uint32_t at;                /* its load address if it is not 0 */
    uint32_t offset, paddr;     /* in the file and in memory */
};

struct outsec {
    const char *name;
    struct expr *addr_expr, *at_expr;
    struct place place;
    struct stmt *stmts, **tail;
    struct stmt *load_start, *load_stop;    /* the symbols of its load address */
    struct slot rest;           /* for sections of its name */
    uint32_t fill;
    int noload;
    const char *kind, *region;  /* the type and the memory region that the script says */
    int orphan;                 /* not from the script */
    const struct object *named_by;  /* the object an orphan has its name from, or NULL */
    int has_phdr;               /* its program header is given: */
    struct phdr *phdr;          /* the last one named, or NULL for none */
    const struct outsec *like;  /* the output section of the script an orphan
                                   was placed after for its type and flags */
    struct overlay *overlay;
    unsigned part;              /* LAYOUT_PART when it was made */
    /* The result. */
    uint32_t type, flags, addr, lma, size, align;
    int filled;                 /* an input section was placed in it, */
    int has_data;               /* one with contents, */
    int has_values;             /* data of the script are */
    int mixed;                  /* they are not of one type */
    int has_nobits;             /* one without contents is, */
    int has_sections;           /* or one with contents */
    int anchored;               /* the script assigns something in it that is
                                   an address or not 0 */
    uint32_t offset;            /* in the file */
    unsigned index;             /* its section header, or 0 */
    uint32_t nrel, rel_offset;  /* its relocations in a relocatable file */
    int has_rels;               /* it has such, if maybe none that is left */
    const struct outsec *names; /* of tables of overlays, that with their names, or NULL */
};

struct overlay {
    struct place place;
    struct expr *addr_expr, *at_expr;
    int has_symbols;            /* those of the load addresses are assigned */
    int has_phdr;               /* the program header of what follows is given */
    struct phdr *phdr;
    uint32_t addr, lma, align, end;
    /* Only for the log: */
    int no_cross_refs;
    const char *region;
    uint32_t fill;
};

/* The script outside of output sections: assignments and output
   sections in the order they are laid out. */
struct item {
    struct item *next;
    struct stmt *assign;        /* or */
    struct outsec *out;
    struct overlay *begin, *end;    /* or the bounds of an overlay */
    int is_load_symbol;         /* the assignment is that of the load address of a section */
};
extern struct item *items;

extern struct phdr *phdrs;

#endif
