/* Input files: objects and archives.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <unistd.h>
#endif

#include "elf.h"
#include "layout.h"
#include "mdebug.h"
#include "msg.h"
#include "object.h"
#include "script.h"
#include "stabs.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

struct object **objects;
size_t nobjects;

struct archive {
    const char *path;
    const unsigned char *data;
    size_t size;
    const unsigned char *index;     /* the offsets of the symbols' members */
    size_t nsyms;
    const char *names;              /* the symbols' names */
    size_t names_size;
    const char *long_names;
    size_t long_names_size;
    unsigned char *tried;           /* the symbols whose member has been wanted */
    uint32_t last;                  /* the offset of the last member taken */
};

static const char *directory = ".", **dirs;
static size_t ndirs;

static int is_separator(int c)
{
#ifdef _WIN32
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

/* The sizes of the buffer files are read through: usually, and at first after a seek. */
#define BUFFER_SIZE 4096
#define SMALL_BUFFER_SIZE 512

char *full_path(const char *path)
{
#ifdef _WIN32
    char *p = _fullpath(NULL, path, 0);
    return p ? p : xstrdup(path);
#else
    char *p, *from, *to;
    if (*path == '/') {
        p = xstrdup(path);
    } else {
        size_t size = 256;
        char *cwd = xmalloc(size);
        while (!getcwd(cwd, size))
            cwd = xrealloc(cwd, size *= 2);
        p = xasprintf("%s/%s", cwd, path);
        free(cwd);
    }
    /* Take out "." and "..", what is empty but at the end, and a dot that ends the name of
       a directory, or blanks and dots that end the last one. */
    for (from = to = p; *from;) {
        size_t n = strcspn(from + 1, "/"), left = n;
        if ((n == 0 && from[1]) || (n == 1 && from[1] == '.')) {
            ;
        } else if (n == 2 && from[1] == '.' && from[2] == '.') {
            while (to > p && *--to != '/')
                ;
        } else {
            if (from[n + 1])
                left -= from[n] == '.';
            else
                while (left && (from[left] == '.' || from[left] == ' '))
                    left--;
            memmove(to, from, left + 1);
            to += left + 1;
        }
        from += n + 1;
    }
    *to = 0;
    return p;
#endif
}

FILE *create_file(const char *path, const char *mode)
{
    char *full = full_path(path);
    FILE *f = fopen(full, mode);
    free(full);
    return f;
}

void remove_file(const char *path)
{
    char *full = full_path(path);
#ifdef _WIN32
    remove(full);
#else
    unlink(full);
#endif
    free(full);
}

const char *file_pattern(const char *path)
{
    char *dir;
    size_t n;
    if (path[0] != '.' || !(is_separator((unsigned char)path[1]) ||
                            (path[1] == '.' && is_separator((unsigned char)path[2]))))
        return path;
    dir = full_path(".");
    n = strlen(dir);
    for (;; path += 2)
        if (path[0] == '.' && path[1] == '.' && is_separator((unsigned char)path[2])) {
            path++;
            while (n && !is_separator((unsigned char)dir[--n]))
                ;
        } else if (path[0] != '.' || !is_separator((unsigned char)path[1])) {
            break;
        }
    path = xasprintf("%.*s/%s", (int)n, dir, path);
    free(dir);
    return path;
}

/* The character C of a pattern or a name behind a "*" as it is compared: the
   separators are equal, and an upper case letter is the character that has its
   last four bits in the column of the lower case ones, "A" and "Q" being "a". */
static int fold(int c)
{
    return c == '\\' ? '/' : c >= 'A' && c <= 'Z' ? 0x60 | (c & 15) : c;
}

/* The part of NAME behind its next separator, or NULL. */
static const char *next_component(const char *name)
{
    while (*name && fold(*name) != '/')
        name++;
    return *name ? name + 1 : NULL;
}

/* Whether PATTERN matches all of NAME, taken for the last components of a path.  "*"
   stands for a part of a component, or for the rest of one and any number of those
   behind it, and "?" is neither a separator nor a dot. */
static int match_components(const char *pattern, const char *name)
{
    const char *start;
    for (; *pattern && *pattern != '*'; pattern++, name++) {
        int c = fold((unsigned char)*name);
        if (!c || (*pattern == '?' ? c == '.' || c == '/' : fold((unsigned char)*pattern) != c))
            return 0;
    }
    if (!*pattern)
        return !*name;
    while (*pattern == '*')
        pattern++;
    for (start = name;; name++) {
        if (match_components(pattern, name))
            return 1;
        if (!*name)
            return 0;
        if (fold(*name) == '/')
            break;
    }
    if (name == start)
        return 0;
    for (name = next_component(name); name; name = next_component(name))
        if (match_components(pattern, name))
            return 1;
    return 0;
}

int match_section(const char *pattern, const char *name)
{
    for (; *pattern && *pattern != '*'; pattern++, name++)
        if (!*name || (*pattern != '?' && *pattern != *name))
            return 0;
    if (!*pattern)
        return !*name;
    if (!pattern[1])
        return 1;
    do
        if (match_components(pattern + 1, name))
            return 1;
    while (*name++);
    return 0;
}

int match_file(const char *pattern, const char *path)
{
    const char *p;
    for (p = path; *p; p++)
        if ((p == path || is_separator((unsigned char)p[-1])) && match_components(pattern, p))
            return 1;
    return 0;
}

const char *object_string(const struct object *obj, uint32_t offset)
{
    return offset < obj->strsize ? obj->strtab + offset : "";
}

struct insec *object_section(const struct object *obj, unsigned i)
{
    struct insec *s = i < obj->nsecs ? obj->secs[i] : NULL;
    return s && s->type != SHT_STRTAB ? s : NULL;
}

/* What there is outside of the names of sections. */
static const char no_name[] = "";
/* The name at -1, which the names follow. */
static const char before_names[] = "";

const char *object_section_name(const struct object *obj, unsigned i)
{
    uint32_t offset = get_le32(obj->headers + i * SHDR_SIZE);
    return offset < obj->secnames_size ? obj->secnames + offset :
           offset == 0xffffffff ? before_names : no_name;
}

const char *object_next_section_name(const struct object *obj, const char *name)
{
    size_t offset;
    if (!obj)
        return NULL;
    if (name == no_name)
        return no_name;
    offset = name == before_names ? 0 : (size_t)(name - obj->secnames) + strlen(name) + 1;
    return offset < obj->secnames_size ? obj->secnames + offset : no_name;
}

struct place object_place(struct object *obj, const struct insec *sec, uint32_t offset)
{
    struct place at = {obj ? "Unknown Source File" : "Unknown source file", 1};
    unsigned i;
    if (!obj)
        return at;
    for (i = 0; i < obj->nused; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        if ((p[12] & 15) == STT_FILE) {
            at.file = object_string(obj, get_le32(p));
            break;
        }
    }
    mdebug_place(obj, sec, offset, &at);
    return at;
}

void object_read_error(const struct object *obj)
{
    fatal(0, "Error reading from file %s", obj->path);
}

void object_rewind(struct object *obj)
{
    obj->in.next = obj->in.buffered = obj->in.chunk = 0;
}

/* Take N bytes from the stream IN of a file of SIZE bytes. */
static void take(struct stream *in, size_t n, size_t size)
{
    size_t some = n < in->buffered ? n : in->buffered;
    in->buffered -= some;
    n -= some;
    if (!in->chunk)
        in->chunk = BUFFER_SIZE;
    if (n >= in->chunk) {
        in->next += n - n % in->chunk;
        n %= in->chunk;
    }
    if (!n)
        return;
    in->buffered = size - in->next < in->chunk ? size - in->next : in->chunk;
    in->next += in->buffered;
    in->buffered -= n;
    in->chunk = BUFFER_SIZE;
}

const unsigned char *object_read(struct object *obj, uint32_t offset, size_t n)
{
    struct stream *in = &obj->in;
    size_t size = obj->output ? obj->output->len : obj->start + obj->size, at;
    in->buffered = 0;
    if (in->chunk)
        in->chunk = SMALL_BUFFER_SIZE;
    offset += (uint32_t)obj->start;
    if (offset <= MAX_OFFSET)
        in->next = offset;
    at = in->next;
    if (n && (at > size || n > size - at))
        object_read_error(obj);
    if (n)
        take(in, n, size);
    if (obj->output && n)
        return memcpy(xmalloc(n), obj->output->p + at, n);
    return obj->data - obj->start + (n ? at : 0);
}

/* How much of the text P of SIZE bytes is written while its file is open: whole blocks of
   characters, of which the end of a line is one. */
static size_t text_written(const unsigned char *p, size_t size)
{
    size_t i, n = 0, end = 0;
    for (i = 0; i < size; i++)
        if (p[i] != '\r' && ++n % 4096 == 0)
            end = i + 1;
    return end;
}

void object_overwrite(const char *path, const struct buf *output)
{
    static struct buf all;
    char *full = full_path(path);
    size_t i;
    for (i = 0; i < nobjects; i++) {
        if (strcmp(objects[i]->path, full))
            continue;
        if (!output && !all.p) {
            all.p = read_file(full, &all.len);
            all.len = text_written(all.p, all.len);
        }
        objects[i]->output = output ? output : &all;
    }
    free(full);
}

/* The bytes of the section with header SH. */
static const unsigned char *contents(struct object *obj, const unsigned char *sh)
{
    return object_read(obj, get_le32(sh + 16), get_le32(sh + 20));
}

const unsigned char *object_contents(const struct insec *s)
{
    return contents(s->obj, s->obj->headers + s->index * SHDR_SIZE);
}

/* The *SIZE bytes of strings at S.  The last one is ended if it is not. */
static const char *end_strings(const char *s, size_t *size)
{
    return *size && s[*size - 1] ? xstrndup(s, (*size)++) : s;
}

static const char *string_table(struct object *obj, const unsigned char *sh, size_t *size)
{
    const char *s = (const char *)contents(obj, sh);
    *size = get_le32(sh + 20);
    return end_strings(s, size);
}

/* The section that the header SH names, whose offset has 32 bits. */
static unsigned section_link(const unsigned char *sh)
{
    return get_le32(sh + 24) & 0x1fffffff;
}

const char *object_linked_strings(const struct insec *s, const unsigned char *p, size_t *size)
{
    unsigned link = section_link(s->obj->headers + s->index * SHDR_SIZE);
    *size = 0;
    if (link && link == s->index) {
        *size = s->size;
        return end_strings((const char *)p, size);
    }
    return link && link < s->obj->nsecs ?
           string_table(s->obj, s->obj->headers + link * SHDR_SIZE, size) : "";
}

static int is_stab(const struct insec *s)
{
    return !strcmp(s->name, ".stab");
}

static struct insec *new_section(struct object *obj, unsigned i, uint32_t type, uint32_t flags)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    struct insec *s = xcalloc(1, sizeof *s);
    s->obj = obj;
    s->index = i;
    s->name = object_section_name(obj, i);
    s->type = type;
    s->flags = flags;
    s->size = get_le32(sh + 20);
    s->align = get_le32(sh + 32);
    return s;
}

/* Whether NAME is a section of which only the first is linked, */
static int is_once(const char *name)
{
    return !strncmp(name, ".gnu.linkonce", 13);
}

/* and whether there has been one. */
static int is_repeated(const char *name)
{
    static struct strings once;
    if (!is_once(name))
        return 0;
    if (strings_has(&once, name))
        return 1;
    strings_put(&once, name);
    return 0;
}

/* Whether a section is a comment, which is not linked without -comment. */
static int is_unwanted(uint32_t type, const char *name)
{
    return !opt.keep_comment && !strcmp(name, ".comment") &&
           (type == SHT_PROGBITS || type == SHT_NOBITS || type == SHT_DVP_OVERLAY_TABLE);
}

static void add_section(struct object *obj, unsigned i, const unsigned char *sh, const char *name)
{
    struct insec *s;
    uint32_t type = get_le32(sh + 4);
    unsigned link = section_link(sh);
    int is_linked = type == SHT_PROGBITS || type == SHT_NOBITS || type == SHT_DVP_OVERLAY_TABLE ||
                    type == SHT_DVP_OVERLAY || type == SHT_MIPS_REGINFO;
    if (!is_linked && strcmp(name, ".stab"))
        return;
    if (is_repeated(name))
        return;
    if (is_unwanted(type, name))
        return;
    s = new_section(obj, i, type, get_le32(sh + 8) & SHF_KNOWN);
    /* Stabs of any type are merged if there are any that are linked. */
    if (is_stab(s)) {
        obj->stabs = grow(obj->stabs, obj->nstabs, sizeof *obj->stabs);
        obj->stabs[obj->nstabs++] = s;
    }
    if (!is_linked)
        return;
    obj->secs[i] = s;
    if (type == SHT_DVP_OVERLAY_TABLE && link && link < obj->nsecs) {
        s->names = new_section(obj, link, SHT_STRTAB, 0);
        if (link != i)
            obj->secs[link] = s->names;
    }
}

/* The number of entries of the table with header SH, which are SIZE bytes. */
static unsigned count_entries(const unsigned char *sh, unsigned size)
{
    uint32_t entsize = get_le32(sh + 36);
    return get_le32(sh + 20) / (entsize ? entsize : size);
}

/* The number of relocations in the table with header SH of OBJ.  If that says that they are
   smaller there are more of them, which are zeros. */
static size_t count_relocs(const struct object *obj, const unsigned char *sh)
{
    size_t n = count_entries(sh, REL_SIZE), there = get_le32(sh + 20) / REL_SIZE;
    return n < there || get_le32(sh + 20) <= obj->size ? n : there;
}

/* Count the symbols of OBJ that its table with the header SH says it has. */
static void count_used(struct object *obj, const unsigned char *sh)
{
    obj->nused = count_entries(sh, SYM_SIZE);
    if (obj->nused > obj->nsyms)
        obj->nused = obj->nsyms;
}

/* The table of symbols of OBJ with the header SH, whose number goes to N.  A part of one at
   its end goes on in zeros. */
static const unsigned char *symbol_table(struct object *obj, const unsigned char *sh, unsigned *n)
{
    const unsigned char *p = contents(obj, sh);
    uint32_t size = get_le32(sh + 20);
    *n = size / SYM_SIZE;
    return size % SYM_SIZE ? memcpy(xcalloc((size_t)++*n, SYM_SIZE), p, size) : p;
}

/* Take the section I of OBJ as its table of symbols. */
static void read_symtab(struct object *obj, unsigned i)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    unsigned link = section_link(sh);
    obj->symtab_index = i;
    obj->symtab = symbol_table(obj, sh, &obj->nsyms);
    obj->strsize = 0;
    if (link < obj->nsecs)
        obj->strtab = string_table(obj, obj->headers + link * SHDR_SIZE, &obj->strsize);
}

/* Append the first N symbols of OTHER, which are from the table in the section I, to those of
   OBJ, with their strings. */
static void append_symbols(struct object *obj, const struct object *other, unsigned i, unsigned n)
{
    unsigned char *all = xcalloc((size_t)obj->nsyms + n + 1, SYM_SIZE);
    char *strings;
    unsigned k;
    if (obj->nsyms)
        memcpy(all, obj->symtab, (size_t)obj->nsyms * SYM_SIZE);
    strings = xmalloc(obj->strsize + other->strsize + 1);
    memcpy(strings, obj->strtab ? obj->strtab : "", obj->strsize);
    memcpy(strings + obj->strsize, other->strtab ? other->strtab : "", other->strsize);
    for (k = 0; k < n; k++) {
        unsigned char *p = all + (size_t)(obj->nsyms + k) * SYM_SIZE;
        uint32_t name = get_le32(other->symtab + (size_t)k * SYM_SIZE);
        memcpy(p, other->symtab + (size_t)k * SYM_SIZE, SYM_SIZE);
        put_le32(p, name < other->strsize ? (uint32_t)obj->strsize + name : 0xffffffff);
    }
    if (!obj->symbases) {
        obj->symbases = xcalloc(obj->nsecs, sizeof *obj->symbases);
        obj->symused = xcalloc(obj->nsecs, sizeof *obj->symused);
    }
    obj->symbases[i] = obj->nsyms + 1;
    obj->symtab = all;
    obj->strtab = strings;
    obj->strsize += other->strsize;
    obj->nsyms += n;
}

/* Append the symbols of the table in the section I to those of OBJ. */
static void add_symtab(struct object *obj, unsigned i)
{
    struct object other = *obj;
    read_symtab(&other, i);
    count_used(&other, obj->headers + i * SHDR_SIZE);
    obj->in = other.in;
    append_symbols(obj, &other, i, other.nsyms);
    obj->symused[i] = other.nused;
}

/* Take the section I of OBJ, which is no table of symbols by its type, as one for the
   relocations that are linked to it.  It defines nothing. */
static void add_linked(struct object *obj, unsigned i)
{
    const unsigned before = obj->nsyms;
    struct object other = *obj;
    read_symtab(&other, i);
    obj->in = other.in;
    append_symbols(obj, &other, i, other.nsyms);
    obj->globals = xrealloc(obj->globals, ((size_t)obj->nsyms + 1) * sizeof *obj->globals);
    memset(obj->globals + before, 0, (obj->nsyms - before) * sizeof *obj->globals);
}

/* Read the symbols of OBJ, which are usually in one table. */
static void read_symbol_tables(struct object *obj)
{
    unsigned i;
    int any = 0;
    for (i = 0; i < obj->nsecs; i++) {
        if (get_le32(obj->headers + i * SHDR_SIZE + 4) != SHT_SYMTAB)
            continue;
        if (any) {
            add_symtab(obj, i);
            continue;
        }
        read_symtab(obj, i);
        count_used(obj, obj->headers + i * SHDR_SIZE);
        any = 1;
    }
}

/* The section with the symbols for the relocations with the header SH.  One that there is not
   is like the first. */
static unsigned symbols_link(const struct object *obj, const unsigned char *sh)
{
    unsigned link = section_link(sh);
    return link < obj->nsecs || !obj->symtab_index ? link : 0;
}

/* Whether the table of relocations with the header SH is for symbols of OBJ.  They are
   those from *BASE on. */
static int has_symbols(const struct object *obj, const unsigned char *sh, unsigned *base)
{
    unsigned link = symbols_link(obj, sh);
    *base = 0;
    if (link == obj->symtab_index)
        return 1;
    if (!obj->symbases || link >= obj->nsecs || !obj->symbases[link])
        return 0;
    *base = obj->symbases[link] - 1;
    return 1;
}

/* Whether the section I of OBJ is another one than its table of symbols that relocations
   are linked to. */
static int is_other_table(const struct object *obj, unsigned i)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    return obj->symtab_index && i != obj->symtab_index && i < obj->nsecs &&
           get_le32(sh + 4) != SHT_SYMTAB;
}

/* The relocations with the header SH, which are P in the file, with the numbers that their
   symbols have in OBJ. */
static const unsigned char *relocations(struct object *obj, const unsigned char *sh,
                                        const unsigned char *p)
{
    unsigned char *all;
    size_t i, n = count_relocs(obj, sh), there = get_le32(sh + 20) / REL_SIZE;
    unsigned base, link = symbols_link(obj, sh);
    if (is_other_table(obj, link) &&
        (opt.no_keep_memory || !obj->symbases || !obj->symbases[link]))
        add_linked(obj, link);
    if (!has_symbols(obj, sh, &base))
        base = 0;
    if (!base && n <= there)
        return p;
    all = xcalloc(n + 1, REL_SIZE);
    memcpy(all, p, (n < there ? n : there) * REL_SIZE);
    for (i = 0; base && i < n; i++)
        put_le32(all + i * REL_SIZE + 4, get_le32(all + i * REL_SIZE + 4) + (base << 8));
    return all;
}

/* Add the relocations at P with the header SH to those of the section S they are for.
   They are as they are needed but for odd ones: a second table for the same
   section, and one for other symbols than those of the object, which means
   none. */
static void add_relocs(struct insec *s, const unsigned char *sh, const unsigned char *p)
{
    unsigned char *all;
    size_t n = count_relocs(s->obj, sh), i;
    unsigned base;
    int known = has_symbols(s->obj, sh, &base);
    if (!s->nrel && known) {
        s->rel = p;
        s->nrel = n;
        return;
    }
    all = xcalloc(s->nrel + n, REL_SIZE);
    if (s->nrel)
        memcpy(all, s->rel, s->nrel * REL_SIZE);
    if (n)
        memcpy(all + s->nrel * REL_SIZE, p, n * REL_SIZE);
    if (!known)
        for (i = 0; i < n; i++)
            put_le32(all + (s->nrel + i) * REL_SIZE + 4,
                     get_le32(all + (s->nrel + i) * REL_SIZE + 4) | 0xffffff00);
    s->rel = all;
    s->nrel += n;
}

/* Read the symbols of OBJ again and then their strings, which count instead of those it
   had, or only those in the section ONLY if that is not 0.  SEPARATE says that the file is
   opened again for each. */
static void read_symbols_again(struct object *obj, unsigned only, int separate)
{
    const unsigned char *sh = obj->headers + obj->symtab_index * SHDR_SIZE, *symtab = obj->symtab;
    const unsigned link = section_link(sh);
    const char *strtab = only ? obj->strtab : NULL;
    size_t strsize = only ? obj->strsize : 0;
    unsigned n;
    if (separate && (!only || only == obj->symtab_index))
        object_rewind(obj);
    if (!only || only == obj->symtab_index)
        symtab = symbol_table(obj, sh, &n);
    if (separate && (!only || only == link))
        object_rewind(obj);
    if (link < obj->nsecs && (!only || only == link))
        strtab = string_table(obj, obj->headers + link * SHDR_SIZE, &strsize);
    /* Those that have been changed on the way stay. */
    if (obj->symbases || obj->given_symtab)
        return;
    obj->symtab = symtab;
    obj->strtab = strtab;
    obj->strsize = strsize;
}

unsigned object_count_symtabs(const struct object *obj)
{
    unsigned i, n = 0;
    for (i = 0; i < obj->nsecs; i++)
        n += get_le32(obj->headers + i * SHDR_SIZE + 4) == SHT_SYMTAB;
    return n;
}

/* The section with the table of the symbol SYM of OBJ, or 0 if that is the first one. */
static unsigned table_of(const struct object *obj, unsigned sym)
{
    unsigned table = 0, base = 0, i;
    for (i = 0; obj->symbases && i < obj->nsecs; i++)
        if (obj->symbases[i] > base && obj->symbases[i] <= sym + 1) {
            base = obj->symbases[i];
            table = i;
        }
    return table;
}

int object_symbol_counts(const struct object *obj, unsigned sym)
{
    unsigned table;
    if (sym < obj->nused)
        return 1;
    table = table_of(obj, sym);
    return table && sym - (obj->symbases[table] - 1) < obj->symused[table];
}

unsigned object_table_symbol(const struct object *obj, unsigned sym)
{
    unsigned table = table_of(obj, sym);
    return table ? sym - (obj->symbases[table] - 1) : sym;
}

unsigned object_own_symbol(const struct object *obj, unsigned sym)
{
    unsigned table = table_of(obj, sym);
    return table && get_le32(obj->headers + table * SHDR_SIZE + 4) != SHT_SYMTAB ?
           object_table_symbol(obj, sym) : sym;
}

void object_reread_symbols(struct object *obj)
{
    /* That of another type is only one for its relocations. */
    if (!object_count_symtabs(obj))
        return;
    if (opt.no_keep_memory || obj->lost)
        read_symbols_again(obj, opt.no_keep_memory ? 0 : obj->lost, 1);
}

void object_read_relocs(struct insec *s)
{
    size_t i;
    s->nrel = 0;
    if (!s->ends)
        s->ends = xcalloc(s->ntables + 1, sizeof *s->ends);
    for (i = 0; i < s->ntables; i++) {
        const unsigned char *sh = s->obj->headers + s->tables[i] * SHDR_SIZE;
        add_relocs(s, sh, relocations(s->obj, sh, contents(s->obj, sh)));
        s->ends[i] = s->nrel;
        if (opt.no_keep_memory && !is_other_table(s->obj, symbols_link(s->obj, sh)))
            read_symbols_again(s->obj, 0, 0);
    }
}

/* Read the register information S. */
static void read_reginfo(struct insec *s)
{
    s->data = object_contents(s);
    if (s->size >= REGINFO_SIZE)
        s->obj->gp = get_le32(s->data + REGINFO_SIZE - 4);
}

/* Place the sections of OBJ: those of the overlays of the vector units come
   after the others, and the register information last. */
static void place_sections(struct object *obj)
{
    unsigned i;
    for (i = 0; i < obj->nsecs; i++) {
        struct insec *s = obj->secs[i];
        if (!s || s->type == SHT_MIPS_REGINFO || s->type == SHT_DVP_OVERLAY)
            continue;
        if (is_stab(s) && !layout_has_slot(s)) {
            /* Those that are merged are no section that a symbol can be in. */
            stabs_wanted = 1;
            obj->secs[i] = NULL;
        } else {
            layout_place(s);
        }
    }
    for (i = 0; i < obj->nsecs; i++)
        if (obj->secs[i] && obj->secs[i]->type == SHT_DVP_OVERLAY)
            layout_place(obj->secs[i]);
    for (i = 0; i < obj->nsecs; i++)
        if (obj->secs[i] && obj->secs[i]->type == SHT_MIPS_REGINFO) {
            /* What is placed belongs to no object then. */
            struct insec *s = xmalloc(sizeof *s);
            *s = *obj->secs[i];
            read_reginfo(s);
            layout_place_reginfo(s);
            obj->secs[i] = NULL;
        }
}

/* Print the name of the file PATH, which is read, if -t asks for it. */
static void trace(const char *path)
{
    if (opt.trace)
        printf("%s\n", path);
}

/* The section I of OBJ, or NULL if that has no relocations of its own. */
static struct insec *relocated_section(const struct object *obj, unsigned i)
{
    size_t k;
    for (k = 0; k < obj->nstabs; k++)
        if (obj->stabs[k]->index == i)
            return obj->stabs[k];
    return object_section(obj, i);
}

/* Whether the section I of OBJ is a comment or one that another object has as well. */
static int is_left(const struct object *obj, unsigned i)
{
    const char *name;
    if (i >= obj->nsecs)
        return 0;
    name = object_section_name(obj, i);
    return is_unwanted(get_le32(obj->headers + i * SHDR_SIZE + 4), name) ||
           (is_once(name) && !object_section(obj, i));
}

/* What counts of the number of the section that relocations are for: pointers to sections have
   32 bits. */
#define SECTION_BITS 0x3fffffff

/* Read the global symbols of OBJ and then its tables of relocations.  Without a table of
   symbols it has those that its relocations name, which are read with the first of these. */
static void read_relocs(struct object *obj)
{
    unsigned i, n = obj->nsecs, base;
    if (obj->symtab_index)
        sym_add_object(obj);
    /* The functions are in the debugging information. */
    if (obj->mdebug_index && (opt.strip_unused || opt.report_unused))
        mdebug_read(obj);
    for (i = 0; i < n; i++) {
        const unsigned char *s = obj->headers + i * SHDR_SIZE, *rel;
        const unsigned info = get_le32(s + 28), index = info & SECTION_BITS;
        struct insec *to = relocated_section(obj, index);
        size_t first = to ? to->nrel : 0;
        if (get_le32(s + 4) != SHT_REL || is_left(obj, get_le32(s + 28)))
            continue;
        rel = contents(obj, s);
        if (!obj->symtab_index && section_link(s) < n) {
            /* They find theirs even if it does not look like one. */
            read_symtab(obj, section_link(s));
            sym_add_object(obj);
        }
        rel = relocations(obj, s, rel);
        if (opt.no_keep_memory && !is_other_table(obj, symbols_link(obj, s)))
            read_symbols_again(obj, 0, 0);
        if (to) {
            /* A larger number is not found again when the section is relocated. */
            if (info == index) {
                to->tables = grow(to->tables, to->ntables, sizeof *to->tables);
                to->tables[to->ntables++] = i;
            }
            add_relocs(to, s, rel);
            if (unused_counts(to))
                to->data = object_contents(to);
        }
        /* Relocating them takes the place of what was read of them. */
        obj->lost = obj->symtab_index && (index == obj->symtab_index ||
                                          index == section_link(obj->headers +
                                                       obj->symtab_index * SHDR_SIZE)) ? index : 0;
        /* Those for sections that are not linked count, too. */
        if (has_symbols(obj, s, &base))
            sym_add_references(obj, rel, count_relocs(obj, s));
        if (to && to == object_section(obj, index))
            unused_check(to, first);
    }
    if (!obj->globals)
        sym_add_object(obj);
}

/* Read the tables of OBJ once its sections have been placed. */
static void read_tables(struct object *obj)
{
    unsigned i, n = obj->nsecs;
    read_symbol_tables(obj);
    for (i = 0; i < n; i++) {
        const unsigned char *s = obj->headers + i * SHDR_SIZE;
        if (get_le32(s + 4) != SHT_MIPS_DEBUG)
            continue;
        obj->mdebug_index = i;
        obj->mdebug_named = !strcmp(object_section_name(obj, i), ".mdebug");
        /* What it tells about symbols does not count without a table of them. */
        if (opt.strip_all || opt.strip_debug || !obj->symtab_index)
            continue;
        obj->mdebug = object_read(obj, get_le32(s + 16), MDEBUG_HEADER_SIZE);
        mdebug_read_externals(obj);
    }
    read_relocs(obj);
}

static void read_object(struct object *obj)
{
    unsigned i;
    object_rewind(obj);
    obj->secs = xcalloc(obj->nsecs, sizeof *obj->secs);
    for (i = 0; i < obj->nsecs; i++)
        add_section(obj, i, obj->headers + i * SHDR_SIZE, object_section_name(obj, i));
    place_sections(obj);
    read_tables(obj);
}

int input_symbols;

/* Whether the SIZE bytes at P are an object. */
static int is_object(const unsigned char *p, size_t size)
{
    if (size < EHDR_SIZE || memcmp(p, "\177ELF", 4))
        return 0;
    return opt.any_object ||
           (!memcmp(p + 4, "\1\1\1", 3) && get_le16(p + 16) == ET_REL &&
            (get_le16(p + 18) == EM_MIPS || get_le16(p + 18) == EM_NONE) && get_le32(p + 20) == 1);
}

/* The object that is the SIZE bytes at DATA, with no more than its section headers
   read, or NULL if they are none. */
static struct object *open_object(const char *path, const char *member,
                                  const unsigned char *data, size_t size, size_t start)
{
    struct object *obj;
    uint32_t shoff;
    unsigned shstrndx;
    if (!is_object(data, size))
        return NULL;
    obj = xcalloc(1, sizeof *obj);
    obj->path = path;
    obj->member = member;
    obj->name = member ? xasprintf("%s(%s)", path, member) : path;
    obj->data = data;
    obj->size = size;
    obj->start = start;
    shoff = get_le32(data + 32);
    obj->nsecs = get_le16(data + 48);
    /* The file has been read before to see what it is. */
    obj->in.chunk = SMALL_BUFFER_SIZE;
    /* One for no machine is linked but does not count. */
    input_symbols |= get_le16(data + 18) == EM_MIPS;
    object_read(obj, 0, EHDR_SIZE);
    obj->headers = object_read(obj, shoff, obj->nsecs * SHDR_SIZE);
    shstrndx = get_le16(data + 50);
    if (shstrndx < obj->nsecs)
        obj->secnames = string_table(obj, obj->headers + shstrndx * SHDR_SIZE,
                                     &obj->secnames_size);
    return obj;
}

static void add_object(struct object *obj)
{
    objects = grow(objects, nobjects, sizeof *objects);
    objects[nobjects++] = obj;
    obj->number = (unsigned)nobjects;
    read_object(obj);
}

void input_own(const char *name, unsigned char *data, size_t size)
{
    add_object(open_object(name, NULL, data, size, 0));
}

#define AR_MAGIC "!<arch>\n"
#define AR_HEADER 60
/* Where the first member is. */
#define AR_FIRST 8
/* The offset of a symbol of no member. */
#define NO_MEMBER 0xffffffff

NORETURN static void archive_error(const struct archive *a)
{
    fatal(0, "Error reading from file %s", a->path);
}

/* The header of the member at OFFSET, or NULL if there is no more of the archive. */
static const char *member_header(const struct archive *a, size_t offset)
{
    if (offset >= a->size || a->size - offset <= AR_HEADER)
        return NULL;
    return (const char *)a->data + offset;
}

/* The size that the header H of a member tells. */
static size_t member_size(const char *h)
{
    char digits[11];
    long n;
    memcpy(digits, h + 48, 10);
    digits[10] = 0;
    n = strtol(digits, NULL, 10);
    return n < 0 ? 0 : (size_t)n;
}

static uint32_t get_be32(const unsigned char *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static struct archive *new_archive(const char *path, const unsigned char *data, size_t size)
{
    struct archive *a = xcalloc(1, sizeof *a);
    a->path = path;
    a->data = data;
    a->size = size;
    return a;
}

/* Find the member of A whose name begins with NAME. */
static const char *find_member(const struct archive *a, const char *name)
{
    size_t at = AR_FIRST;
    const char *h;
    while ((h = member_header(a, at)) != NULL && strncmp(h, name, strlen(name)))
        at += AR_HEADER + align_up(member_size(h), 2);
    if (h && member_size(h) > a->size - at - AR_HEADER)
        archive_error(a);
    return h;
}

/* Make the index of A, which has none, from the symbols of its members. */
static void make_index(struct archive *a)
{
    struct buf names = {0}, index = {0};
    size_t at;
    const char *h;
    for (at = AR_FIRST; (h = member_header(a, at)) != NULL;
         at += AR_HEADER + align_up(member_size(h), 2)) {
        struct object *obj = open_object(a->path, NULL, (const unsigned char *)h + AR_HEADER,
                                         a->size - at - AR_HEADER, at + AR_HEADER);
        unsigned i;
        if (!obj)
            continue;
        read_symbol_tables(obj);
        for (i = 0; i < obj->nsyms; i++) {
            const unsigned char *p = obj->symtab + i * SYM_SIZE;
            const char *name = object_string(obj, get_le32(p));
            if (p[12] >> 4 == STB_LOCAL || get_le16(p + 14) == SHN_UNDEF)
                continue;
            buf_put(&names, name, strlen(name) + 1);
            buf_put32(&index, at >> 24 | (at >> 8 & 0xff00) | (at << 8 & 0xff0000) | at << 24);
            a->nsyms++;
        }
    }
    a->index = index.p;
    a->names = (const char *)names.p;
    a->names_size = names.len;
}

static void read_index(struct archive *a)
{
    const char *h = find_member(a, "/ ");
    size_t n;
    if (!h) {
        make_index(a);
        return;
    }
    n = member_size(h);
    a->index = (const unsigned char *)h + AR_HEADER + 4;
    if (n < 4)
        return;
    a->nsyms = get_be32(a->index - 4);
    if (a->nsyms > (n - 4) / 4) {
        a->nsyms = 0;
        return;
    }
    a->names_size = n - 4 - 4 * a->nsyms;
    a->names = (const char *)a->index + 4 * a->nsyms;
    if (a->names_size && a->names[a->names_size - 1])
        a->names = xstrndup(a->names, a->names_size++);
}

static void read_long_names(struct archive *a)
{
    const char *h = find_member(a, "//");
    if (!h)
        fatal(54, "Could not find required string table in library %s", a->path);
    a->long_names = h + AR_HEADER;
    a->long_names_size = member_size(h);
}

/* The name of the member with the header H, which a "/" ends, or else a blank. */
static char *member_name(struct archive *a, const char *h)
{
    const char *p = h, *end;
    size_t n, max = AR_HEADER;
    if (*p == '/') {
        size_t at = strtoul(p + 1, NULL, 10);
        if (!a->long_names)
            read_long_names(a);
        max = at < a->long_names_size ? a->long_names_size - at : 0;
        p = a->long_names + (max ? at : 0);
    }
    for (n = 0; n < max && p[n]; n++)
        ;
    end = memchr(p, '/', n);
    if (!end)
        end = memchr(p, ' ', n);
    if (end)
        n = (size_t)(end - p);
    else
        error(52, "Error reading lib. Expected a \"/\" char in module name \"%.*s\" in lib %s",
              (int)n, p, a->path);
    return xstrndup(p, n);
}

/* Take the member at OFFSET unless it is the last one that has been.  Returns whether it was
   taken now. */
static int take_member(struct archive *a, uint32_t offset)
{
    const char *h, *name;
    struct object *obj;
    if (offset == NO_MEMBER)
        return 0;
    offset = align_up(offset, 2);
    if (offset == a->last)
        return 0;
    h = member_header(a, offset);
    if (!h)
        archive_error(a);
    a->last = offset;
    name = member_name(a, h);
    /* Its size does not count. */
    obj = open_object(a->path, name, (const unsigned char *)h + AR_HEADER,
                      a->size - offset - AR_HEADER, offset + AR_HEADER);
    if (obj)
        add_object(obj);
    return obj != NULL;
}

/* Whether the entries I and K of the index of A are for the same member. */
static int is_same_member(const struct archive *a, size_t i, size_t k)
{
    return !memcmp(a->index + 4 * i, a->index + 4 * k, 4);
}

/* Take the members of A that define undefined symbols until there are no
   more.  Returns whether there was any. */
static int search_archive(struct archive *a)
{
    int any = 0, more;
    if (!a->index) {
        read_index(a);
        a->tried = xcalloc(a->nsyms, 1);
    }
    do {
        const char *name = a->names, *end = name + a->names_size;
        size_t i, k;
        more = 0;
        for (i = 0; i < a->nsyms && name < end; i++, name += strlen(name) + 1) {
            const struct symbol *s = sym_find(name);
            if (!s || s->kind != SYM_UNDEFINED || !s->listed || s->bind == STB_WEAK || s->script ||
                a->tried[i])
                continue;
            /* What follows for the same member is not looked at any more, either. */
            for (k = i; k < a->nsyms && is_same_member(a, i, k); k++)
                a->tried[k] = 1;
            if (take_member(a, get_be32(a->index + 4 * i))) {
                more = 1;
                if (s->kind == SYM_UNDEFINED)
                    error(4, "Symbol '%s' was not found in %s", name,
                          objects[nobjects - 1]->name);
            }
        }
        any |= more;
    } while (more);
    return any;
}

/* Take all members of A, in the order of the file. */
static void take_all(struct archive *a)
{
    size_t at;
    const char *h;
    for (at = AR_FIRST; (h = member_header(a, at)) != NULL;
         at += AR_HEADER + align_up(member_size(h), 2))
        if (strncmp(h, "/ ", 2) && strncmp(h, "//", 2))
            take_member(a, (uint32_t)at);
}

static int is_archive(const unsigned char *p, size_t size)
{
    return size >= 8 && !memcmp(p, AR_MAGIC, 8);
}

void input_set_directory(const char *dir)
{
    directory = dir;
}

void input_add_directory(const char *dir)
{
    dirs = grow(dirs, ndirs, sizeof *dirs);
    dirs[ndirs++] = dir;
}

/* The input files, in the order they were given.  They are read once the
   options and scripts have been. */
static struct input {
    enum { FILE_INPUT, ARCHIVE_INPUT, SYMBOLS_INPUT, START_GROUP, END_GROUP } kind;
    const char *path;           /* NULL for the ends of a group */
    unsigned char *data;
    size_t size;
    struct object *object;      /* if it is one that counts */
    struct archive *archive;    /* once it has been read, if it is one */
    int whole;                  /* all of its members are to be taken */
} *inputs;
static size_t ninputs;

static void add_input(int kind, const char *path, unsigned char *data, size_t size)
{
    struct input *i;
    inputs = grow(inputs, ninputs, sizeof *inputs);
    i = &inputs[ninputs++];
    i->kind = kind;
    i->path = path;
    i->data = data;
    i->size = size;
    i->object = data ? open_object(path, NULL, data, size, 0) : NULL;
    i->archive = NULL;
    i->whole = opt.whole_archive;
}

void input_start_group(void)
{
    add_input(START_GROUP, NULL, NULL, 0);
}

void input_end_group(void)
{
    add_input(END_GROUP, NULL, NULL, 0);
}

/* The name of STARTUP. */
static const char *first;

void input_first(const char *path)
{
    first = path;
}

/* Move the input added last to the beginning. */
static void move_to_front(void)
{
    struct input last = inputs[ninputs - 1];
    memmove(inputs + 1, inputs, (ninputs - 1) * sizeof *inputs);
    inputs[0] = last;
}

void input_read_all(void)
{
    size_t i;
    opt.whole_archive = 0;
    /* A script may add to the inputs. */
    for (i = 0; i < ninputs; i++) {
        const struct input in = inputs[i];
        if (in.kind != FILE_INPUT && in.kind != ARCHIVE_INPUT)
            continue;
        if (is_archive(in.data, in.size)) {
            inputs[i].archive = new_archive(in.path, in.data, in.size);
            input_symbols = 1;
        } else if (in.kind == FILE_INPUT && !in.object) {
            trace(in.path);
            script_read(in.path, file_text(in.data));
        }
    }
    for (i = 0; i < ninputs; i++)
        if (inputs[i].kind == FILE_INPUT && inputs[i].object)
            add_object(inputs[i].object);
}

/* Search the archives in their order.  The end of a group goes back to where the last
   one began as long as any member has been taken since for a symbol, even if it ends none.
   The NAMED first inputs have been traced. */
void input_search_archives(void)
{
    size_t i, group = ninputs, named = 0;
    int in_group = 0, any = 0;
    for (i = 0; i < ninputs; i++)
        switch (inputs[i].kind) {
        case START_GROUP:
            if (in_group) {
                warning(21, "Second start-group without end-group");
                break;
            }
            in_group = 1;
            group = i;
            any = 0;
            break;
        case END_GROUP:
            if (!in_group)
                warning(29, "end-group without start-group");
            in_group = 0;
            if (any && group < ninputs)
                i = group - 1;
            break;
        default:
            if (inputs[i].archive) {
                if (i >= named)
                    trace(inputs[i].path);
                named = i + 1 > named ? i + 1 : named;
                if (inputs[i].whole)
                    take_all(inputs[i].archive);
                else
                    any |= search_archive(inputs[i].archive);
                inputs[i].whole = 0;
            }
        }
}

/* Whether PATH ends with ".", which only a directory has. */
static int is_directory(const char *path)
{
    size_t n = strlen(path);
    return n > 1 && path[n - 1] == '.' && is_separator((unsigned char)path[n - 2]);
}

static unsigned char *find_in(const char *dir, const char *path, char **found, size_t *size)
{
    char *name = dir ? xasprintf("%s/%s", dir, path) : xstrdup(path), *full = full_path(name);
    unsigned char *p = is_directory(name) ? NULL : read_file(full, size);
    if (p) {
        trace(dir ? xasprintf("%s\\%s", dir, path) : name);
        *found = full;
    } else {
        free(full);
    }
    free(name);
    return p;
}

unsigned char *input_find(const char *path, char **found, size_t *size)
{
    unsigned char *p;
    size_t i;
    if (is_separator((unsigned char)*path))
        return find_in(NULL, path, found, size);
    p = find_in(directory, path, found, size);
    for (i = 0; i < ndirs && !p; i++)
        p = find_in(dirs[i], path, found, size);
    return p;
}

/* Whether A and B are the same but for the kind of their separators. */
static int same_path(const char *a, const char *b)
{
    while (*a && (*a == *b || (is_separator((unsigned char)*a) && is_separator((unsigned char)*b))))
        a++, b++;
    return *a == *b;
}

/* Whether the file PATH in the directory DIR is one of the inputs, which it is not if
   its name is other than its path. */
static int input_in(const char *dir, const char *path)
{
    char *name = dir ? xasprintf("%s/%s", dir, path) : NULL;
    const char *full = file_pattern(dir ? name : path);
    size_t i;
    for (i = 0; i < ninputs; i++)
        if (inputs[i].kind == FILE_INPUT && same_path(inputs[i].path, full))
            break;
    free(name);
    return i < ninputs;
}

/* Whether the file PATH has been given. */
static int given(const char *path)
{
    size_t i;
    if (is_separator((unsigned char)*path))
        return input_in(NULL, path);
    if (input_in(directory, path))
        return 1;
    for (i = 0; i < ndirs; i++)
        if (input_in(dirs[i], path))
            return 1;
    return 0;
}

static unsigned char *open_file(const char *path, char **found, size_t *size)
{
    unsigned char *data = input_find(path, found, size);
    if (!data)
        fatal(32, "Could not open file \"%s\"", path);
    if (opt.trace && is_object(data, *size))
        printf("%s\n", *found);
    return data;
}

void input_just_symbols(const char *path)
{
    size_t size;
    char *found;
    unsigned char *data = open_file(path, &found, &size);
    add_input(SYMBOLS_INPUT, found, data, size);
    input_symbols |= is_object(data, size) || is_archive(data, size);
}

void input_file(const char *path, int again, int in_group)
{
    size_t size;
    char *found;
    unsigned char *data;
    if (!again && given(path))
        return;
    data = open_file(path, &found, &size);
    add_input(FILE_INPUT, found, data, size);
    if (again && !in_group && first && !strcmp(path, first))
        move_to_front();
}

void input_archive(const char *path)
{
    size_t size;
    char *found;
    unsigned char *data = open_file(path, &found, &size);
    add_input(ARCHIVE_INPUT, found, data, size);
}

void input_library(const char *name)
{
    input_archive(xasprintf("lib%s.a", name));
}

int input_any(void)
{
    return ninputs != 0;
}
