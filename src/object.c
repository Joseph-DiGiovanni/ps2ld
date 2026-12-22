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
#include "log.h"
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
    struct file *file;
    int is_library;                 /* it was named by -l */
    const unsigned char *index;     /* the offsets of the symbols' members */
    size_t nsyms;
    const char *names;              /* the symbols' names */
    size_t names_size;
    char *long_names;               /* a "/" ends each until it has been used */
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
    return i < obj->nsecs ? obj->secs[i] : NULL;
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

/* The place in an object that does not name its source. */
static const struct place unknown_source = {"Unknown Source File", 1};

struct place object_place(struct object *obj, const struct insec *sec, uint32_t offset)
{
    struct place at = {"Unknown source file", 1};
    unsigned i;
    if (!obj)
        return at;
    at = unknown_source;
    for (i = 0; i < obj->nsyms; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        if ((p[12] & 15) == STT_FILE && object_symbol_counts(obj, i)) {
            at.file = object_string(obj, get_le32(p));
            break;
        }
    }
    mdebug_place(obj, sec, offset, &at);
    return at;
}

/* Go to OFFSET of F.  If that is behind 2 GB reading goes on where it was. */
static void file_seek(struct file *f, uint32_t offset)
{
    if (offset <= MAX_OFFSET) {
        f->at = offset;
        return;
    }
    system_error = NEGATIVE_SEEK;
    error(2, "Failed to SetFilePointer(\"%s\")", f->path);
}

size_t object_room = OWN_ROOM;

/* The next SIZE bytes of F, of which those behind its end are zeros.  *THERE is how
   many it has. */
static const unsigned char *file_next(struct file *f, size_t size, size_t *there)
{
    size_t end = f->output ? f->output->len : f->size, left = f->at < end ? end - f->at : 0;
    const unsigned char *p = (f->output ? f->output->p : f->data) + (left ? f->at : 0);
    unsigned char *all;
    *there = size < left ? size : left;
    f->at += *there;
    if (*there == size && !f->output)
        return p;
    if (object_room == OWN_ROOM && size >= TOO_LARGE) {
        /* The system is not even asked for the largest. */
        if (*there)
            system_error = NO_ACCESS;
        else if (size <= MOST_MEMORY)
            system_error = NO_MEMORY;
    } else if (*there > object_room)
        system_error = NO_ACCESS;
    all = xcalloc(size, 1);
    if (*there)
        memcpy(all, p, *there);
    return all;
}

static void read_error(const struct file *f)
{
    error(1, "ReadFile() failed when reading from \"%s\"", f->path);
    error_of_system();
}

/* As file_next, but complain if they are not all there. */
static const unsigned char *next_or_error(struct file *f, size_t size, size_t *there)
{
    const unsigned char *p = file_next(f, size, there);
    if (*there < size)
        read_error(f);
    return p;
}

static const unsigned char *file_read(struct file *f, uint32_t offset, size_t size, size_t *there)
{
    file_seek(f, offset);
    return next_or_error(f, size, there);
}

size_t object_there;

const unsigned char *object_read(const struct object *obj, uint32_t offset, size_t size)
{
    return file_read(obj->file, (uint32_t)obj->start + offset, size, &object_there);
}

/* The bytes of the section with header SH. */
static const unsigned char *contents(const struct object *obj, const unsigned char *sh)
{
    return object_read(obj, get_le32(sh + 16), get_le32(sh + 20));
}

int object_is_empty(const struct insec *s)
{
    uint32_t type;
    if (!s->obj || s->type != SHT_STRTAB)
        return 0;
    type = get_le32(s->obj->headers + s->index * SHDR_SIZE + 4);
    return type != SHT_STRTAB && type != SHT_PROGBITS && type != SHT_DVP_OVERLAY_TABLE;
}

const unsigned char *object_no_contents(const struct insec *s)
{
    system_error = NO_ACCESS;
    read_error(s->obj->file);
    return xcalloc(get_le32(s->obj->headers + s->index * SHDR_SIZE + 20), 1);
}

const unsigned char *object_contents(const struct insec *s)
{
    const unsigned char *sh = s->obj->headers + s->index * SHDR_SIZE;
    return object_is_empty(s) ? xcalloc(get_le32(sh + 20), 1) : contents(s->obj, sh);
}

/* The *SIZE bytes of strings at S.  The last one is ended if it is not. */
static const char *end_strings(const char *s, size_t *size)
{
    return *size && s[*size - 1] ? xstrndup(s, (*size)++) : s;
}

static const char *string_table(const struct object *obj, const unsigned char *sh, size_t *size)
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

const unsigned char *object_names(const struct insec *s)
{
    const struct object *obj = s->obj;
    const char *names = NULL;
    if (s->index == obj->names_index)
        names = obj->secnames;
    else if (obj->symtab_index && !obj->symbases && s->size < TOO_LARGE &&
             s->index == section_link(obj->headers + obj->symtab_index * SHDR_SIZE))
        names = obj->strtab;
    return s->size ? (const unsigned char *)names : NULL;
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

/* Whether a section of OBJ is a comment, which is not linked without -comment. */
static int is_unwanted(const struct object *obj, uint32_t type, const char *name)
{
    return obj->has_machine && !opt.keep_comment && !strcmp(name, ".comment") &&
           (type == SHT_PROGBITS || type == SHT_NOBITS || type == SHT_DVP_OVERLAY_TABLE);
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
    s->is_code = (get_le32(obj->headers + i * SHDR_SIZE + 8) & SHF_EXECINSTR) != 0;
    s->size = get_le32(sh + 20);
    s->align = get_le32(sh + 32);
    return s;
}

/* What takes the place of one that OBJ does not have.  Its alignment of 0 is an error later. */
static struct insec *no_section(struct object *obj)
{
    struct insec *s = xcalloc(1, sizeof *s);
    s->obj = obj;
    s->name = no_name;
    s->type = SHT_STRTAB;
    return s;
}

/* Whether S has stabs.  Those of an object for no machine are like any other section. */
static int is_stab(const struct insec *s)
{
    return s->obj->has_machine && !strcmp(s->name, ".stab");
}

/* Place the section I of OBJ if it is one that is linked, but for the overlays of the
   vector units and register information. */
static void add_section(struct object *obj, unsigned i)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    const char *name = object_section_name(obj, i);
    uint32_t type = get_le32(sh + 4);
    unsigned link = section_link(sh);
    int is_linked = type == SHT_PROGBITS || type == SHT_NOBITS ||
                    (obj->has_machine && (type == SHT_DVP_OVERLAY_TABLE ||
                                          type == SHT_DVP_OVERLAY || type == SHT_MIPS_REGINFO));
    int is_merged;
    struct insec *s;
    if (!is_linked && (strcmp(name, ".stab") || !obj->has_machine))
        return;
    if (is_repeated(name))
        return;
    if (is_unwanted(obj, type, name))
        return;
    s = new_section(obj, i, type, get_le32(sh + 8) &
                                  (obj->has_machine ? SHF_KNOWN : SHF_KNOWN & ~SHF_MIPS_GPREL));
    /* Stabs of any type are merged if there are any that are linked. */
    if (is_stab(s)) {
        obj->stabs = grow(obj->stabs, obj->nstabs, sizeof *obj->stabs);
        obj->stabs[obj->nstabs++] = s;
    }
    if (!is_linked)
        return;
    /* Those that the script does not take are no section that a symbol can be in. */
    is_merged = is_stab(s) && type != SHT_DVP_OVERLAY && type != SHT_MIPS_REGINFO &&
                !layout_has_slot(s);
    if (!is_merged) {
        s->other = obj->secs[i];
        obj->secs[i] = s;
    }
    if (type == SHT_DVP_OVERLAY_TABLE && get_le32(sh + 24)) {
        s->names = link < obj->nsecs ? new_section(obj, link, SHT_STRTAB, 0) : no_section(obj);
        if (link == i) {
            s->names->other = s->other;
            s->other = s->names;
        } else if (link < obj->nsecs) {
            s->names->other = obj->secs[link];
            obj->secs[link] = s->names;
        }
    }
    if (is_merged) {
        stabs_wanted = 1;
        if (s->names)
            layout_place(s->names);
    } else if (type != SHT_DVP_OVERLAY && type != SHT_MIPS_REGINFO) {
        layout_place(s);
    }
}

/* The number of entries of the table with header SH, which are SIZE bytes. */
static unsigned count_entries(const unsigned char *sh, unsigned size)
{
    uint32_t entsize = get_le32(sh + 36);
    return get_le32(sh + 20) / (entsize ? entsize : size);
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
static const unsigned char *symbol_table(const struct object *obj, const unsigned char *sh,
                                         unsigned *n)
{
    const unsigned char *p = contents(obj, sh);
    uint32_t size = get_le32(sh + 20);
    *n = size / SYM_SIZE;
    /* Of those that are not in the file one is enough. */
    if (*n > obj->file->size / SYM_SIZE)
        *n = (unsigned)(obj->file->size / SYM_SIZE + 1);
    else if (size % SYM_SIZE)
        p = memcpy(xcalloc((size_t)++*n, SYM_SIZE), p, size);
    return p;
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

/* More relocations than messages about them can be written. */
#define MAX_RELOCS 0x1000000

/* The number of relocations of OBJ with the header SH, whatever size that says they have.
   Of too many that are not in the file one is enough. */
static size_t table_relocs(const struct object *obj, const unsigned char *sh)
{
    size_t n = get_le32(sh + 20) / REL_SIZE, most = obj->file->size / REL_SIZE + 1;
    return n < most || n <= MAX_RELOCS ? n : most;
}

/* The number of those that are in the table with the header SH. */
static size_t count_relocs(const struct object *obj, const unsigned char *sh)
{
    size_t n = count_entries(sh, REL_SIZE), there = table_relocs(obj, sh);
    return n < there ? n : there;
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
    append_symbols(obj, &other, i, other.nsyms);
    obj->symused[i] = other.nused;
}

/* Take the section I of OBJ, which is no table of symbols by its type, as one for the
   relocations that are linked to it.  It defines nothing.  The strings may be those that are
   there already. */
static void add_linked(struct object *obj, unsigned i)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    const unsigned before = obj->nsyms;
    struct object other = *obj;
    if (!opt.no_keep_memory &&
        section_link(sh) == section_link(obj->headers + obj->symtab_index * SHDR_SIZE))
        other.symtab = symbol_table(obj, sh, &other.nsyms);
    else
        read_symtab(&other, i);
    append_symbols(obj, &other, i, other.nsyms);
    obj->globals = xrealloc(obj->globals, ((size_t)obj->nsyms + 1) * sizeof *obj->globals);
    memset(obj->globals + before, 0, (obj->nsyms - before) * sizeof *obj->globals);
}

void object_reread_symbols(struct object *obj)
{
    const unsigned char *sh = obj->headers + obj->symtab_index * SHDR_SIZE;
    const unsigned char *symtab;
    const char *strtab = NULL;
    size_t strsize = 0;
    unsigned n;
    int loaded = obj->loaded;
    /* Names that there is no memory for are not kept either. */
    int no_names = obj->symtab_index && section_link(sh) < obj->nsecs &&
                   get_le32(obj->headers + section_link(sh) * SHDR_SIZE + 20) >= TOO_LARGE;
    obj->loaded = 0;
    if (obj->lost && !opt.no_keep_memory)
        contents(obj, obj->headers + obj->lost * SHDR_SIZE);
    obj->lost = 0;
    if ((!opt.no_keep_memory && !no_names) || !obj->symtab || loaded)
        return;
    symtab = opt.no_keep_memory ? symbol_table(obj, sh, &n) : obj->symtab;
    if (section_link(sh) < obj->nsecs)
        strtab = string_table(obj, obj->headers + section_link(sh) * SHDR_SIZE, &strsize);
    /* They are the same unless the file has changed or has no place for them. */
    if ((!obj->file->output && get_le32(sh + 16) <= MAX_OFFSET &&
         (section_link(sh) >= obj->nsecs ||
          get_le32(obj->headers + section_link(sh) * SHDR_SIZE + 16) <= MAX_OFFSET)) ||
        obj->symbases)
        return;
    obj->symtab = symtab;
    obj->strtab = strtab;
    obj->strsize = strsize;
}

void object_load_symbols(struct object *obj)
{
    const struct place before = msg_place;
    /* Those of the object that is read are there. */
    if (!obj || obj->loaded || obj == objects[nobjects - 1])
        return;
    msg_place = unknown_source;
    object_reread_symbols(obj);
    obj->loaded = 1;
    msg_place = before;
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

/* Whether the table of relocations with the header SH is for symbols of OBJ.  They are
   those from *BASE on. */
static int has_symbols(const struct object *obj, const unsigned char *sh, unsigned *base)
{
    unsigned link = section_link(sh);
    *base = 0;
    if (link == obj->symtab_index)
        return 1;
    if (!obj->symbases || link >= obj->nsecs || !obj->symbases[link])
        return 0;
    *base = obj->symbases[link] - 1;
    return 1;
}

/* Turn round the bytes of each of the N values of SIZE bytes at P. */
static void swap(unsigned char *p, size_t n, size_t size)
{
    size_t i;
    for (; n > 0; n--, p += size)
        for (i = 0; i < size / 2; i++) {
            const unsigned char c = p[i];
            p[i] = p[size - 1 - i];
            p[size - 1 - i] = c;
        }
}

/* A copy of the N words at P with their bytes turned round. */
static unsigned char *swapped_words(const unsigned char *p, size_t n)
{
    unsigned char *to = xcalloc(n + 1, 4);
    memcpy(to, p, n * 4);
    swap(to, n, 4);
    return to;
}

/* Whether the section I of OBJ is another one than its table of symbols that relocations
   are linked to. */
static int is_other_table(const struct object *obj, unsigned i)
{
    const unsigned char *sh = obj->headers + i * SHDR_SIZE;
    return obj->symtab_index && i != obj->symtab_index && i < obj->nsecs &&
           get_le32(sh + 4) != SHT_SYMTAB;
}

/* Read the symbols for the relocations with the header SH.  Without a table of symbols OBJ
   has those that the first of its relocations name. */
static void read_symbols_for(struct object *obj, const unsigned char *sh)
{
    const unsigned link = section_link(sh);
    if (!obj->symtab_index && link < obj->nsecs) {
        read_symtab(obj, link);
        sym_add_object(obj);
    } else if (!is_other_table(obj, link)) {
        object_reread_symbols(obj);
    } else if (opt.no_keep_memory || !obj->symbases || !obj->symbases[link]) {
        add_linked(obj, link);
    }
}

/* Read the relocations with the header SH, whose symbols are numbered as those of
   OBJ are, and these as well if they are READ_FIRST or not. */
static const unsigned char *relocations(struct object *obj, const unsigned char *sh,
                                        int read_first)
{
    const unsigned char *p;
    unsigned char *all;
    size_t i, n = table_relocs(obj, sh);
    unsigned base;
    if (read_first)
        read_symbols_for(obj, sh);
    p = contents(obj, sh);
    if (!read_first)
        read_symbols_for(obj, sh);
    if (obj->big_endian)
        p = swapped_words(p, n * (REL_SIZE / 4));
    if (!has_symbols(obj, sh, &base) || !base)
        return p;
    all = xcalloc(n + 1, REL_SIZE);
    memcpy(all, p, n * REL_SIZE);
    for (i = 0; i < n; i++)
        put_le32(all + i * REL_SIZE + 4, get_le32(all + i * REL_SIZE + 4) + (base << 8));
    return all;
}

/* Give the section S its relocations, which are at P with the header SH, whatever size
   that says they have.  They are as they are needed but for those with other symbols than
   those of the object, which means none. */
static void set_relocs(struct insec *s, const unsigned char *sh, const unsigned char *p)
{
    unsigned char *all;
    size_t n = table_relocs(s->obj, sh), i;
    unsigned base;
    s->rel = p;
    s->nrel = n;
    if (has_symbols(s->obj, sh, &base))
        return;
    all = xcalloc(n, REL_SIZE);
    if (n)
        memcpy(all, p, n * REL_SIZE);
    for (i = 0; i < n; i++)
        put_le32(all + i * REL_SIZE + 4, get_le32(all + i * REL_SIZE + 4) | 0xffffff00);
    s->rel = all;
}

int object_has_symtab(const struct object *obj)
{
    return obj->symtab_index &&
           get_le32(obj->headers + obj->symtab_index * SHDR_SIZE + 4) == SHT_SYMTAB;
}

void object_read_relocs(struct insec *s)
{
    if (s->rel_index) {
        const unsigned char *sh = s->obj->headers + s->rel_index * SHDR_SIZE;
        set_relocs(s, sh, relocations(s->obj, sh, 1));
    }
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

size_t object_count_relocs(const struct insec *s)
{
    return s->rel_index ? count_relocs(s->obj, s->obj->headers + s->rel_index * SHDR_SIZE) : 0;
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
    obj->secs = xcalloc(obj->nsecs, sizeof *obj->secs);
    for (i = 0; i < obj->nsecs; i++)
        add_section(obj, i);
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

/* The section I of OBJ if it is one of stabs, or NULL. */
static struct insec *stab_section(const struct object *obj, unsigned i)
{
    size_t k;
    for (k = 0; k < obj->nstabs; k++)
        if (obj->stabs[k]->index == i)
            return obj->stabs[k];
    return NULL;
}

/* Whether the section I of OBJ is a comment or one that another object has as well. */
static int is_left(const struct object *obj, unsigned i)
{
    const char *name;
    if (i >= obj->nsecs)
        return 0;
    name = object_section_name(obj, i);
    return is_unwanted(obj, get_le32(obj->headers + i * SHDR_SIZE + 4), name) ||
           (is_once(name) && !object_section(obj, i));
}

/* Whether the section I of OBJ is its table of symbols or that of their strings. */
static int is_symbols(const struct object *obj, unsigned i)
{
    return obj->symtab_index && (i == obj->symtab_index ||
           i == section_link(obj->headers + obj->symtab_index * SHDR_SIZE));
}

/* Read the global symbols of OBJ and then its tables of relocations. */
static void read_relocs(struct object *obj)
{
    unsigned i, n = obj->nsecs, base;
    if (obj->symtab_index)
        sym_add_object(obj);
    for (i = 0; i < n; i++) {
        const unsigned char *s = obj->headers + i * SHDR_SIZE, *rel;
        struct insec *first = object_section(obj, get_le32(s + 28)), *to;
        struct insec *stab = stab_section(obj, get_le32(s + 28));
        int is_known;
        if (get_le32(s + 4) != SHT_REL || is_left(obj, get_le32(s + 28)))
            continue;
        rel = relocations(obj, s, 0);
        /* Relocations take the place of what they are for. */
        obj->lost = is_symbols(obj, get_le32(s + 28)) ? get_le32(s + 28) : 0;
        /* For stabs that are merged all tables count. */
        if (stab && stab->rel_index) {
            struct insec **end = &stab->more;
            while (*end)
                end = &(*end)->more;
            *end = xmalloc(sizeof **end);
            **end = *stab;
            (*end)->more = NULL;
        }
        /* The last one for a section is the one that counts otherwise. */
        for (to = first; to; to = to->other) {
            to->rel_index = i;
            set_relocs(to, s, rel);
        }
        if (stab && stab != first) {
            stab->rel_index = i;
            set_relocs(stab, s, rel);
        }
        /* Those for sections that are not linked count, too. */
        is_known = has_symbols(obj, s, &base);
        if ((!first || !unused_check(first, is_known)) && is_known)
            sym_add_references(obj, rel, count_relocs(obj, s));
        if (is_known && !first) {
            obj->loose = grow(obj->loose, obj->nloose, sizeof *obj->loose);
            obj->loose[obj->nloose].rel = rel;
            obj->loose[obj->nloose++].n = count_relocs(obj, s);
        }
    }
    if (!obj->globals)
        sym_add_object(obj);
}

/* The symbolic header of OBJ at OFFSET.  What the file does not have of it is as in the
   one read before. */
static const unsigned char *read_mdebug_header(const struct object *obj, uint32_t offset)
{
    static unsigned char header[MDEBUG_HEADER_SIZE];
    const unsigned char *p = object_read(obj, offset, sizeof header);
    if (object_there)
        memcpy(header, p, object_there);
    return memcpy(xmalloc(sizeof header), header, sizeof header);
}

/* Read the tables of OBJ once its sections have been placed. */
static void read_tables(struct object *obj)
{
    static const unsigned char none[MDEBUG_HEADER_SIZE];
    unsigned i, n = obj->nsecs;
    read_symbol_tables(obj);
    unused_add(obj);
    for (i = 0; i < n; i++) {
        const unsigned char *s = obj->headers + i * SHDR_SIZE;
        if (get_le32(s + 4) != SHT_MIPS_DEBUG || !obj->has_machine)
            continue;
        obj->mdebug_index = i;
        obj->mdebug_named = !strcmp(object_section_name(obj, i), ".mdebug");
        if (opt.strip_all || opt.strip_debug)
            continue;
        if (!obj->symtab_index) {
            /* Without symbols it is not looked at before it is merged. */
            obj->mdebug = none;
            continue;
        }
        obj->mdebug = read_mdebug_header(obj, get_le32(s + 16));
        mdebug_read_externals(obj);
    }
    read_relocs(obj);
}

static void read_object(struct object *obj)
{
    place_sections(obj);
    read_tables(obj);
}

int input_symbols;

/* What tells whether a file is an archive. */
#define FILE_MAGIC_SIZE 8

/* Whether the SIZE bytes at P are an object. */
static int is_object(const unsigned char *p, size_t size)
{
    if (size < EHDR_SIZE || memcmp(p, "\177ELF", 4))
        return 0;
    return opt.any_object ||
           (!memcmp(p + 4, "\1\1\1", 3) && get_le16(p + 16) == ET_REL &&
            (get_le16(p + 18) == EM_MIPS || get_le16(p + 18) == EM_NONE) && get_le32(p + 20) == 1);
}

/* The object at START of F, with no more than its section headers read, or NULL if there
   is none. */
static struct object *open_headers(struct file *f, uint32_t start, const char *member, size_t need)
{
    struct object *obj;
    const unsigned char *h;
    uint32_t shoff;
    unsigned char header[EHDR_SIZE];
    size_t there;
    file_seek(f, start);
    if (f->at >= f->size || f->size - f->at < need)
        read_error(f);
    file_next(f, FILE_MAGIC_SIZE, &there);
    file_seek(f, start);
    h = file_next(f, EHDR_SIZE, &there);
    if (!is_object(h, there))
        return NULL;
    obj = xcalloc(1, sizeof *obj);
    obj->big_endian = h[EI_DATA] == ELFDATA2MSB;
    if (obj->big_endian) {
        memcpy(header, h, EHDR_SIZE);
        swap(header + 16, 2, 2);
        swap(header + 20, 5, 4);
        swap(header + 40, 6, 2);
        h = header;
    }
    obj->file = f;
    obj->start = start;
    obj->member = member;
    obj->name = member ? xasprintf("%s(%s)", f->path, member) : f->path;
    shoff = get_le32(h + 32);
    obj->names_index = get_le16(h + 50);
    obj->nsecs = get_le16(h + 48);
    /* One for no machine is linked but does not count. */
    obj->has_machine = get_le16(h + 18) == EM_MIPS;
    input_symbols |= obj->has_machine;
    obj->headers = object_read(obj, shoff, obj->nsecs * SHDR_SIZE);
    if (obj->big_endian)
        obj->headers = swapped_words(obj->headers, obj->nsecs * (SHDR_SIZE / 4));
    return obj;
}

/* The same with the names of its sections. */
static struct object *open_object(struct file *f, uint32_t start, const char *member, size_t need)
{
    struct object *obj = open_headers(f, start, member, need);
    if (obj && obj->names_index < obj->nsecs)
        obj->secnames = string_table(obj, obj->headers + obj->names_index * SHDR_SIZE,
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
    struct file *f = xcalloc(1, sizeof *f);
    f->path = name;
    f->data = data;
    f->size = size;
    add_object(open_object(f, 0, NULL, 0));
}

#define AR_MAGIC "!<arch>\n"
#define AR_HEADER 60
/* Where the first member is. */
#define AR_FIRST 8
/* The offset of a symbol of no member. */
#define NO_MEMBER 0xffffffff

/* The headers of the last members taken share memory: those of libraries named by -l are
   LIBRARY_HEADER bytes behind the others. */
#define LIBRARY_HEADER 8
static char last_headers[LIBRARY_HEADER + AR_HEADER] = {[LIBRARY_HEADER] = 16};

static char *last_header(const struct archive *a)
{
    return last_headers + (a->is_library ? LIBRARY_HEADER : 0);
}

/* The header of the member at OFFSET, or NULL if there is no more of the archive. */
static const char *member_header(const struct archive *a, size_t offset)
{
    if (offset >= a->file->size || a->file->size - offset <= AR_HEADER)
        return NULL;
    return (const char *)a->file->data + offset;
}

/* The contents of the member with the header H. */
static const char *member_contents(const struct archive *a, const char *h, size_t size)
{
    size_t there, at = (size_t)((const unsigned char *)h - a->file->data) + AR_HEADER;
    return (const char *)file_read(a->file, (uint32_t)at, size, &there);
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

/* Make the index of A, which has none, from the symbols of its members. */
static void make_index(struct archive *a)
{
    struct buf names = {0}, index = {0};
    size_t at;
    const char *h;
    for (at = AR_FIRST; (h = member_header(a, at)) != NULL;
         at += AR_HEADER + align_up(member_size(h), 2)) {
        struct object *obj = open_headers(a->file, (uint32_t)at + AR_HEADER, NULL, EHDR_SIZE);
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
    size_t at = AR_FIRST, n;
    const char *h;
    while ((h = member_header(a, at)) != NULL && strncmp(h, "/ ", 2))
        at += AR_HEADER + align_up(member_size(h), 2);
    if (!h) {
        make_index(a);
        return;
    }
    n = member_size(h);
    a->index = (const unsigned char *)member_contents(a, h, n) + 4;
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
    size_t at = AR_FIRST, there;
    const char *h;
    for (;;) {
        if (at >= a->file->size)
            fatal(54, "Could not find required string table in library %s", a->file->path);
        h = (const char *)file_read(a->file, (uint32_t)at, AR_HEADER, &there);
        if (!strncmp(h, "//", 2))
            break;
        at += AR_HEADER + align_up(member_size(h), 2);
    }
    a->long_names_size = member_size(h);
    a->long_names = xmalloc(a->long_names_size + 1);
    memcpy(a->long_names, file_read(a->file, (uint32_t)at + AR_HEADER, a->long_names_size, &there),
           a->long_names_size);
    a->long_names[a->long_names_size] = 0;
}

/* The name of the member whose header has been read, which a "/" ends, or else a
   blank. */
static char *member_name(struct archive *a)
{
    char *p = last_header(a), *end;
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
    if (end)
        *end = 0;
    else
        error(52, "Error reading lib. Expected a \"/\" char in module name \"%.*s\" in lib %s",
              (int)n, p, a->file->path);
    return xstrndup(p, n);
}

/* Take the member at OFFSET unless it is the last one that has been.  Returns whether it was
   taken now. */
static int take_member(struct archive *a, uint32_t offset)
{
    struct object *obj;
    const char *name;
    const unsigned char *h;
    size_t there;
    if (offset == NO_MEMBER)
        return 0;
    offset = align_up(offset, 2);
    if (offset == a->last)
        return 0;
    h = file_read(a->file, offset, AR_HEADER, &there);
    /* What is missing of it is that of the last one. */
    memcpy(last_header(a), h, there);
    a->last = offset;
    name = member_name(a);
    /* Its size does not count. */
    obj = open_object(a->file, offset + AR_HEADER, name, 1);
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
    if (a->is_library)
        last_headers[0] = 0;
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
    if (a->is_library)
        last_headers[0] = 0;
    for (at = AR_FIRST; (h = member_header(a, at)) != NULL;
         at += AR_HEADER + align_up(member_size(h), 2))
        if (strncmp(h, "/ ", 2) && strncmp(h, "//", 2))
            take_member(a, (uint32_t)at);
}

static int is_archive(const struct file *f)
{
    return f->size >= FILE_MAGIC_SIZE && !memcmp(f->data, AR_MAGIC, FILE_MAGIC_SIZE);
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
    struct file *file;          /* NULL for the ends of a group */
    struct object *object;      /* if it is one that counts */
    struct archive *archive;    /* once it has been read, if it is one */
    int whole;                  /* all of its members are to be taken */
} *inputs;
static size_t ninputs;

static void add_input(int kind, struct file *file)
{
    struct input *i;
    inputs = grow(inputs, ninputs, sizeof *inputs);
    i = &inputs[ninputs++];
    i->kind = kind;
    i->file = file;
    i->object = file ? open_object(file, 0, NULL, FILE_MAGIC_SIZE) : NULL;
    i->archive = NULL;
    i->whole = opt.whole_archive;
}

void input_start_group(void)
{
    add_input(START_GROUP, NULL);
}

void input_end_group(void)
{
    add_input(END_GROUP, NULL);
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
        if (is_archive(in.file)) {
            inputs[i].archive = xcalloc(1, sizeof *inputs[i].archive);
            inputs[i].archive->file = in.file;
            inputs[i].archive->is_library = in.kind == ARCHIVE_INPUT;
            input_symbols = 1;
        } else if (in.kind == FILE_INPUT && !in.object) {
            trace(in.file->path);
            script_read(in.file->path, (char *)in.file->data);
        }
    }
    log_step("Proccess command lines - About to scan all inputs");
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
                    trace(inputs[i].file->path);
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
        system_error = 0;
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
        if (inputs[i].kind == FILE_INPUT && same_path(inputs[i].file->path, full))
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

static struct file *open_file(const char *path)
{
    struct file *f = xcalloc(1, sizeof *f);
    char *found;
    f->data = input_find(path, &found, &f->size);
    if (!f->data)
        fatal(32, "Could not open file \"%s\"", path);
    f->path = found;
    if (opt.trace && is_object(f->data, f->size))
        printf("%s\n", f->path);
    return f;
}

void input_just_symbols(const char *path)
{
    struct file *f = open_file(path);
    add_input(SYMBOLS_INPUT, f);
    input_symbols |= is_object(f->data, f->size) || is_archive(f);
}

void input_file(const char *path, int again, int in_group)
{
    if (!again && given(path))
        return;
    add_input(FILE_INPUT, open_file(path));
    if (again && !in_group && first && !strcmp(path, first))
        move_to_front();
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

void input_overwrite(const char *path, const struct buf *output)
{
    static struct buf all;
    char *full = full_path(path);
    size_t i;
    for (i = 0; i < ninputs; i++) {
        if (!inputs[i].file || strcmp(inputs[i].file->path, full))
            continue;
        if (!output && !all.p) {
            all.p = read_file(full, &all.len);
            all.len = text_written(all.p, all.len);
        }
        inputs[i].file->output = output ? output : &all;
    }
    free(full);
}

void input_archive(const char *path)
{
    add_input(ARCHIVE_INPUT, open_file(path));
}

void input_library(const char *name)
{
    input_archive(xasprintf("lib%s.a", name));
}

int input_any(void)
{
    return ninputs != 0;
}
