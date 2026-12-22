/* Writing the output file.

   After the ELF header and the program headers come the loaded sections,
   from offset 0x1000 on, then the sections that are not loaded, the
   symbol table with its strings, the section names and the section
   headers.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf.h"
#include "layout.h"
#include "mdebug.h"
#include "msg.h"
#include "object.h"
#include "output.h"
#include "reloc.h"
#include "stabs.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

#define PAGE 0x1000
#define OUTPUT_FLAGS 0x20924001     /* the R5900, EABI64, MIPS III, no reorder */

static struct buf file, headers;
static struct strings names;       /* of the sections */
static unsigned nheaders;

static struct outsec **outs;        /* the output sections written */
static size_t nouts;
static unsigned nindexes;          /* the section headers of these */

struct segment {
    uint32_t type, offset, addr, lma, filesz, memsz, flags, align;
};
static struct segment *segments;
static size_t nsegments;

static void section_header(const char *name, uint32_t type, uint32_t flags, uint32_t addr,
                           uint32_t offset, uint32_t size, uint32_t link, uint32_t info,
                           uint32_t align, uint32_t entsize)
{
    buf_put32(&headers, strings_put(&names, name));
    buf_put32(&headers, type);
    buf_put32(&headers, flags);
    buf_put32(&headers, addr);
    buf_put32(&headers, offset);
    buf_put32(&headers, size);
    buf_put32(&headers, link);
    buf_put32(&headers, info);
    buf_put32(&headers, align);
    buf_put32(&headers, entsize);
    nheaders++;
}

/* One at the last address is not. */
static int is_loaded(const struct outsec *o)
{
    return (o->flags & SHF_ALLOC) != 0 && o->lma != 0xffffffff;
}

/* Whether the relocation I of S is in a relocatable file. */
static int is_kept(const struct insec *s, size_t i)
{
    return s->type != SHT_NOBITS && s->type != SHT_DVP_OVERLAY &&
           !(s->dropped && s->dropped[i]);
}

static uint32_t count_slot_relocs(const struct slot *t)
{
    size_t i, k;
    uint32_t n = 0;
    for (i = 0; i < t->nsecs; i++) {
        const struct insec *s = t->secs[i];
        t->out->has_rels |= s->rel != NULL;
        for (k = 0; k < s->nrel; k++)
            n += is_kept(s, k);
    }
    return n;
}

static uint32_t count_relocs(const struct outsec *o)
{
    const struct stmt *s;
    uint32_t n = count_slot_relocs(&o->rest);
    for (s = o->stmts; s; s = s->next)
        if (s->kind == STMT_SLOT)
            n += count_slot_relocs(s->slot);
    return n;
}

static void collect_outsecs(void)
{
    const struct item *i;
    for (i = items; i; i = i->next) {
        struct outsec *o = i->out;
        if (!o)
            continue;
        if (opt.relocatable)
            o->nrel = count_relocs(o);
        if (!o->size && !(o->orphan && o->filled) && !o->has_rels)
            continue;
        outs = grow(outs, nouts, sizeof *outs);
        outs[nouts++] = o;
        o->index = ++nindexes;
        nindexes += o->has_rels;
    }
}

static uint32_t segment_flags(const struct outsec *o)
{
    return PF_R | (o->flags & SHF_WRITE ? PF_W : 0) | (o->flags & SHF_EXECINSTR ? PF_X : 0);
}

static struct segment *add_segment(uint32_t offset)
{
    struct segment *g;
    segments = grow(segments, nsegments, sizeof *segments);
    g = &segments[nsegments++];
    memset(g, 0, sizeof *g);
    g->type = PT_LOAD;
    g->offset = offset;
    g->align = PAGE;
    return g;
}

/* The program headers of the script follow the segments made for the sections
   that name none.  All of them are for the memory from START to END, which
   has contents up to DATA_END.  A section is written to the last one it names.
   Returns where their contents end if those of the segments do at OFFSET. */
static uint32_t make_phdrs(uint32_t offset, uint32_t start, uint32_t end, uint32_t data_end)
{
    struct phdr *p;
    size_t i;
    for (p = phdrs; p; p = p->next) {
        struct segment *g = add_segment(align_up(offset, PAGE));
        g->type = p->type;
        g->flags = p->flags;
        g->addr = g->lma = p->at ? layout_eval(p->at, p->place) : start;
        g->filesz = data_end - start;
        g->memsz = end - start;
        p->offset = g->offset;
        p->paddr = g->lma;
        offset = g->offset + g->filesz;
    }
    for (i = 0; i < nouts; i++) {
        struct outsec *o = outs[i];
        if (o->phdr)
            o->offset = o->phdr->offset + (o->lma - o->phdr->paddr);
    }
    return offset;
}

/* All loaded sections are in one segment, which starts at the lowest
   address that is not 0 and ends with the last section. */
static uint32_t make_segments(void)
{
    struct segment *g = add_segment(PAGE);
    const struct outsec *last = NULL, *last_data = NULL;
    uint32_t base = 0;
    size_t i;
    for (i = 0; i < nouts; i++)
        if (is_loaded(outs[i]) && !outs[i]->phdr && outs[i]->lma && (!base || outs[i]->lma < base))
            base = outs[i]->lma;
    g->lma = g->addr = base;
    g->flags = PF_R;
    for (i = 0; i < nouts; i++) {
        struct outsec *o = outs[i];
        if (!is_loaded(o) || o->phdr)
            continue;
        g->flags |= segment_flags(o);
        g->align = max_of(g->align, o->align);
        if (!last || o->lma >= last->lma)
            last = o;
        if (o->has_data && (!last_data || o->lma >= last_data->lma))
            last_data = o;
    }
    g->offset = align_up(EHDR_SIZE + PHDR_SIZE, g->align);
    if (last)
        g->memsz = (last->lma ? last->lma - base : 0) + last->size;
    if (last_data)
        g->filesz = (last_data->lma ? last_data->lma - base : 0) + last_data->size;
    for (i = 0; i < nouts; i++)
        if (is_loaded(outs[i]) && !outs[i]->phdr)
            outs[i]->offset = g->offset + (outs[i]->lma - base);
    return make_phdrs(g->offset + g->filesz, 0, 0, 0);
}

/* The end of the file so far. */
static uint32_t file_end;

/* The most that the sections may take of the file. */
#define MAX_FILE 0x6c000000
#define TOO_LARGE "The output file is too large"

/* What there is of it on the disk: the contents are kept in memory until all is done, or
   else until there is something to write elsewhere. */
static struct buf written;
static size_t written_end;

/* Note that something is written up to END. */
static void write_to(size_t end)
{
    if (!opt.no_keep_memory)
        return;
    written.p = file.p;
    written.len = written_end;
    written_end = end > written_end ? end : written_end;
}

/* Where writing goes on if it cannot go elsewhere. */
static uint32_t position;

/* Whether LEN bytes at OFFSET are within the sections, which begin behind the program
   headers and whose end the last one in memory and those that are not loaded make.
   With -no-keep-memory the sections are not put together before they are written, so that
   anything is: what comes after the sections is then written over what is behind their
   end, and what would be before the file goes behind what was written last. */
static int fits(uint32_t *offset, uint32_t len)
{
    if (opt.no_keep_memory && *offset > MAX_OFFSET)
        *offset = position;
    if (*offset > MAX_FILE || len > MAX_FILE - *offset)
        return 0;
    position = *offset + len;
    if (opt.no_keep_memory && position > file.len)
        buf_put(&file, NULL, position - file.len);
    write_to(position);
    return position <= file.len &&
           (opt.no_keep_memory || *offset >= EHDR_SIZE + nsegments * PHDR_SIZE);
}

/* Fill O from the address FROM to TO with the 16 bits of FILL.  Only the first of
   these have to be within the sections; what is behind them is not written.  An output
   section that is not in the file, as one is of which the addresses go back to where it
   began, has its place at the start of it, where there is none for contents. */
static void fill_gap(const struct outsec *o, uint32_t from, uint32_t to, uint32_t fill)
{
    uint32_t offset = o->offset + (from - o->addr), i;
    if (to == from)
        return;
    if (!fits(&offset, opt.no_keep_memory ? to - from : 2))
        internal_error("The contents of a section are outside the output file");
    for (i = 0; i < to - from && offset + i < file.len; i++)
        file.p[offset + i] = (unsigned char)(fill >> 8 * (i & 1));
}

/* Read what S holds and its relocations.  Those of a section that functions have been
   left out of are known already. */
static void read_section(struct insec *s)
{
    if (!s->obj || s->type == SHT_NOBITS || s->type == SHT_MIPS_REGINFO)
        return;
    s->data = object_contents(s);
    object_read_relocs(s);
}

/* What is left of S, which has been read, once it is relocated.  *LEFT is its size, which
   may be more than that of S. */
static unsigned char *relocated(struct insec *s, uint32_t *left)
{
    uint32_t size = s->size, full = s->is_cut ? s->full_size : size;
    unsigned char *p = xcalloc(s->is_cut ? unused_room(s) : size, 1);
    memcpy(p, s->data, full - s->grown);
    s->size = full;
    relocate(s, p);
    s->size = size;
    *left = s->is_cut ? unused_cut(s, p) : size;
    return p;
}

/* Write what S holds to its place in the file. */
static void write_section(struct insec *s)
{
    struct place at;
    const struct outsec *o = s->slot->out;
    uint32_t offset = o->offset + (s->addr - o->addr), size = s->size - s->grown, left;
    /* The sections of overlays only have symbols. */
    if (s->type == SHT_DVP_OVERLAY)
        return;
    read_section(s);
    if (!fits(&offset, s->type == SHT_PROGBITS ? size : s->size)) {
        /* For its messages. */
        if (s->nrel && size <= MAX_OFFSET)
            free(relocated(s, &left));
        at = object_place(s->obj, s, 0);
        if (!s->obj)
            internal_error("The contents of a section are outside the output file");
        error_at(at, 34, "Error while outputting section \"%s\"",
                 s->slot->section ? s->slot->section : "<default>");
        error_at(at, 0, "...outputting contribution from \"%s\"", s->obj->name);
        internal_error("The contents of a section are outside the output file");
    }
    if (s->type == SHT_NOBITS) {
        memset(file.p + offset, 0, s->size);
        return;
    }
    if (s->type == SHT_MIPS_REGINFO) {
        memset(file.p + offset, 0, s->size);
        memcpy(file.p + offset, layout_reginfo, s->size < REGINFO_SIZE ? s->size : REGINFO_SIZE);
        return;
    }
    if (s->is_cut) {
        unsigned char *p = relocated(s, &left);
        memcpy(file.p + offset, p, left < file.len - offset ? left : file.len - offset);
        free(p);
        return;
    }
    memcpy(file.p + offset, s->data, size);
    if (s->obj)
        relocate(s, file.p + offset);
}

/* Fill the gaps between the sections of T. */
static void write_slot(const struct slot *t, uint32_t fill)
{
    uint32_t from = t->addr;
    size_t i;
    for (i = 0; i < t->nsecs; i++) {
        const struct insec *s = t->secs[i];
        fill_gap(t->out, from, s->addr, fill);
        from = s->addr + s->size;
    }
}

static void write_data(const struct outsec *o, const struct stmt *s)
{
    uint32_t offset = o->offset + (s->addr - o->addr), v = s->value;
    unsigned i;
    if (!fits(&offset, s->width))
        internal_error("The contents of a section are outside the output file");
    for (i = 0; i < s->width; i++) {
        file.p[offset + i] = (unsigned char)v;
        v >>= 8;
        if (i == 3 && s->value >> 31)
            v = 0xffffffff;
    }
}

static void write_outsec(const struct outsec *o)
{
    const struct stmt *s;
    uint32_t at = o->addr, fill = o->fill;
    for (s = o->stmts; s; s = s->next) {
        switch (s->kind) {
        case STMT_ASSIGN:
            if (!s->sym && !s->provide)
                fill_gap(o, s->addr, s->value, fill);
            break;
        case STMT_SLOT:
            write_slot(s->slot, fill);
            break;
        case STMT_DATA:
            write_data(o, s);
            break;
        case STMT_FILL:
            fill = s->value;
            break;
        }
        at = s->end;
    }
    fill_gap(o, at, o->rest.addr, fill);
    write_slot(&o->rest, fill);
}

/* The sections made by the linker. */
static struct object own;

/* Append the sections of T to the lists of their objects if their output section is in
   the file. */
static void list_slot(const struct slot *t)
{
    size_t i;
    if (!t->out->index)
        return;
    for (i = 0; i < t->nsecs; i++) {
        struct object *obj = t->secs[i]->obj ? t->secs[i]->obj : &own;
        obj->placed = grow(obj->placed, obj->nplaced, sizeof *obj->placed);
        obj->placed[obj->nplaced++] = t->secs[i];
    }
}

static void list_outsec(const struct outsec *o)
{
    const struct stmt *s;
    if (!o->has_data)
        return;
    for (s = o->stmts; s; s = s->next)
        if (s->kind == STMT_SLOT)
            list_slot(s->slot);
    list_slot(&o->rest);
}

static void write_placed(const struct object *obj)
{
    size_t i;
    for (i = 0; i < obj->nplaced; i++)
        write_section(obj->placed[i]);
}

/* Relocate the stabs of the section *STAB and merge them. */
static void merge_stabs(struct insec **stab)
{
    struct insec *s = xmalloc(sizeof *s);
    unsigned char *p;
    /* Those that the script takes are in the output twice. */
    *s = **stab;
    s->slot = NULL;
    s->type = SHT_PROGBITS;
    *stab = s;
    /* The places of its relocations count from its own start. */
    s->addr = 0;
    if (s->is_relocated) {
        stabs_merge(s, s->data);
        return;
    }
    read_section(s);
    p = xmalloc((size_t)s->size + 1);
    if (s->size)
        memcpy(p, s->data, s->size);
    relocate(s, p);
    stabs_merge(s, p);
    free(p);
}

/* The table of the overlays, and the names that its entries have. */
static struct buf overlay_table;
static struct strings overlay_names;

/* Add the tables of OBJ.  Their entries get names of the output, instead of those of the
   object, and may go on in zeros. */
static void add_overlays(struct object *obj)
{
    size_t i, k;
    for (i = 0; i < obj->noverlays; i++) {
        struct insec *s = obj->overlays[i];
        const unsigned char *data = object_contents(s);
        size_t n = object_count_overlays(s), size = n * OVERLAY_SIZE, names_size;
        unsigned char *p = xcalloc(size > s->size ? size : s->size, 1);
        const char *names;
        if (s->size)
            memcpy(p, data, s->size);
        object_read_relocs(s);
        relocate(s, p);
        /* It may be one of stabs as well. */
        s->data = p;
        s->is_relocated = 1;
        names = object_linked_strings(s, p, &names_size);
        for (k = 0; k < n; k++) {
            uint32_t name = get_le32(p + k * OVERLAY_SIZE);
            size_t at = buf_put(&overlay_table, p + k * OVERLAY_SIZE, OVERLAY_SIZE);
            put_le32(overlay_table.p + at,
                     strings_put(&overlay_names, name < names_size ? names + name : ""));
        }
    }
}

/* Whether the output has symbolic debugging information. */
static int with_mdebug;

/* Write the sections of the objects, object by object, which shows where
   output sections overlap, and those of the linker. */
static void write_sections(void)
{
    const struct item *item;
    size_t i, k;
    for (item = items; item; item = item->next)
        if (item->out)
            list_outsec(item->out);
    for (i = 0; i < nobjects; i++) {
        struct object *obj = objects[i], before = *obj;
        /* The linker's own has only got room there, and no relocations. */
        if (obj->is_own) {
            for (k = 0; k < obj->nplaced; k++)
                obj->placed[k]->nrel = 0;
            continue;
        }
        /* It is read again for this. */
        if (opt.trace)
            printf("%s\n", obj->path);
        object_rewind(obj);
        write_placed(obj);
        add_overlays(obj);
        for (k = 0; stabs_kept() && k < obj->nstabs; k++)
            merge_stabs(&obj->stabs[k]);
        if (with_mdebug)
            mdebug_merge(obj);
        /* The symbols that are read for relocations are not those of the output. */
        obj->symtab = before.symtab;
        obj->strtab = before.strtab;
        obj->strsize = before.strsize;
    }
    write_placed(&own);
}

/* The contents of the output sections.  What the script puts between those of
   the objects comes last; with -no-keep-memory that is also written where there
   are no contents. */
static void write_contents(void)
{
    const struct item *i;
    write_sections();
    for (i = items; i; i = i->next)
        if (i->out && (i->out->has_data || opt.no_keep_memory))
            write_outsec(i->out);
}

static struct buf symtab;
static struct strings strtab;
static unsigned nsymbols;

static void add_symbol(const char *name, uint32_t value, uint32_t size, int bind, int type,
                       int other, unsigned shndx)
{
    unsigned char t[SYM_SIZE];
    put_le32(t, strings_put(&strtab, name));
    put_le32(t + 4, value);
    put_le32(t + 8, size);
    t[12] = (unsigned char)(bind << 4 | type);
    t[13] = (unsigned char)other;
    put_le16(t + 14, shndx);
    buf_put(&symtab, t, sizeof t);
    nsymbols++;
}

/* The names of the file of -retain-symbols-file, which are the only local
   symbols kept if there is one. */
static struct strings retained;

void output_retain(const char *path)
{
    size_t size;
    char *p, *next;
    unsigned char *data = read_file(path, &size);
    if (!data)
        fatal(0, "Could not open retained symbols file %s", path);
    strings_put(&retained, "");
    for (p = file_text(data); *p; p = next) {
        char *end = p;
        while ((unsigned char)*end > ' ')
            end++;
        next = *end ? end + 1 : end;
        *end = 0;
        strings_put(&retained, p);
    }
}

static int is_retained(const char *name)
{
    return !retained.buf.len || (*name && strings_has(&retained, name));
}

/* The local symbols of OBJ. */
static void add_locals(struct object *obj)
{
    unsigned i;
    obj->locals = xcalloc(obj->nsyms + 1, sizeof *obj->locals);
    for (i = 0; i < obj->nsyms; i++) {
        const unsigned char *p = obj->symtab + i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14), type = p[12] & 15;
        uint32_t value = get_le32(p + 4);
        const char *name = object_string(obj, get_le32(p));
        if (!object_symbol_counts(obj, i) || p[12] >> 4 != STB_LOCAL || type == STT_SECTION ||
            (obj->gone && obj->gone[i]))
            continue;
        if (object_section(obj, shndx)) {
            const struct insec *s = obj->secs[shndx];
            if (!s->slot || value == 0xffffffff)
                continue;
            value += output_address(s);
            shndx = s->slot->out->index;
        } else if (shndx != SHN_ABS) {
            continue;
        }
        if (opt.discard_locals || (opt.discard_labels && *name == '$') || !is_retained(name))
            continue;
        obj->locals[i] = nsymbols;
        add_symbol(name, value, get_le32(p + 8), STB_LOCAL, (int)type, p[13], shndx);
    }
}

/* The symbol table, of a file with N section headers in all.  Returns
   the number of its local symbols. */
static unsigned make_symtab(unsigned n)
{
    struct symbol *s;
    unsigned i, nlocals;
    size_t k;
    add_symbol("", 0, 0, 0, 0, 0, 0);
    for (i = 1, k = 0; i < n; i++) {
        uint32_t addr = 0;
        if (k < nouts && outs[k]->index == i)
            addr = opt.relocatable ? 0 : outs[k++]->addr;
        add_symbol("", addr, 0, STB_LOCAL, STT_SECTION, 0, i);
    }
    for (k = 0; k < nobjects; k++)
        add_locals(objects[k]);
    nlocals = nsymbols;
    for (s = symbols; s; s = s->next) {
        const struct outsec *o = s->kind == SYM_SECTION || s->kind == SYM_OUTSEC ?
                                 s->sec->slot->out : NULL;
        s->index = 0;
        if (!sym_kept(s))
            continue;
        s->index = nsymbols;
        if (s->kind == SYM_COMMON)
            add_symbol(s->name, s->align, s->size, STB_GLOBAL, s->type, s->other,
                       s->small ? SHN_MIPS_SCOMMON : SHN_COMMON);
        else
            add_symbol(s->name, sym_output_address(s), s->size, STB_GLOBAL, s->type, s->other,
                       o ? o->index : s->kind == SYM_UNDEFINED ? SHN_UNDEF : SHN_ABS);
    }
    return nlocals;
}

static void put_relocs(struct buf *b, const struct insec *s)
{
    const struct object *obj = s->obj;
    size_t i;
    for (i = 0; i < s->nrel; i++) {
        const unsigned char *r = s->rel + i * REL_SIZE, *p;
        uint32_t info = get_le32(r + 4);
        unsigned sym = info >> 8, shndx, index = 0;
        if (!is_kept(s, i))
            continue;
        if (sym_of(obj, sym)) {
            index = opt.strip_all ? 0 : sym_of(obj, sym)->index;
        } else {
            p = sym_entry(obj, sym);
            shndx = get_le16(p + 14);
            if (shndx < obj->nsecs && obj->secs[shndx] && obj->secs[shndx]->slot)
                index = obj->secs[shndx]->slot->out->index;
            if ((p[12] & 15) != STT_SECTION)
                index = opt.strip_all || sym >= obj->nsyms ? 0 :
                        obj->locals[object_own_symbol(obj, sym)];
        }
        /* Its place stays that before functions were left out. */
        buf_put32(b, output_address(s) + get_le32(r));
        buf_put32(b, index << 8 | (info & 0xff));
    }
}

static void write_relocs(const struct outsec *o)
{
    struct buf b = {0};
    size_t i, k;
    for (i = 0; i < nobjects; i++)
        for (k = 0; k < objects[i]->nplaced; k++)
            if (objects[i]->placed[k]->slot->out == o)
                put_relocs(&b, objects[i]->placed[k]);
    if (b.len)
        memcpy(file.p + o->rel_offset, b.p, b.len);
    free(b.p);
}

/* Add the N bytes at P, or zeros, at the next multiple of ALIGN, with zeros on the way,
   where sections may be.  Returns where they are. */
static uint32_t append(const unsigned char *p, size_t n, uint32_t align)
{
    uint32_t at = align_up(file_end, align);
    if (at + n > file.len)
        buf_put(&file, NULL, at + n - file.len);
    memset(file.p + file_end, 0, at - file_end);
    if (p)
        memcpy(file.p + at, p, n);
    else
        memset(file.p + at, 0, n);
    file_end = at + (uint32_t)n;
    return at;
}

/* Where the relocations of the merged stabs are, and how many.  There are none unless a
   section that the script does not take has any. */
static uint32_t stab_rels, stab_rels_end, nstab_rels;
static int has_stab_rels;

static void find_stab_relocs(void)
{
    size_t i, k;
    for (i = 0; opt.relocatable && i < nobjects; i++)
        for (k = 0; k < objects[i]->nstabs; k++)
            has_stab_rels |= !objects[i]->stabs[k]->slot && objects[i]->stabs[k]->rel;
}

static void count_stab_relocs(void)
{
    size_t i, j, k;
    if (!has_stab_rels)
        return;
    for (i = 0; i < nobjects; i++)
        for (j = 0; j < objects[i]->nstabs; j++)
            for (k = 0; k < objects[i]->stabs[j]->nrel; k++)
                nstab_rels += is_kept(objects[i]->stabs[j], k);
    stab_rels = append(NULL, stabs_kept() ? nstab_rels * REL_SIZE : 0, 4);
    stab_rels_end = file_end;
}

static void write_stab_relocs(void)
{
    struct buf b = {0};
    size_t i, k;
    if (!nstab_rels || !stabs_kept())
        return;
    for (i = 0; i < nobjects; i++)
        for (k = 0; k < objects[i]->nstabs; k++)
            put_relocs(&b, objects[i]->stabs[k]);
    memcpy(file.p + stab_rels, b.p, b.len);
    free(b.p);
}

/* Where the merged stabs and their strings are. */
static uint32_t stabs_offset, stabstr_offset;

static void append_stabs(void)
{
    stabs_finish();
    stabs_offset = append(stabs.p, stabs.len, 4);
    stabstr_offset = append(stabs_strings.buf.p, stabs_strings.buf.len, 1);
}

/* Their headers.  The symbol table has the index SYMTAB. */
static void stabs_headers(unsigned symtab)
{
    unsigned n = nheaders;
    section_header(".stab", SHT_PROGBITS, 0, 0, stabs_offset, (uint32_t)stabs.len, n + 1, 0, 4,
                   STAB_SIZE);
    section_header(".stabstr", SHT_STRTAB, 0, 0, stabstr_offset,
                   (uint32_t)stabs_strings.buf.len, 0, 0, 1, 0);
    if (has_stab_rels)
        section_header(".rel.stab", SHT_REL, 0, 0, stab_rels, nstab_rels * REL_SIZE,
                       symtab, n, 4, REL_SIZE);
}

static void write_elf_header(uint32_t entry, uint32_t shoff, uint32_t shstrndx)
{
    static const unsigned char ident[16] = {0x7f, 'E', 'L', 'F', 1, 1, 1};
    struct buf h = {0};
    buf_put(&h, ident, sizeof ident);
    buf_put16(&h, opt.relocatable ? ET_REL : ET_EXEC);
    buf_put16(&h, EM_MIPS);
    buf_put32(&h, 1);
    buf_put32(&h, entry);
    buf_put32(&h, opt.relocatable ? 0 : EHDR_SIZE);
    buf_put32(&h, shoff);
    buf_put32(&h, OUTPUT_FLAGS);
    buf_put16(&h, EHDR_SIZE);
    buf_put16(&h, opt.relocatable ? 0 : PHDR_SIZE);
    buf_put16(&h, (uint32_t)nsegments);
    buf_put16(&h, SHDR_SIZE);
    buf_put16(&h, nheaders);
    buf_put16(&h, shstrndx);
    memcpy(file.p, h.p, h.len);
}

static void write_program_headers(void)
{
    struct buf h = {0};
    size_t i;
    for (i = 0; i < nsegments; i++) {
        const struct segment *g = &segments[i];
        buf_put32(&h, g->type);
        buf_put32(&h, g->offset);
        buf_put32(&h, g->addr);
        buf_put32(&h, g->lma);
        buf_put32(&h, g->filesz);
        buf_put32(&h, g->memsz);
        buf_put32(&h, g->flags);
        buf_put32(&h, g->align);
    }
    if (h.len)
        memcpy(file.p + EHDR_SIZE, h.p, h.len);
}

/* The header of O. */
static void outsec_header(const struct outsec *o)
{
    section_header(o->name, o->type, o->flags, o->addr, o->offset, o->size, 0, 0, o->align,
                   o->type == SHT_MIPS_REGINFO);
}

/* Place O in the file at END or behind.  Returns where it ends. */
static uint32_t append_outsec(struct outsec *o, uint32_t end)
{
    o->offset = align_up(end, o->align);
    return o->offset + o->size;
}

/* Where the table of the overlays and their names are. */
static uint32_t overlay_table_offset, overlay_names_offset;

/* They are there if any section is for an overlay, even without entries. */
static void append_overlays(void)
{
    overlay_table_offset = append(overlay_table.p, overlay_table.len, 4);
    strings_put(&overlay_names, "");
    overlay_names_offset = append(overlay_names.buf.p, overlay_names.buf.len, 1);
}

static void overlay_headers(void)
{
    section_header(".DVP.ovlytab", SHT_DVP_OVERLAY_TABLE, SHF_WRITE, 0, overlay_table_offset,
                   (uint32_t)overlay_table.len, nheaders + 1, 0, 4, OVERLAY_SIZE);
    section_header(".DVP.ovlystrtab", SHT_STRTAB, SHF_WRITE, 0, overlay_names_offset,
                   (uint32_t)overlay_names.buf.len, 0, 0, 1, 0);
}

/* Print the names of the files that are read again for their local symbols, which
   is twice with -no-keep-memory: for these and for their strings. */
static void trace_symbols(void)
{
    size_t i;
    if (opt.strip_all || opt.discard_locals)
        return;
    for (i = 0; i < nobjects; i++) {
        const char *path = objects[i]->path;
        unsigned n = object_count_symtabs(objects[i]);
        if (n && objects[i]->lost && !opt.no_keep_memory)
            printf("%s\n", path);
        for (; n && opt.no_keep_memory && !objects[i]->is_own; n--)
            printf("%s\n%s\n", path, path);
    }
}

/* The output file while it is open, and whether it has been written. */
static FILE *output;
static int finished;
/* Where the contents of the output begin. */
static uint32_t headers_end;

void output_discard(void)
{
    if (finished)
        return;
    if (output) {
        /* The program headers have been written before anything else, and with
           -no-keep-memory the sections as well. */
        if (opt.keep_output && opt.no_keep_memory)
            fwrite(file.p, 1, written_end, output);
        else if (opt.keep_output && nsegments)
            fwrite(file.p, 1, headers_end, output);
        fclose(output);
    }
    if (!opt.keep_output)
        remove_file(opt.output ? opt.output : DEFAULT_OUTPUT);
}

void output_write(void)
{
    uint32_t end, symtab_offset, strtab_offset, names_offset, shoff;
    unsigned nlocals = 0, n;
    struct buf mdebug = {0};
    struct value entry = {0, NULL};
    size_t i;
    with_mdebug = !opt.strip_all && !opt.strip_debug && mdebug_any();
    collect_outsecs();
    if (opt.relocatable) {
        end = EHDR_SIZE;
        for (i = 0; i < nouts; i++)
            end = append_outsec(outs[i], end);
    } else {
        end = make_segments();
        for (i = 0; i < nouts; i++)
            if (!is_loaded(outs[i]) && !outs[i]->phdr)
                end = append_outsec(outs[i], end);
    }
    if (!opt.strip_all && !opt.discard_locals)
        for (i = 0; i < nobjects; i++)
            object_reread_symbols(objects[i]);
    n = nindexes + with_mdebug + 1;
    if (layout_overlays)
        n += 2;
    if (end > MAX_FILE && !opt.no_keep_memory)
        fatal(0, TOO_LARGE);
    if (opt.trace)
        trace_symbols();
    if (opt.entry && !strcmp(opt.entry, "."))
        entry.v = layout_end;
    else if (opt.entry && !sym_strong(opt.entry, &entry) && !opt.relocatable)
        error(33, "Entry point label %s not defined", opt.entry);
    output = create_file(opt.output, "wb");
    if (!output)
        fatal(55, "Could not open output file %s", opt.output);
    /* The headers are there even if the contents end before them. */
    headers_end = position = EHDR_SIZE + (uint32_t)nsegments * PHDR_SIZE;
    buf_put(&file, NULL, max_of(end > MAX_FILE ? 0 : end, position));
    file_end = end;
    write_program_headers();
    write_to(nsegments ? position : 0);
    object_overwrite(opt.output, &written);
    find_stab_relocs();
    write_contents();
    if (end > MAX_OFFSET)
        file_end = position;
    else if (end > MAX_FILE)
        fatal(0, TOO_LARGE);
    for (i = 0; i < nouts; i++)
        if (outs[i]->has_rels) {
            outs[i]->nrel = count_relocs(outs[i]);
            outs[i]->rel_offset = append(NULL, outs[i]->nrel * REL_SIZE, 4);
        }
    count_stab_relocs();
    if (stabs_any()) {
        n += 2 + has_stab_rels;
        append_stabs();
    }
    if (layout_overlays)
        append_overlays();
    /* The end of the relocations of stabs that are left out is the size in the empty
       header. */
    if (has_stab_rels && !stabs_any())
        section_header("", 0, 0, 0, 0, stab_rels_end, opt.strip_all ? 0 : n + 1, 0, 0, 0);
    else
        section_header("", 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (i = 0; i < nouts; i++) {
        outsec_header(outs[i]);
        if (outs[i]->has_rels)
            section_header(xasprintf(".rel%s", outs[i]->name), SHT_REL, 0, 0, outs[i]->rel_offset,
                           outs[i]->nrel * REL_SIZE, opt.strip_all ? 0 : n + 1, outs[i]->index, 4,
                           REL_SIZE);
    }
    if (with_mdebug) {
        uint32_t offset = align_up(file_end, 4);
        mdebug_finish(&mdebug, offset);
        append(mdebug.p, mdebug.len, 4);
        section_header(".mdebug", SHT_MIPS_DEBUG, 0, 0, offset, (uint32_t)mdebug.len, 0, 0, 4, 1);
    }
    if (layout_overlays)
        overlay_headers();
    if (stabs_any())
        stabs_headers(n + 1);
    if (!opt.strip_all)
        nlocals = make_symtab(n + 3);
    for (i = 0; i < nouts; i++)
        if (outs[i]->nrel)
            write_relocs(outs[i]);
    write_stab_relocs();
    if (opt.strip_all) {
        strings_put(&names, ".shstrtab");
        names_offset = append(names.buf.p, names.buf.len, 1);
        section_header(".shstrtab", SHT_STRTAB, 0, 0, names_offset, (uint32_t)names.buf.len, 0,
                       0, 1, 0);
    } else {
        symtab_offset = append(symtab.p, symtab.len, 4);
        strtab_offset = append(strtab.buf.p, strtab.buf.len, 1);
        strings_put(&names, ".shstrtab");
        strings_put(&names, ".symtab");
        strings_put(&names, ".strtab");
        names_offset = append(names.buf.p, names.buf.len, 1);
        section_header(".shstrtab", SHT_STRTAB, 0, 0, names_offset, (uint32_t)names.buf.len, 0,
                       0, 1, 0);
        section_header(".symtab", SHT_SYMTAB, 0, 0, symtab_offset, (uint32_t)symtab.len, n + 2,
                       nlocals, 4, SYM_SIZE);
        section_header(".strtab", SHT_STRTAB, 0, 0, strtab_offset, (uint32_t)strtab.buf.len, 0, 0,
                       1, 0);
    }
    shoff = append(headers.p, headers.len, 4);
    write_elf_header(entry.v, shoff, n);
    fwrite(file.p, 1, file.len, output);
    finished = !fclose(output);
    output = NULL;
    if (!finished)
        fatal(0, "Error writing to file %s", opt.output);
}
