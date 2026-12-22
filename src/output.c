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
/* Where the contents may be: from behind the program headers to the end, which is said
   to be behind 2 GB if the size of one is less than 0. */
static uint32_t contents_start, contents_end;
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
    if (o->noload)
        return 0;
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
    struct phdr *p = NULL;
    for (i = items; i; i = i->next) {
        struct outsec *o = i->out;
        if (i->end && i->end->has_phdr)
            p = i->end->phdr;
        if (!o)
            continue;
        /* What names no program headers is in those of the section before. */
        if (o->has_phdr)
            p = o->phdr;
        o->phdr = o->like ? o->like->phdr : p;
        if (opt.relocatable)
            o->nrel = count_relocs(o);
        if (!o->size && !o->anchored && !(o->orphan && o->filled) && !o->has_rels)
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

static size_t count_phdrs(void)
{
    const struct phdr *p;
    size_t n = 0;
    for (p = phdrs; p; p = p->next)
        n++;
    return n;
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
        g->addr = start;
        g->lma = p->at ? p->at : start;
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

static void extend_segment(struct segment *g, const struct outsec *o)
{
    uint32_t end = o->lma + o->size - g->lma;
    g->flags |= segment_flags(o);
    g->align = max_of(g->align, o->align);
    g->memsz = end;
    if (o->has_data)
        g->filesz = end;
}

/* Sections are kept in one segment as long as they are close together and
   their addresses differ from those they are loaded to by the same. Those of
   overlays begin their own. */
static int compare_lma(const void *a, const void *b)
{
    const struct outsec *x = *(struct outsec *const *)a, *y = *(struct outsec *const *)b;
    return x->lma != y->lma ? (x->lma > y->lma) - (x->lma < y->lma) :
           (x->index > y->index) - (x->index < y->index);
}

static uint32_t make_segments(void)
{
    struct outsec **v = xcalloc(nouts, sizeof *v);
    size_t *in = xcalloc(nouts, sizeof *in);
    struct segment *g = NULL;
    size_t i, n = 0;
    uint32_t end, first = 0, last = 0, last_data = 0;
    int named = 0;
    for (i = 0; i < nouts; i++) {
        struct outsec *o = outs[i];
        if (!o->phdr) {
            if (is_loaded(o))
                v[n++] = o;
            continue;
        }
        /* The last one tells where the contents end if it has any. */
        if (!named || o->addr + o->size > last) {
            last = o->addr + o->size;
            if (o->has_data)
                last_data = last;
        }
        if (!named || o->addr < first)
            first = o->addr;
        named = 1;
    }
    qsort(v, n, sizeof *v, compare_lma);
    for (i = 0; i < n; i++) {
        struct outsec *o = v[i];
        if (!g || o->lma - (g->lma + g->memsz) > PAGE ||
            o->lma - g->lma != o->addr - g->addr || (o->overlay && (o->size || o->filled))) {
            g = add_segment(0);
            g->lma = o->lma;
            g->addr = o->addr;
        }
        extend_segment(g, o);
        o->offset = o->lma - g->lma;
        in[i] = nsegments - 1;
    }
    end = EHDR_SIZE + (uint32_t)(nsegments + count_phdrs()) * PHDR_SIZE;
    for (i = 0; i < nsegments; i++) {
        g = &segments[i];
        g->offset = align_up(end, g->align);
        end = g->offset + g->filesz;
    }
    for (i = 0; i < n; i++)
        v[i]->offset += segments[in[i]].offset;
    free(in);
    free(v);
    end = make_phdrs(end, first, last, last_data);
    return end;
}

/* The end of the file so far. */
static uint32_t file_end;

/* Whether the contents are put together in memory before they are written. */
static int has_image(void)
{
    return contents_end > contents_start && contents_end <= MAX_OFFSET && !opt.no_keep_memory;
}

/* Whether LEN bytes at OFFSET are within the contents.  Behind the largest offset
   there is no telling, nor if they end before they start or are not kept in memory. */
static int fits(uint32_t offset, uint32_t len)
{
    if (!has_image())
        return 1;
    return offset >= contents_start && offset <= contents_end && len <= contents_end - offset;
}

/* What has been written of it.  The contents are kept in memory until all is done. */
static struct buf written;

/* Note that the file is written up to END. */
static void write_to(size_t end)
{
    written.p = file.p;
    if (end > written.len && end <= file.len)
        written.len = end;
}

/* The LEN bytes at OFFSET of the file, or others if it cannot be written. */
static unsigned char *place(uint32_t offset, uint32_t len)
{
    static struct buf none;
    /* What is behind the contents that did not have to be within them is in the file
       as well. */
    if (!has_image() && offset <= MAX_OFFSET && offset + len > file.len)
        buf_put(&file, NULL, offset + len - file.len);
    if (offset <= file.len && len <= file.len - offset) {
        write_to(opt.no_keep_memory ? offset + len : 0);
        return file.p + offset;
    }
    if (len > none.len)
        buf_put(&none, NULL, len - none.len);
    return none.p;
}

/* Where writing goes on. */
static uint32_t position;

/* Go to OFFSET, or complain and stay if it cannot be reached. */
static void seek_to(uint32_t offset)
{
    if (offset <= MAX_OFFSET) {
        position = offset;
        return;
    }
    system_error = NEGATIVE_SEEK;
    error(2, "Failed to SetFilePointer(\"%s\")", opt.output);
}

/* The LEN bytes at P have been put at OFFSET.  If that cannot be reached they are behind
   what was written last instead. */
static void wrote(const unsigned char *p, uint32_t offset, uint32_t len)
{
    if (offset > MAX_OFFSET) {
        if (len > MAX_OFFSET - position)
            return;
        if (position + len > file.len)
            buf_put(&file, NULL, position + len - file.len);
        memcpy(file.p + position, p, len);
    }
    position += len;
}

/* Fill O from the address FROM to TO with the 16 bits of FILL.  Only the first of
   these have to be within the sections; what is behind them is not written. */
static void fill_gap(const struct outsec *o, uint32_t from, uint32_t to, uint32_t fill)
{
    uint32_t offset = o->offset + (from - o->addr);
    size_t i, n;
    if (to == from || (!o->has_data && (int32_t)(to - from) < 0))
        return;
    if (!fits(offset, 2)) {
        if (!o->has_data)
            return;
        if (contents_end != contents_start)
            internal_error("The contents of a section are outside the output file");
    }
    seek_to(offset);
    /* What has no contents is not among those kept in memory, which are written last. */
    if (!o->has_data && has_image())
        return;
    if (!has_image() && offset <= MAX_OFFSET && to - from <= MAX_OFFSET)
        place(offset, to - from);
    if (offset > MAX_OFFSET) {
        if (to - from > MAX_OFFSET - position)
            return;
        offset = position;
        if (offset + (to - from) > file.len)
            buf_put(&file, NULL, offset + (to - from) - file.len);
    }
    n = offset < file.len ? file.len - offset : 0;
    if (n > to - from)
        n = to - from;
    if (has_image() && n > contents_end - offset)
        n = contents_end - offset;
    if ((fill >> 8 & 0xff) == (fill & 0xff))
        memset(file.p + offset, (int)(fill & 0xff), n);
    else
        for (i = 0; i < n; i++)
            file.p[offset + i] = (unsigned char)(fill >> 8 * (i & 1));
    position = offset + (uint32_t)n;
}

/* Whether there is anything of S to be read. */
static int is_read(const struct insec *s)
{
    return s->obj && s->type != SHT_NOBITS && s->type != SHT_MIPS_REGINFO;
}

/* Where sections are put together with -no-keep-memory or -strip-unused.  What a file does not
   have of one is what is left of those before it.  Larger ones are not kept there. */
#define MAX_SCRATCH 0x4000000
static struct buf scratch;
/* One that was too large for the memory has left none for the others. */
static int no_scratch;

static int uses_scratch(size_t size)
{
    return size && size <= MAX_SCRATCH && (opt.no_keep_memory || opt.strip_unused);
}

/* The SIZE bytes of the section S at P without the functions that it is left out of.  What
   is behind them stays as it is. */
static unsigned char *cut_out(const struct insec *s, const unsigned char *p, size_t size)
{
    unsigned char *left = unused_cut(s, p, (uint32_t)size);
    if (uses_scratch(size) && size <= scratch.len)
        memcpy(scratch.p, left, size);
    return left;
}

/* Put the SIZE bytes DATA of S at P and relocate them there or, if they are put together there,
   in the scratch memory, where relocations behind their end find what is left of others. */
static void relocate_to(struct insec *s, unsigned char *p, const unsigned char *data,
                        uint32_t size)
{
    const int is_scratch = uses_scratch(size) && size <= scratch.len;
    if (is_scratch) {
        memcpy(scratch.p, data, size);
        relocate(s, scratch.p, 0, (uint32_t)scratch.len - size);
        data = scratch.p;
    }
    memcpy(p, data, size);
    if (!is_scratch)
        relocate(s, p, 0, 0);
}

/* The image has whole pages. */
static size_t room_at(uint32_t offset)
{
    const uint32_t size = align_up(contents_end - contents_start, PAGE);
    return offset - contents_start < size ? size - (offset - contents_start) : 0;
}

static void read_contents(struct insec *s)
{
    const size_t size = s->ncuts ? s->full_size : s->size;
    const int is_direct = has_image() && !opt.strip_unused && s->slot;
    const unsigned char *p = opt.strip_unused || opt.no_keep_memory ? NULL : object_names(s);
    int uses_memory;
    if (p) {
        s->data = p;
        return;
    }
    if (is_direct)
        object_room = room_at(s->slot->out->offset + (s->addr - s->slot->out->addr));
    /* Stabs that are merged have memory of their own. */
    uses_memory = !is_direct && s->slot;
    p = no_scratch && uses_memory && size && !object_is_empty(s) ? object_no_contents(s) :
                                                                  object_contents(s);
    no_scratch |= uses_memory && size >= TOO_LARGE;
    object_room = OWN_ROOM;
    if (uses_scratch(size)) {
        if (size > scratch.len)
            buf_put(&scratch, NULL, size - scratch.len);
        if (object_there)
            memcpy(scratch.p, p, object_there < size ? object_there : size);
        if (object_there < size)
            p = memcpy(xmalloc(size), scratch.p, size);
    }
    s->data = s->ncuts && !s->whole ? cut_out(s, p, size) : p;
}

/* Read the relocations of S.  Functions have been left out of them already. */
static void read_relocs(struct insec *s)
{
    struct insec again = *s;
    if (!opt.strip_unused) {
        object_read_relocs(s);
        return;
    }
    object_read_relocs(&again);
    if (s->rel_index)
        unused_update(s, again.rel, again.nrel);
}

static void read_section(struct insec *s)
{
    if (!is_read(s))
        return;
    read_contents(s);
    read_relocs(s);
}

/* The last error of the system is ERROR_NUMBER, or stays if that is 0, for a part has been
   written then. */
static void write_error(int error_number)
{
    if (error_number)
        system_error = error_number;
    error(6, "Failed to WriteFile()");
    error_of_system();
}

/* Where a section of a negative size was to be written that is right behind the others,
   or 0, and where it would end. */
static uint32_t behind_contents, contents_back;

/* Nothing else is written then from that end up to where the section would be. */
static void clear_contents(void)
{
    const uint32_t start = outs[0]->offset, from = max_of(file_end, start);
    if (contents_back < start)
        memset(file.p + contents_back, 0, start - contents_back);
    memset(file.p + from, 0, behind_contents - from);
}

/* Whether the SIZE bytes of S are not in memory. */
static int is_lost(const struct insec *s, uint32_t size)
{
    return no_scratch && s->obj && s->type != SHT_NOBITS && size;
}

/* Complain if the SIZE bytes of S are not in memory.  The file reaches up to where they would
   be. */
static int fail_to_write(const struct insec *s, uint32_t size)
{
    if (!is_lost(s, size))
        return 0;
    write_error(NO_ACCESS);
    if (position == file.len) {
        behind_contents = position;
        contents_back = position + size;
    }
    if (position > file.len)
        buf_put(&file, NULL, position - file.len);
    return 1;
}

/* How far before the contents a section of a negative size may end. */
#define MOST_BEFORE 0x3e1000

/* Write what S holds to its place in the file. */
static void write_section(struct insec *s)
{
    const struct outsec *o = s->slot->out;
    uint32_t offset = o->offset + (s->addr - o->addr);
    uint32_t size = s->type == SHT_NOBITS ? s->size : s->size - s->grown;
    unsigned char *p;
    int is_negative, is_inside;
    /* The sections of overlays only have symbols. */
    if (s->type == SHT_DVP_OVERLAY || (s->type == SHT_NOBITS && !o->has_data) ||
        object_is_empty(s))
        return;
    /* One that has lost more than it had is written from before its place. */
    is_negative = (int32_t)size < 0 &&
                  (opt.strip_unused ? (int32_t)(offset + size) <= (int32_t)contents_end :
                                      !has_image() || (int32_t)(offset - contents_start + size) >=
                                                          -MOST_BEFORE);
    is_inside = !is_negative && fits(offset, s->type == SHT_MIPS_REGINFO ? s->size : size);
    if (is_negative && !opt.strip_unused) {
        /* Nothing is written of it, but its relocations count. */
        read_section(s);
        if (s->obj && s->type != SHT_NOBITS)
            relocate(s, (unsigned char *)s->data, 0, 0);
        seek_to(offset);
        fail_to_write(s, size);
        return;
    }
    if ((int32_t)size < 0 && !has_image() && s->obj && s->type != SHT_NOBITS) {
        seek_to(offset);
        if (!fail_to_write(s, size))
            write_error(opt.no_keep_memory ? NO_ACCESS : 0);
        return;
    }
    if (is_negative)
        internal_error("The size of a section is less than 0");
    if (!is_inside) {
        struct place at = object_place(s->obj, NULL, 0);
        if (!s->obj || s->type == SHT_NOBITS)
            internal_error("The contents of a section are outside the output file");
        error_at(at, 34, "Error while outputting section \"%s\"",
                 s->slot->section ? s->slot->section : "<default>");
        error_at(at, 0, "...outputting contribution from \"%s\"", s->obj->name);
        internal_error("The contents of a section are outside the output file");
    }
    if ((int32_t)size < 0)
        internal_error("The size of a section is less than 0");
    if (!opt.strip_unused)
        read_section(s);
    p = is_lost(s, size) ? (unsigned char *)s->data : place(offset, s->size);
    if (s->type == SHT_NOBITS) {
        seek_to(offset);
        memset(p, 0, size);
        wrote(p, offset, size);
        return;
    }
    if (s->type == SHT_MIPS_REGINFO) {
        seek_to(offset);
        memset(p, 0, s->size);
        memcpy(p, layout_reginfo, s->size < REGINFO_SIZE ? s->size : REGINFO_SIZE);
        wrote(p, offset, s->size);
        return;
    }
    if (s->obj && !opt.strip_unused && opt.no_keep_memory && p != s->data) {
        relocate_to(s, p, s->data, size);
    } else {
        if (size && p != s->data)
            memcpy(p, s->data, size);
        /* Sections are put together in memory only if that is kept. */
        if (s->obj && !opt.strip_unused) {
            if (offset <= file.len && p == file.p + offset)
                relocate(s, p, offset, (uint32_t)file.len - offset - size);
            else
                relocate(s, p, 0, 0);
        }
        if (uses_scratch(size) && size <= scratch.len)
            memcpy(scratch.p, p, size);
    }
    seek_to(offset);
    if (!fail_to_write(s, size))
        wrote(p, offset, size);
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
    unsigned char data[8];
    unsigned i;
    if (!fits(offset, s->width))
        internal_error("The contents of a section are outside the output file");
    for (i = 0; i < s->width; i++) {
        *place(offset + i, 1) = data[i] = (unsigned char)v;
        v >>= 8;
        if (i == 3 && s->value >> 31)
            v = 0xffffffff;
    }
    for (i = 0; i < s->width; i += 4) {
        seek_to(offset + i);
        wrote(data + i, offset + i, s->width < 4 ? s->width : 4);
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
            fill_gap(o, s->addr, s->slot->addr, fill);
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
    /* The table of the overlays counts as contents, for which there is no place. */
    if (!o->has_data && o->type == SHT_NOBITS)
        return;
    for (s = o->stmts; s; s = s->next)
        if (s->kind == STMT_SLOT)
            list_slot(s->slot);
    list_slot(&o->rest);
}

/* Relocate S in memory, with the functions that it is left out of. */
static void relocate_section(struct insec *s)
{
    uint32_t before = s->size, size = s->size - s->grown;
    unsigned char *p;
    size_t i;
    if (s->type == SHT_DVP_OVERLAY)
        return;
    read_section(s);
    if ((!s->nrel && !s->whole) || !s->data || s->type == SHT_NOBITS)
        return;
    for (i = 0; s->whole && i < s->ncuts; i++)
        size += s->cuts[i].size;
    /* Of one that has lost more than it had there is nothing. */
    if ((int32_t)size < 0)
        size = 0;
    p = xmalloc((size_t)size + 1);
    s->size = size + s->grown;
    relocate_to(s, p, s->data, size);
    s->size = before;
    s->data = s->whole ? cut_out(s, p, size) : p;
}

static void write_placed(const struct object *obj)
{
    size_t i;
    for (i = 0; i < obj->nplaced; i++) {
        if (opt.strip_unused)
            relocate_section(obj->placed[i]);
        write_section(obj->placed[i]);
    }
}

/* Relocate the stabs of the section *STAB and merge them. */
static void merge_stabs(struct insec **stab)
{
    struct insec *s = xmalloc(sizeof *s), *t;
    unsigned char *p;
    int placed, is_read;
    /* Those that the script takes are in the output twice. */
    *s = **stab;
    placed = s->slot != NULL;
    s->slot = NULL;
    s->type = SHT_PROGBITS;
    /* No function is left out of these, */
    if (s->ncuts)
        s->size = s->full_size;
    s->ncuts = 0;
    /* and the contents may have been relocated in their other place. */
    is_read = !placed && s->data;
    *stab = s;
    s->addr = (uint32_t)stabs.len;
    if (s->size >= TOO_LARGE)
        fatal(0, "The stabs of %s do not fit in memory", s->obj->name);
    if (!is_read)
        read_contents(s);
    p = xmalloc((size_t)s->size + 1);
    if (s->size)
        memcpy(p, s->data, s->size);
    for (t = stabs_table(s, NULL); t; t = stabs_table(s, t)) {
        t->slot = NULL;
        t->type = s->type;
        t->addr = s->addr;
        t->data = s->data;
        if (!placed || opt.no_keep_memory)
            read_relocs(t);
        relocate(t, p, 0, 0);
    }
    stabs_merge(s, p);
    free(p);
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
        write_placed(objects[i]);
        for (k = 0; stabs_kept() && k < objects[i]->nstabs; k++)
            merge_stabs(&objects[i]->stabs[k]);
        if (with_mdebug)
            mdebug_merge(objects[i]);
    }
    write_placed(&own);
}

/* The contents of the output sections.  What the script puts between those of
   the objects comes last. */
static void write_contents(void)
{
    const struct item *i;
    write_sections();
    for (i = items; i; i = i->next)
        if (i->out)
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
    if (opt.trace)
        printf("%s\n", path);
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

/* Take the local symbols of the output from what the table of OBJ is now. */
static void take_locals(struct object *obj)
{
    obj->local_symtab = obj->symtab;
    obj->local_strtab = obj->strtab;
    obj->local_strsize = obj->strsize;
}

static void add_locals(struct object *obj)
{
    unsigned i;
    struct object from = *obj;
    from.strtab = obj->local_strtab;
    from.strsize = obj->local_strsize;
    obj->locals = xcalloc(obj->nsyms + 1, sizeof *obj->locals);
    for (i = 0; i < obj->nsyms; i++) {
        const unsigned char *p = obj->local_symtab + i * SYM_SIZE;
        unsigned shndx = get_le16(p + 14), type = p[12] & 15;
        uint32_t value = get_le32(p + 4);
        const char *name = object_string(&from, get_le32(p));
        if (!object_symbol_counts(obj, i) || p[12] >> 4 != STB_LOCAL || type == STT_SECTION ||
            (obj->gone && obj->gone[i]))
            continue;
        if (object_section(obj, shndx)) {
            const struct insec *s = obj->secs[shndx];
            if (!s->slot)
                continue;
            value += output_address(s);
            shndx = s->slot->out->index;
        } else if (shndx != SHN_ABS) {
            continue;
        }
        if (opt.discard_locals || (opt.discard_labels && !strncmp(name, ".L", 2)) ||
            !is_retained(name))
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
    struct object from, *obj = &from;
    size_t i;
    if (!s->nrel)
        return;
    from = *s->obj;
    if (s->symtab) {
        from.symtab = s->symtab;
        from.strtab = s->strtab;
        from.strsize = s->strsize;
    }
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

/* Whether the section of the stabs S is in the output as such, as the names of a table of
   overlays, too. */
static int is_placed(const struct insec *s)
{
    const struct insec *linked;
    for (linked = object_section(s->obj, s->index); linked; linked = linked->other)
        if (linked->slot)
            return 1;
    return s->slot != NULL;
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
            has_stab_rels |= !is_placed(objects[i]->stabs[k]) && objects[i]->stabs[k]->rel;
}

static void count_stab_relocs(void)
{
    struct insec *s, *t;
    size_t i, j, k;
    if (!has_stab_rels)
        return;
    for (i = 0; i < nobjects; i++)
        for (j = 0; j < objects[i]->nstabs; j++) {
            s = objects[i]->stabs[j];
            for (t = stabs_table(s, NULL); t; t = stabs_table(s, t))
                for (k = 0; k < t->nrel; k++)
                    nstab_rels += is_kept(t, k);
        }
    stab_rels = append(NULL, stabs_kept() ? nstab_rels * REL_SIZE : 0, 4);
    stab_rels_end = file_end;
}

static void write_stab_relocs(void)
{
    struct buf b = {0};
    struct insec *s, *t;
    size_t i, k;
    if (!nstab_rels || !stabs_kept())
        return;
    for (i = 0; i < nobjects; i++)
        for (k = 0; k < objects[i]->nstabs; k++) {
            s = objects[i]->stabs[k];
            for (t = stabs_table(s, NULL); t; t = stabs_table(s, t))
                put_relocs(&b, t);
        }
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
    uint32_t flags = o->flags, entsize = o->type == SHT_MIPS_REGINFO;
    if (o->noload)
        flags &= ~(uint32_t)SHF_ALLOC;
    if (!o->size && o->type == SHT_NOBITS)
        flags |= SHF_ALLOC;
    section_header(o->name, o->type, flags, o->addr, o->offset, o->size,
                   o->names ? o->names->index : 0, 0, o->align, entsize);
}

/* Place O in the file at END or behind.  Returns where it ends. */
static uint32_t append_outsec(struct outsec *o, uint32_t end)
{
    o->offset = align_up(end, o->align);
    return o->offset + o->size;
}

/* The output file while it is open, and whether it has been written. */
static FILE *output;
static int finished;

void output_discard(void)
{
    if (finished)
        return;
    if (output) {
        /* The program headers have been written before anything else. */
        if (opt.keep_output && nsegments)
            fwrite(file.p, 1, contents_start, output);
        fclose(output);
    }
    if (!opt.keep_output)
        remove_file(opt.output ? opt.output : DEFAULT_OUTPUT);
}

void output_write(void)
{
    uint32_t end, symtab_offset, strtab_offset, names_offset, shoff;
    unsigned nlocals = 0, n;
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
    if (!input_symbols)
        fatal(40, "No input objects containing code.");
    for (i = 0; !opt.strip_all && i < nobjects; i++) {
        if (!opt.discard_locals && object_has_symtab(objects[i]))
            object_reread_symbols(objects[i]);
        take_locals(objects[i]);
    }
    n = nindexes + 1;
    if (opt.entry && !strcmp(opt.entry, "."))
        entry.v = layout_end;
    else if (opt.entry && !sym_strong(opt.entry, &entry) && !opt.relocatable)
        error(33, "Entry point label %s not defined", opt.entry);
    if (!is_file(full_path(opt.output)))
        system_error = NO_SUCH_FILE;
    output = create_file(opt.output, "wb");
    if (!output)
        fatal(55, "Could not open output file %s", opt.output);
    contents_start = EHDR_SIZE + (uint32_t)nsegments * PHDR_SIZE;
    contents_end = end;
    /* What follows sections of a negative size is written over the headers. */
    buf_put(&file, NULL, max_of(end <= MAX_OFFSET ? end : 0, contents_start));
    file_end = end;
    position = contents_start;
    write_program_headers();
    write_to(contents_start);
    input_overwrite(opt.output, &written);
    find_stab_relocs();
    write_contents();
    if (end > MAX_OFFSET) {
        /* What follows comes behind what was written last then. */
        seek_to(end);
        file_end = position;
    }
    for (i = 0; i < nouts; i++)
        if (outs[i]->has_rels) {
            outs[i]->nrel = count_relocs(outs[i]);
            outs[i]->rel_offset = append(NULL, outs[i]->nrel * REL_SIZE, 4);
        }
    count_stab_relocs();
    if (with_mdebug)
        n += (unsigned)mdebug_count();
    if (stabs_any())
        n += 2 + has_stab_rels;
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
    if (stabs_any())
        append_stabs();
    for (i = 0; with_mdebug && i < mdebug_count(); i++) {
        struct buf mdebug = {0};
        uint32_t offset = align_up(file_end, 4);
        mdebug_finish(i, &mdebug, offset);
        append(mdebug.p, mdebug.len, 4);
        section_header(mdebug_name(i), SHT_MIPS_DEBUG, 0, 0, offset, (uint32_t)mdebug.len, 0, 0,
                       4, 1);
        free(mdebug.p);
    }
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
    if (end <= MAX_OFFSET && file_end < behind_contents)
        clear_contents();
    if (msg_errors && !opt.keep_output)
        return;
    fwrite(file.p, 1, file.len, output);
    finished = !fclose(output);
    output = NULL;
    if (!finished)
        fatal(0, "Error writing to file %s", opt.output);
}
