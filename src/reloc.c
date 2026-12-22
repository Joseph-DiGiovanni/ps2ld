/* Relocating the contents of sections.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <string.h>

#include "elf.h"
#include "layout.h"
#include "msg.h"
#include "object.h"
#include "reloc.h"
#include "sym.h"
#include "util.h"

/* What messages call OBJ. */
#define FILE_NAME(obj) ((obj)->path)

/* The global pointer. */
static int find_gp(uint32_t *gp)
{
    struct value v;
    if (!sym_strong("_gp", &v)) {
        *gp = 0x7ff0;
        return opt.relocatable;
    }
    *gp = v.v;
    return 1;
}

/* What a relocation refers to. */
struct target {
    const char *name;
    uint32_t v;
    uint32_t gp;                /* what the addend of a GP-relative relocation
                                   is relative to */
    int lost;                   /* nothing that a relocatable output could
                                   refer to */
};

/* Find the symbol I of the object of S, which a relocation refers to.
   Returns 0 if it has no address. */
static int find_target(const struct insec *s, unsigned i, struct target *t)
{
    const struct object *obj = s->obj;
    struct symbol *y;
    const unsigned char *p;
    unsigned shndx;
    int is_section;
    y = sym_of(obj, i);
    /* One that nothing in the list refers to is not known. */
    if (y && y->kind == SYM_UNDEFINED && !y->listed)
        y = NULL;
    if (y) {
        t->name = y->name;
        t->v = opt.relocatable ? 0 : sym_address(y);
        t->gp = 0;
        if (y->kind != SYM_UNDEFINED || y->bind == STB_WEAK || opt.relocatable)
            return 1;
        if (!opt.warn_once)
            error("Reference to undefined symbol %s in file %s", y->name, FILE_NAME(obj));
        else if (!y->reported)
            error("Reference to undefined symbol %s in file %s (total of %u references)",
                  y->name, FILE_NAME(obj), y->references);
        else
            return 1;
        y->reported = 1;
        return 0;
    }
    p = sym_entry(obj, i);
    shndx = get_le16(p + 14);
    is_section = (p[12] & 15) == STT_SECTION;
    if (!is_section && p[12] >> 4 != STB_LOCAL) {
        error("Reference to undefined symbol %s in file %s", object_string(obj, get_le32(p)),
              FILE_NAME(obj));
        return 0;
    }
    if (is_section && shndx < obj->nsecs && !obj->secs[shndx]) {
        t->name = object_section_name(obj, shndx);
        t->v = 0;
        t->gp = opt.relocatable ? 0 : obj->gp;
        t->lost = 1;
        return 1;
    }
    if (shndx >= obj->nsecs || !obj->secs[shndx]) {
        error("Reference to undefined section number 0x%x in file %s", shndx, FILE_NAME(obj));
        return 0;
    }
    t->name = is_section ? obj->secs[shndx]->name : object_string(obj, get_le32(p));
    t->v = output_address(obj->secs[shndx]) + (is_section ? 0 : get_le32(p + 4));
    if (opt.relocatable && !is_section)
        t->v = 0;
    t->gp = opt.relocatable ? 0 : obj->gp;
    return 1;
}

static uint32_t sign_extend(uint32_t v)
{
    return ((v & 0xffff) ^ 0x8000) - 0x8000;
}

/* The section that is relocated. */
struct work {
    const struct insec *s;
    unsigned char *p;           /* its contents */
    size_t first, end;          /* the relocations of the table */
};

/* The word at OFFSET of S, whose contents are at P.  It may begin before them or end behind
   them, where there are zeros.  This is how many bytes of it there are from the byte *SKIP
   on. */
static size_t word_size(const struct insec *s, uint32_t offset, uint32_t *skip)
{
    uint32_t size = s->size - s->grown;
    *skip = offset > 0xfffffffc ? 0 - offset : 0;
    offset += *skip;
    return offset >= size ? 0 : size - offset < 4 - *skip ? size - offset : 4 - *skip;
}

static uint32_t read_word(const struct insec *s, const unsigned char *p, uint32_t offset)
{
    unsigned char word[4] = {0};
    uint32_t skip;
    size_t n = word_size(s, offset, &skip);
    if (n == 4)
        return get_le32(p + offset);
    if (n)
        memcpy(word + skip, p + (uint32_t)(offset + skip), n);
    return get_le32(word);
}

static void write_word(const struct insec *s, unsigned char *p, uint32_t offset, uint32_t w)
{
    unsigned char word[4];
    uint32_t skip;
    size_t n = word_size(s, offset, &skip);
    put_le32(word, w);
    if (n)
        memcpy(p + (uint32_t)(offset + skip), word + skip, n);
}

/* Find the low half that goes with the high half of relocation I: that of
   the next LO16, whatever its symbol. */
static int low_half(const struct work *k, size_t i, uint32_t *low)
{
    const struct insec *s = k->s;
    for (; i < k->end; i++)
        if ((get_le32(s->rel + i * REL_SIZE + 4) & 0xff) == R_MIPS_LO16) {
            *low = sign_extend(read_word(s, k->p, get_le32(s->rel + i * REL_SIZE)));
            return 1;
        }
    return 0;
}

#define ERROR(...) error(__VA_ARGS__)

/* The word W with the relocation I applied, whose type is TYPE. */
static uint32_t apply(struct work *k, size_t i, uint32_t offset, unsigned type,
                      const struct target *t, uint32_t w)
{
    const struct insec *s = k->s;
    const char *file = FILE_NAME(s->obj);
    uint32_t v = t->v, gp, low;
    switch (type) {
    case R_MIPS_NONE:
        break;
    case R_MIPS_16:
        v += sign_extend(w);
        if (v + 0x8000 >= 0x18000) {
            ERROR("Cannot perform MIPS_16 patch in module %s, symbol %s", file, t->name);
            break;
        }
        return (w & 0xffff0000) | (v & 0xffff);
    case R_MIPS_32:
        return w + v;
    case R_MIPS_26:
        v += (w & 0x3ffffff) << 2;
        if ((v ^ (output_address(s) + offset)) & 0xf0000000) {
            if (*t->name)
                ERROR("Jump/call patch value out of range in reference to symbol %s in file %s",
                      t->name, file);
            else
                ERROR("Jump/call patch value out of range in file %s", file);
            break;
        }
        return (w & 0xfc000000) | (v >> 2 & 0x3ffffff);
    case R_MIPS_HI16:
        if (!low_half(k, i, &low)) {
            ERROR("No corresponding LO patch for HI patch %u in file %s",
                  (unsigned)(i - k->first), file);
            break;
        }
        return (w & 0xffff0000) | ((v + (w << 16) + low + 0x8000) >> 16);
    case R_MIPS_LO16:
        return (w & 0xffff0000) | ((w + v) & 0xffff);
    case R_MIPS_GPREL16:
    case R_MIPS_LITERAL:
        if (!find_gp(&gp)) {
            ERROR("GP relative relocation used but _gp not defined");
            break;
        }
        layout_set_gp(gp);
        v += sign_extend(w) + t->gp - gp;
        if (v + 0x8000 >= 0x10000) {
            ERROR("gp relative patch value out of range for symbol %s in file %s", t->name, file);
            break;
        }
        return (w & 0xffff0000) | (v & 0xffff);
    case R_MIPS_15_S3:
        return (w & 0xffe0003f) | ((w + (v >> 3 << 6)) & 0x1fffc0);
    case R_MIPS_DVP_11_PCREL:
        return (w & 0xfffff800) | ((w + ((v - s->addr - offset) >> 3)) & 0x7ff);
    case R_MIPS_DVP_27_S4:
        return (w & 0x8000000f) | ((w + (v & 0x7ffffff0)) & 0x7ffffff0);
    case R_MIPS_DVP_11_S4:
        return (w & 0xfffff800) | ((w + (v >> 4)) & 0x7ff);
    case R_MIPS_DVP_U15_S3:
        /* The upper 4 bits of the field are in bits 21 to 24. */
        v = (v >> 3) + (w & 0x7ff) + (w >> 21 & 15) * 0x800;
        return (w & 0xfe1ff800) | (v & 0x7ff) | (v >> 11 & 15) << 21;
    default:
        ERROR("Bad patch type 0x%x in file %s", type, file);
        break;
    }
    return w;
}

void relocate(struct insec *s, unsigned char *p)
{
    struct work k = {0};
    size_t i, table = 0;
    k.s = s;
    k.p = p;
    if (opt.relocatable && s->nrel && !s->dropped)
        s->dropped = xcalloc(s->nrel, 1);
    for (i = 0; i < s->nrel; i++) {
        uint32_t offset = get_le32(s->rel + i * REL_SIZE);
        uint32_t info = get_le32(s->rel + i * REL_SIZE + 4);
        struct target t = {0};
        /* One at -1 is none. */
        int found;
        while (i == s->ends[table]) {
            k.first = i;
            table++;
        }
        k.end = s->ends[table];
        found = offset != 0xffffffff && find_target(s, info >> 8, &t);
        if (found)
            write_word(s, p, offset,
                       apply(&k, i, offset, info & 0xff, &t, read_word(s, p, offset)));
        if (opt.relocatable && (!found || t.lost))
            s->dropped[i] = 1;
    }
}
