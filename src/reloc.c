/* Relocating the contents of sections.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <string.h>

#include "elf.h"
#include "layout.h"
#include "log.h"
#include "msg.h"
#include "object.h"
#include "reloc.h"
#include "sym.h"
#include "unused.h"
#include "util.h"

/* What messages call OBJ. */
#define FILE_NAME(obj) ((obj)->name)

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
    const struct insec *sec;    /* the section it is in, or NULL, */
    uint32_t place;             /* and where before functions were left out, */
    uint32_t shift;             /* which was so much further */
    int lost;                   /* nothing that a relocatable output could
                                   refer to */
};

/* The place in the source that the relocation I of S is for. */
static struct place rel_place(const struct insec *s, size_t i)
{
    return object_place(s->obj, s, s->relinfo ? s->relinfo[i].offset :
                                                get_le32(s->rel + i * REL_SIZE));
}

/* The entry I of the symbols of OBJ before functions were left out. */
static const unsigned char *given_entry(const struct object *obj, unsigned i)
{
    return obj->given_symtab && i < obj->nsyms ? obj->given_symtab + i * SYM_SIZE :
                                                 sym_entry(obj, i);
}

/* A symbol that is so far behind the last one does not come from a mistake in counting: the
   relocations are something else. */
#define FAR_BEHIND 0x800000

/* Find the symbol that the relocation REL of S refers to.  Returns 0 if it has no
   address. */
static int find_target(const struct insec *s, size_t rel, struct target *t)
{
    unsigned i = get_le32(s->rel + rel * REL_SIZE + 4) >> 8;
    const struct object *obj = s->obj;
    struct symbol *y;
    const unsigned char *p;
    unsigned shndx;
    int is_section;
    if (i >= FAR_BEHIND && i - FAR_BEHIND >= obj->nsyms)
        fatal(0, "The relocations of %s refer to symbol %u of %u", FILE_NAME(obj), i, obj->nsyms);
    y = sym_of(obj, i);
    /* One that nothing in the list refers to is not known. */
    if (y && y->kind == SYM_UNDEFINED && !y->listed)
        y = NULL;
    p = sym_entry(obj, i);
    if (y) {
        t->name = object_string(obj, get_le32(p));
        t->v = opt.relocatable ? 0 : sym_address(y);
        t->gp = 0;
        t->sec = y->kind == SYM_SECTION && !opt.relocatable ? y->sec : NULL;
        t->place = y->value + y->shift;
        t->shift = opt.relocatable ? 0 : y->shift;
        /* Of the symbols of a function that is left out one is undefined. */
        if ((y->kind != SYM_UNDEFINED &&
             !(y->removed && !y->only_mapped)) ||
            (y->kind == SYM_UNDEFINED && y->bind == STB_WEAK) || opt.relocatable)
            return 1;
        if (!opt.warn_once)
            log_undefined(t->name);
        if (!opt.warn_once)
            error_at(rel_place(s, rel), 39, "Reference to undefined symbol %s in file %s", t->name,
                     FILE_NAME(obj));
        else if (!y->reported)
            error_at(rel_place(s, rel), 0,
                     "Reference to undefined symbol %s in file %s (total of %u references)",
                     t->name, FILE_NAME(obj), y->references);
        else {
            /* Those after the first are at 0. */
            t->v = t->place = t->shift = 0;
            t->sec = NULL;
            return 1;
        }
        y->reported = 1;
        return 0;
    }
    shndx = get_le16(p + 14);
    is_section = (p[12] & 15) == STT_SECTION;
    if (!is_section && p[12] >> 4 != STB_LOCAL) {
        log_undefined(object_string(obj, get_le32(p)));
        error_at(rel_place(s, rel), 39, "Reference to undefined symbol %s in file %s",
                 object_string(obj, get_le32(p)), FILE_NAME(obj));
        return 0;
    }
    if (is_section && shndx < obj->nsecs && !obj->secs[shndx]) {
        t->name = object_section_name(obj, shndx);
        t->v = t->gp = 0;
        t->lost = 1;
        return 1;
    }
    if (shndx >= obj->nsecs || !obj->secs[shndx]) {
        error(49, "Reference to undefined section number 0x%x in file %s", shndx, FILE_NAME(obj));
        return 0;
    }
    t->name = is_section ? obj->secs[shndx]->name : object_string(obj, get_le32(p));
    t->v = output_address(obj->secs[shndx]) + (is_section ? 0 : get_le32(p + 4));
    if (opt.relocatable && !is_section)
        t->v = 0;
    t->sec = opt.relocatable && !is_section ? NULL : obj->secs[shndx];
    t->place = is_section ? 0 : get_le32(given_entry(obj, i) + 4);
    t->shift = is_section || opt.relocatable ? 0 : t->place - get_le32(p + 4);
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
    uint32_t before, behind;    /* how much of the file is around them */
    uint32_t high;              /* the last high half so far, */
    int has_high;               /* if there was any */
};

/* The word at OFFSET of the section of K.  It may begin before that or end behind it,
   where there is what is in the file already.  This is how many bytes of it there are
   from the byte *SKIP on. */
static size_t word_size(const struct work *k, uint32_t offset, uint32_t *skip)
{
    int64_t from = (int32_t)offset, to = from + 4;
    int64_t end = (int64_t)k->s->size - k->s->grown + k->behind;
    if (from < -(int64_t)k->before)
        from = -(int64_t)k->before;
    if (to > end)
        to = end;
    *skip = (uint32_t)(from - (int32_t)offset);
    return to > from ? (size_t)(to - from) : 0;
}

static uint32_t read_word(const struct work *k, uint32_t offset)
{
    unsigned char word[4] = {0};
    uint32_t skip;
    size_t n = word_size(k, offset, &skip);
    if (n)
        memcpy(word + skip, k->p + (int32_t)(offset + skip), n);
    return get_le32(word);
}

static void write_word(const struct work *k, uint32_t offset, uint32_t w)
{
    unsigned char word[4];
    uint32_t skip;
    size_t n = word_size(k, offset, &skip);
    put_le32(word, w);
    if (n)
        memcpy(k->p + (int32_t)(offset + skip), word + skip, n);
}

/* Where the word of relocation I is in the contents, which functions are only taken out
   of afterwards. */
static uint32_t word_offset(const struct insec *s, size_t i)
{
    return s->whole ? s->relinfo[i].offset : get_le32(s->rel + i * REL_SIZE);
}

/* Find the low half that goes with the high half of relocation I: that of
   the next LO16, whatever its symbol. */
static int low_half(const struct work *k, size_t i, uint32_t *low)
{
    const struct insec *s = k->s;
    const struct relinfo *info = s->relinfo;
    size_t j;
    for (j = i; j < s->nrel; j++) {
        if ((get_le32(s->rel + j * REL_SIZE + 4) & 0xff) != R_MIPS_LO16)
            continue;
        if (info && info[j].number != info[i].low_number)
            break;
        *low = sign_extend(read_word(k, word_offset(s, j)));
        return 1;
    }
    /* It may be in a function that is left out. */
    if (!info || info[i].low == NO_LOW)
        return 0;
    *low = info[i].low;
    return 1;
}

/* The addend A of a relocation of TYPE to T, with which it refers to the same place
   as before functions were left out. */
static uint32_t moved_addend(const struct target *t, unsigned type, uint32_t a)
{
    if (!t->sec || !t->sec->ncuts || !(t->sec->is_code || opt.strip_data) || type > R_MIPS_LITERAL)
        return a;
    return unused_place(t->sec, t->place + a) - unused_moved(t->sec, t->place);
}

#define ERROR(...) error_at(rel_place(s, i), 0, __VA_ARGS__)
#define DETAIL(...) error_at(object_place(s->obj, NULL, 0), 0, __VA_ARGS__)

/* The word W with the relocation I applied, whose type is TYPE. */
static uint32_t apply(struct work *k, size_t i, uint32_t offset, unsigned type,
                      const struct target *t, uint32_t w)
{
    const struct insec *s = k->s;
    const char *file = FILE_NAME(s->obj);
    uint32_t v = t->v, gp, low;
    /* Those of the vector units go to where it was before functions were left out. */
    if (type >= R_MIPS_15_S3)
        v += t->shift;
    switch (type) {
    case R_MIPS_NONE:
        break;
    case R_MIPS_16:
        v += moved_addend(t, type, sign_extend(w));
        if (v + 0x8000 >= 0x18000) {
            ERROR("Cannot perform MIPS_16 patch in module %s, symbol %s", file, t->name);
            break;
        }
        return (w & 0xffff0000) | (v & 0xffff);
    case R_MIPS_32:
        return v + moved_addend(t, type, w);
    case R_MIPS_26:
        v += moved_addend(t, type, (w & 0x3ffffff) << 2);
        if (!opt.relocatable && (v ^ (s->addr + offset)) & 0xf0000000) {
            if (*t->name)
                ERROR("Jump/call patch value out of range in reference to symbol %s in file %s",
                      t->name, file);
            else
                ERROR("Jump/call patch value out of range in file %s", file);
            break;
        }
        return (w & 0xfc000000) | (v >> 2 & 0x3ffffff);
    case R_MIPS_HI16:
        k->high = w << 16;
        k->has_high = 1;
        if (!low_half(k, i, &low)) {
            ERROR("No corresponding LO patch for HI patch %u in file %s",
                  s->relinfo ? s->relinfo[i].number : (unsigned)i, file);
            break;
        }
        v += moved_addend(t, type, (w << 16) + low);
        return (w & 0xffff0000) | ((v + 0x8000) >> 16);
    case R_MIPS_LO16:
        if (s->relinfo && s->relinfo[i].no_high) {
            ERROR("No corresponding HI patch for LO patch %u in file %s",
                  s->relinfo[i].number, file);
            break;
        }
        v += moved_addend(t, type, (s->relinfo ? s->relinfo[i].high : k->high) + sign_extend(w));
        return (w & 0xffff0000) | (v & 0xffff);
    case R_MIPS_GPREL16:
    case R_MIPS_LITERAL:
        if (!find_gp(&gp)) {
            ERROR("GP relative relocation used but _gp not defined");
            break;
        }
        layout_set_gp(gp);
        low = moved_addend(t, type, sign_extend(w) + t->gp);
        v += low - gp;
        if (v + 0x8000 >= 0x10000) {
            ERROR("gp relative patch value out of range for symbol %s in file %s", t->name, file);
            DETAIL("... gp set to 0x%08x\n", gp);
            DETAIL("... address being referenced 0x%08x\n", t->v + low + sign_extend(w));
            DETAIL("... offset %d (0x%x)\n", (int)v, v);
            break;
        }
        return (w & 0xffff0000) | (v & 0xffff);
    case R_MIPS_15_S3:
        return (w & 0xffe0003f) | ((w + (v >> 3 << 6)) & 0x1fffc0);
    case R_MIPS_DVP_11_PCREL:
        /* It counts from where it was before functions were left out. */
        v -= s->addr + (s->relinfo ? s->relinfo[i].offset : offset);
        return (w & 0xfffff800) | ((w + (v >> 3)) & 0x7ff);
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

void relocate(struct insec *s, unsigned char *p, uint32_t before, uint32_t behind)
{
    struct work k = {0};
    size_t i;
    k.s = s;
    k.p = p;
    k.before = before;
    k.behind = behind;
    s->symtab = s->obj->symtab;
    s->strtab = s->obj->strtab;
    s->strsize = s->obj->strsize;
    if (opt.relocatable && s->nrel && !s->dropped)
        s->dropped = xcalloc(s->nrel, 1);
    for (i = 0; i < s->nrel; i++) {
        uint32_t offset = get_le32(s->rel + i * REL_SIZE);
        uint32_t info = get_le32(s->rel + i * REL_SIZE + 4);
        struct target t = {0};
        int found = find_target(s, i, &t);
        if (found && !s->obj->has_machine) {
            struct place at = rel_place(s, i);
            error_at(at, 45, "Bad patch type 0x%x in file %s", info & 0xff, FILE_NAME(s->obj));
            error_at(at, 0, "...occurred while patching module \"%s\" with symbol \"%s\"",
                     FILE_NAME(s->obj), t.name);
        } else if (found)
            write_word(&k, word_offset(s, i),
                       apply(&k, i, offset, info & 0xff, &t, read_word(&k, word_offset(s, i))));
        if (opt.relocatable && (!found || t.lost))
            s->dropped[i] = 1;
    }
}
