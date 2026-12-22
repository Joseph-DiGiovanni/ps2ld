/* The tables of constructors and destructors.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include "collect.h"

#include <string.h>

#include "elf.h"
#include "object.h"
#include "sym.h"
#include "util.h"

/* The table of the functions whose names begin with PREFIX: their number, their
   addresses and a zero. */
static const struct table {
    const char *name, *prefix;
} tables[] = {{"__CTOR_LIST__", "_GLOBAL_$I$"}, {"__DTOR_LIST__", "_GLOBAL_$D$"}};

/* The sections of the object. */
enum { DATA = 1, SYMTAB, STRTAB, REL_DATA, NAMES, NSECS };

static struct buf data, symtab, relocs, file, headers;
static struct strings strtab, names;

static int is_in(const struct symbol *y, const struct table *t)
{
    return !(opt.no_dtors && t != tables) && y->kind != SYM_UNDEFINED && y->kind != SYM_COMMON &&
           !strncmp(y->name, t->prefix, strlen(t->prefix));
}

static void add_symbol(const char *name, uint32_t value, uint32_t size, unsigned type,
                       unsigned shndx)
{
    buf_put32(&symtab, strings_put(&strtab, name));
    buf_put32(&symtab, value);
    buf_put32(&symtab, size);
    buf_put16(&symtab, *name ? STB_GLOBAL << 4 | type : 0);
    buf_put16(&symtab, shndx);
}

/* The number of the functions of the table T. */
static uint32_t count(const struct table *t)
{
    const struct symbol *y;
    uint32_t n = 0;
    for (y = symbols; y; y = y->next)
        n += (uint32_t)is_in(y, t);
    return n;
}

static void add_table(const struct table *t)
{
    const struct symbol *y;
    buf_put32(&data, count(t));
    for (y = symbols; y; y = y->next)
        if (is_in(y, t)) {
            buf_put32(&relocs, (uint32_t)data.len);
            buf_put32(&relocs, (uint32_t)(symtab.len / SYM_SIZE) << 8 | R_MIPS_32);
            buf_put(&data, NULL, 4);
            add_symbol(y->name, 0, 0, STT_NOTYPE, SHN_UNDEF);
        }
    buf_put(&data, NULL, 4);
}

static void add_section(const char *name, uint32_t type, uint32_t flags, const struct buf *b,
                        uint32_t link, uint32_t info, uint32_t entsize)
{
    const uint32_t offset = (uint32_t)buf_put(&file, b->p, b->len);
    const uint32_t fields[] = {strings_put(&names, name), type, flags, 0, offset,
                               (uint32_t)b->len, link, info, 4, entsize};
    size_t i;
    buf_align(&file, 4);
    for (i = 0; i < ARRAY_SIZE(fields); i++)
        buf_put32(&headers, fields[i]);
}

void collect_tables(void)
{
    static const unsigned char ident[16] = "\177ELF\1\1\1";
    const uint32_t first = 4 * (count(&tables[0]) + 2), second = 4 * (count(&tables[1]) + 2);
    unsigned char *h;
    if (first + second == 4 * (2 + 2))
        return;
    add_symbol("", 0, 0, 0, SHN_UNDEF);
    add_symbol(tables[0].name, 0, first, STT_OBJECT, DATA);
    add_symbol(tables[1].name, first, second, STT_OBJECT, DATA);
    add_table(&tables[0]);
    add_table(&tables[1]);
    /* There is room for the tables of a third kind, too. */
    buf_put(&data, NULL, 8);
    buf_put(&file, ident, sizeof ident);
    buf_put(&file, NULL, EHDR_SIZE - sizeof ident);
    buf_put(&headers, NULL, SHDR_SIZE);
    add_section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, &data, 0, 0, 0);
    add_section(".symtab", SHT_SYMTAB, 0, &symtab, STRTAB, 1, SYM_SIZE);
    add_section(".strtab", SHT_STRTAB, 0, &strtab.buf, 0, 0, 0);
    add_section(".rel.data", SHT_REL, 0, &relocs, SYMTAB, DATA, REL_SIZE);
    strings_put(&names, ".shstrtab");
    add_section(".shstrtab", SHT_STRTAB, 0, &names.buf, 0, 0, 0);
    h = file.p;
    put_le16(h + 16, ET_REL);
    put_le16(h + 18, EM_MIPS);
    put_le32(h + 20, 1);
    put_le32(h + 32, (uint32_t)file.len);
    put_le16(h + 40, EHDR_SIZE);
    put_le16(h + 46, SHDR_SIZE);
    put_le16(h + 48, NSECS);
    put_le16(h + 50, NAMES);
    buf_put(&file, headers.p, headers.len);
    input_own("Collect2", file.p, file.len);
}
