/* The tables of constructors and destructors.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include "collect.h"

#include <string.h>

#include "elf.h"
#include "object.h"
#include "sym.h"
#include "util.h"

/* The sections of the object. */
enum { DATA = 1, TEXT, BSS, SYMTAB, STRTAB, REL_DATA, NAMES, NSECS };

/* The sizes of the functions that enter the tables of frames, and of what they need. */
#define ENTER_SIZE 20
#define REMOVE_AT 24
#define REMOVE_SIZE 12
#define FRAME_OBJECT_SIZE 24

static const char ctor_prefix[] = "_GLOBAL_$I$", dtor_prefix[] = "_GLOBAL_$D$";
static const char frame_prefix[] = "_GLOBAL_$F$";

static struct buf symtab, relocs, file, headers;
static struct strings strtab, names;

/* Whether Y is defined and begins with PREFIX. */
static int is_in(const struct symbol *y, const char *prefix)
{
    return y->kind != SYM_UNDEFINED && y->kind != SYM_COMMON &&
           !strncmp(y->name, prefix, strlen(prefix));
}

static uint32_t count(const char *prefix)
{
    const struct symbol *y;
    uint32_t n = 0;
    for (y = symbols; y; y = y->next)
        n += (uint32_t)is_in(y, prefix);
    return n;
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

/* Refer from OFFSET of the data to the undefined symbol NAME. */
static void add_reference(uint32_t offset, unsigned type, const char *name)
{
    buf_put32(&relocs, offset);
    buf_put32(&relocs, (uint32_t)(symtab.len / SYM_SIZE) << 8 | type);
    add_symbol(name, 0, 0, STT_NOTYPE, SHN_UNDEF);
}

/* Refer from OFFSET on to the symbols that begin with PREFIX. */
static void add_table(uint32_t offset, const char *prefix)
{
    const struct symbol *y;
    for (y = symbols; y; y = y->next)
        if (is_in(y, prefix)) {
            add_reference(offset, R_MIPS_32, y->name);
            offset += 4;
        }
}

static void add_section(const char *name, uint32_t type, uint32_t flags, const void *data,
                        uint32_t size, uint32_t link, uint32_t info, uint32_t align,
                        uint32_t entsize)
{
    const uint32_t fields[] = {strings_put(&names, name), type, flags, 0, (uint32_t)file.len,
                               size, link, info, align, entsize};
    size_t i;
    if (type != SHT_NOBITS)
        buf_put(&file, data, size);
    buf_align(&file, 4);
    for (i = 0; i < ARRAY_SIZE(fields); i++)
        buf_put32(&headers, fields[i]);
}

/* The object makes room for the tables and the functions, which are not written.  Its
   references are only good for finding what is used. */
void collect_tables(void)
{
    static const unsigned char ident[16] = "\177ELF\1\1\1";
    const uint32_t ctors = count(ctor_prefix), dtors = count(dtor_prefix);
    const uint32_t frames = count(frame_prefix), any = frames != 0;
    /* Each has its number and a zero at the end. */
    const uint32_t first = 4 * (ctors + any + 2), second = 4 * (dtors + any + 2);
    /* How many more times the second function is defined. */
    const uint32_t again = dtors < frames ? dtors + 1 :
                                            max_of(frames, (dtors + frames - 1) / 2);
    unsigned char *h;
    uint32_t i;
    if (!ctors && !dtors && !frames)
        return;
    add_symbol("", 0, 0, 0, SHN_UNDEF);
    add_symbol("__CTOR_LIST__", 0, first, STT_OBJECT, DATA);
    add_symbol("__DTOR_LIST__", first, second, STT_OBJECT, DATA);
    if (any) {
        add_symbol("sn_reg_frame", 0, ENTER_SIZE, STT_FUNC, TEXT);
        add_symbol("sn_dereg_frame", REMOVE_AT, REMOVE_SIZE, STT_FUNC, TEXT);
        for (i = 0; i < again; i++)
            add_symbol("sn_dereg_frame", REMOVE_AT, REMOVE_SIZE, STT_FUNC, TEXT);
        add_reference(0, R_MIPS_NONE, "sn_frame_table");
        add_reference(0, R_MIPS_NONE, "__register_frame_info_table");
        add_reference(0, R_MIPS_NONE, "__deregister_frame_info");
    }
    add_table(4 * (1 + any), ctor_prefix);
    add_table(first + 4 * (1 + any), dtor_prefix);
    add_table(first + second + 4, frame_prefix);
    buf_put(&file, ident, sizeof ident);
    buf_put(&file, NULL, EHDR_SIZE - sizeof ident);
    buf_put(&headers, NULL, SHDR_SIZE);
    add_section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, NULL,
                first + second + 4 * (frames + 2), 0, 0, 4, 0);
    add_section(any ? ".text" : "", any ? SHT_PROGBITS : SHT_NULL, SHF_ALLOC | SHF_EXECINSTR,
                NULL, any ? REMOVE_AT + REMOVE_SIZE : 0, 0, 0, 4, 0);
    add_section(any ? ".bss" : "", any ? SHT_NOBITS : SHT_NULL, SHF_ALLOC | SHF_WRITE, NULL,
                any ? FRAME_OBJECT_SIZE : 0, 0, 0, 8, 0);
    add_section(".symtab", SHT_SYMTAB, 0, symtab.p, (uint32_t)symtab.len, STRTAB, 1, SYM_SIZE,
                SYM_SIZE);
    add_section(".strtab", SHT_STRTAB, 0, strtab.buf.p, (uint32_t)strtab.buf.len, 0, 0, 1, 0);
    add_section(".rel.data", SHT_REL, 0, relocs.p, (uint32_t)relocs.len, SYMTAB, DATA, 4, REL_SIZE);
    strings_put(&names, ".shstrtab");
    add_section(".shstrtab", SHT_STRTAB, 0, names.buf.p, (uint32_t)names.buf.len, 0, 0, 1, 0);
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
