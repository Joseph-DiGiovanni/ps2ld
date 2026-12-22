/* The debugging information of .stab sections.

   The first stab of a section tells how many follow it and the size of their strings,
   which are in the section it links to.  The output has one such section with one
   section of strings.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <string.h>

#include "elf.h"
#include "object.h"
#include "stabs.h"
#include "util.h"

int stabs_wanted;
struct buf stabs;
struct strings stabs_strings;

int stabs_kept(void)
{
    return !opt.strip_all && !opt.strip_debug;
}

int stabs_any(void)
{
    return stabs_wanted && stabs_kept();
}

struct insec *stabs_table(struct insec *s, const struct insec *t)
{
    if (t == s)
        return NULL;
    if (!t)
        t = s;
    return t->more ? t->more : s;
}

/* Put the entry for the file in front of the first one of an object. */
static void begin(void)
{
    if (stabs.len)
        return;
    buf_put(&stabs, NULL, STAB_SIZE);
    strings_put(&stabs_strings, "");
}

void stabs_merge(struct insec *s, const unsigned char *p)
{
    uint32_t entsize = get_le32(s->obj->headers + s->index * SHDR_SIZE + 36);
    uint32_t n = s->size / (entsize ? entsize : STAB_SIZE), i;
    size_t size;
    const char *strings = object_linked_strings(s, p, &size);
    for (i = 1; i < n && s->size / STAB_SIZE > i; i++) {
        size_t at;
        begin();
        at = buf_put(&stabs, p + i * STAB_SIZE, STAB_SIZE);
        uint32_t name = get_le32(stabs.p + at);
        put_le32(stabs.p + at, strings_put(&stabs_strings, name < size ? strings + name : ""));
    }
}

void stabs_finish(void)
{
    begin();
    /* Its name is that of the first of them. */
    if (stabs.len > STAB_SIZE)
        memcpy(stabs.p, stabs.p + STAB_SIZE, 4);
    put_le16(stabs.p + 6, (uint32_t)(stabs.len / STAB_SIZE - 1));
    put_le32(stabs.p + 8, (uint32_t)stabs_strings.buf.len);
}
