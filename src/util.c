/* Memory, growable buffers and small string helpers.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

static void out_of_memory(void)
{
    fputs("ps2ld: out of memory\n", stderr);
    exit(1);
}

size_t memory_used;

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        out_of_memory();
    memory_used += n;
    return p;
}

void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size ? size : 1);
    if (!p)
        out_of_memory();
    memory_used += n * size;
    return p;
}

void *xrealloc(void *p, size_t n)
{
    p = realloc(p, n ? n : 1);
    if (!p)
        out_of_memory();
    return p;
}

char *xstrdup(const char *s)
{
    return xstrndup(s, strlen(s));
}

char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

char *xasprintf(const char *fmt, ...)
{
    va_list ap;
    int n;
    char *p;
    va_start(ap, fmt);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    p = xmalloc((size_t)n + 1);
    va_start(ap, fmt);
    vsnprintf(p, (size_t)n + 1, fmt, ap);
    va_end(ap);
    return p;
}

void *grow(void *p, size_t n, size_t size)
{
    if (n & (n - 1) || (n && n < 8))
        return p;
    return xrealloc(p, (n ? n * 2 : 8) * size);
}

size_t buf_put(struct buf *b, const void *data, size_t n)
{
    size_t at = b->len;
    if (n > b->cap - b->len) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap - b->len < n)
            cap *= 2;
        b->p = xrealloc(b->p, cap);
        b->cap = cap;
    }
    if (n) {
        if (data)
            memcpy(b->p + at, data, n);
        else
            memset(b->p + at, 0, n);
    }
    b->len += n;
    return at;
}

void buf_put16(struct buf *b, uint32_t v)
{
    unsigned char t[2];
    put_le16(t, v);
    buf_put(b, t, 2);
}

void buf_put32(struct buf *b, uint32_t v)
{
    unsigned char t[4];
    put_le32(t, v);
    buf_put(b, t, 4);
}

void buf_align(struct buf *b, size_t align)
{
    size_t r = b->len % align;
    if (r)
        buf_put(b, NULL, align - r);
}

void put_le16(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
}

void put_le32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

uint32_t get_le16(const unsigned char *p)
{
    return p[0] | (uint32_t)p[1] << 8;
}

uint32_t get_le32(const unsigned char *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int is_blank(int c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

int lower(int c)
{
    return c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
}

int str_ieq(const char *a, const char *b)
{
    while (*a && lower((unsigned char)*a) == lower((unsigned char)*b))
        a++, b++;
    return lower((unsigned char)*a) == lower((unsigned char)*b);
}

unsigned str_hash(const char *s)
{
    unsigned h = 5381;
    for (; *s; s++)
        h = h * 33 + (unsigned char)*s;
    return h;
}

uint32_t max_of(uint32_t a, uint32_t b)
{
    return a > b ? a : b;
}

uint32_t align_up(uint32_t v, uint32_t align)
{
    return (v + align - 1) & ~(align - 1);
}

int is_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f)
        fclose(f);
    return f != NULL;
}

unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *p = NULL;
    size_t n = 0, cap = 0, got;
    if (!f)
        return NULL;
    do {
        cap = cap ? cap * 2 : 65536;
        p = xrealloc(p, cap + 1);
        got = fread(p + n, 1, cap - n, f);
        n += got;
    } while (n == cap);
    if (ferror(f)) {
        free(p);
        fclose(f);
        return NULL;
    }
    fclose(f);
    p[n] = 0;
    *len = n;
    return p;
}

static uint32_t *strings_find(const struct strings *t, const char *s)
{
    size_t h = str_hash(s) & (t->size - 1);
    while (t->table[h] && strcmp((const char *)t->buf.p + t->table[h], s))
        h = (h + 1) & (t->size - 1);
    return &t->table[h];
}

uint32_t strings_put(struct strings *t, const char *s)
{
    uint32_t *e;
    if (!t->buf.len)
        buf_put(&t->buf, "", 1);
    if (!*s)
        return 0;
    if (t->count * 2 >= t->size) {
        size_t i, size = t->size;
        uint32_t *old = t->table;
        t->size = size ? size * 2 : 1024;
        t->table = xcalloc(t->size, sizeof *t->table);
        for (i = 0; i < size; i++)
            if (old[i])
                *strings_find(t, (const char *)t->buf.p + old[i]) = old[i];
        free(old);
    }
    e = strings_find(t, s);
    if (!*e) {
        *e = (uint32_t)buf_put(&t->buf, s, strlen(s) + 1);
        t->count++;
    }
    return *e;
}

int strings_has(const struct strings *t, const char *s)
{
    return !*s || (t->size && *strings_find(t, s));
}

char *file_text(unsigned char *data)
{
    char *text = (char *)data;
    text[strcspn(text, "\x1a")] = 0;
    return text;
}
