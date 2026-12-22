/* Memory, growable buffers and small string helpers.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* The bytes allocated so far. */
extern size_t memory_used;

void *xmalloc(size_t n);
/* N times SIZE bytes of zeros. */
void *xcalloc(size_t n, size_t size);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
/* A formatted string in memory of its own. */
char *xasprintf(const char *fmt, ...);

/* Make room for one more element in the array P of N elements of SIZE
   bytes, whose capacity is a power of two (or 0). */
void *grow(void *p, size_t n, size_t size);

/* A growable byte buffer. */
struct buf {
    unsigned char *p;
    size_t len, cap;
};

/* Append N bytes, zeros when DATA is NULL; returns their offset. */
size_t buf_put(struct buf *b, const void *data, size_t n);
void buf_put16(struct buf *b, uint32_t v);
void buf_put32(struct buf *b, uint32_t v);
/* Append zeros up to a multiple of ALIGN. */
void buf_align(struct buf *b, size_t align);

void put_le16(unsigned char *p, uint32_t v);
void put_le32(unsigned char *p, uint32_t v);
uint32_t get_le16(const unsigned char *p);
uint32_t get_le32(const unsigned char *p);

/* NUL-terminated strings, each of them once. */
struct strings {
    struct buf buf;
    uint32_t *table;            /* offsets, 0 for free entries */
    size_t size, count;
};

/* The offset of S, which is added if it is new.  That of "" is 0. */
uint32_t strings_put(struct strings *t, const char *s);
int strings_has(const struct strings *t, const char *s);

int is_blank(int c);
int lower(int c);
/* Whether A and B are equal but for case. */
int str_ieq(const char *a, const char *b);
unsigned str_hash(const char *s);

uint32_t max_of(uint32_t a, uint32_t b);

/* V rounded up to a multiple of ALIGN, a power of two. */
uint32_t align_up(uint32_t v, uint32_t align);

/* Whether there is a file at PATH that can be read. */
int is_file(const char *path);

/* The contents of the file at PATH, NUL-terminated, or NULL. */
unsigned char *read_file(const char *path, size_t *len);
/* The text of such a file, which a Ctrl-Z ends. */
char *file_text(unsigned char *data);

#define ARRAY_SIZE(a) (sizeof (a) / sizeof (a)[0])

#endif
