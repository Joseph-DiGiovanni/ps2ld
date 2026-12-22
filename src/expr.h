/* The expressions of linker scripts.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef EXPR_H
#define EXPR_H

#include <stdint.h>
#include <stdio.h>

struct outsec;

struct expr;
struct insec;
struct outsec;

/* A value: a number, or an address that belongs to the input section SEC. */
struct value {
    uint32_t v;
    struct insec *sec;
};

/* Read an expression from the script. */
struct expr *expr_parse(void);
/* Read an expression that may not depend on the link and return it. */
uint32_t expr_parse_constant(void);

struct expr *expr_number(uint32_t v);
struct expr *expr_symbol(const char *name);
/* The load address of the output section NAME, or that of its end. */
struct expr *expr_load_address(const char *name, int end);
struct expr *expr_binary(int op, struct expr *a, struct expr *b);

/* Evaluate E where the location counter is DOT, in OUT or outside of the output
   sections.  Returns 0 if it depends on something that has no value. */
int expr_eval(const struct expr *e, uint32_t dot, struct outsec *out, struct value *result);

/* Write E to F as the log has it. */
void expr_write(const struct expr *e, FILE *f);

#endif
