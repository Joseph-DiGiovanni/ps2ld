/* The expressions of linker scripts.

   An expression is read into a tree, because what it depends on (symbols,
   the addresses and sizes of output sections) may be defined after it.
   Numbers are 32 bits and unsigned.  The operators group as in C.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <string.h>

#include "expr.h"
#include "layout.h"
#include "lex.h"
#include "link.h"
#include "msg.h"
#include "script.h"
#include "sym.h"
#include "util.h"

enum {
    OP_NUMBER = 1024, OP_SYMBOL, OP_ALIGN, OP_NEXT, OP_ABSOLUTE, OP_ASSERT, OP_MAX, OP_MIN,
    OP_ADDR, OP_LOADADDR, OP_SIZEOF, OP_DEFINED
};

struct expr {
    int op;                     /* one of those, or a token */
    uint32_t number;
    const char *name;
    struct expr *a, *b, *c;
    const char *written;        /* how the log has it if that is not plain */
};

/* What the file headers take at the start of the output. */
#define SIZEOF_HEADERS 0x1000

static struct expr *node(int op, struct expr *a, struct expr *b)
{
    struct expr *e = xcalloc(1, sizeof *e);
    e->op = op;
    e->a = a;
    e->b = b;
    return e;
}

struct expr *expr_number(uint32_t v)
{
    struct expr *e = node(OP_NUMBER, NULL, NULL);
    e->number = v;
    return e;
}

struct expr *expr_symbol(const char *name)
{
    struct expr *e = node(OP_SYMBOL, NULL, NULL);
    e->name = name;
    return e;
}

struct expr *expr_binary(int op, struct expr *a, struct expr *b)
{
    return node(op, a, b);
}

struct expr *expr_load_address(const char *name, int end)
{
    struct expr *e = node(OP_LOADADDR, NULL, NULL), *size;
    e->name = name;
    if (!end)
        return e;
    size = node(OP_SIZEOF, NULL, NULL);
    size->name = name;
    return node('+', e, size);
}

/* The functions, by the kind of operand they take. */
static const struct function {
    const char *name;
    int op;
    enum { OF_VALUE, OF_TWO, OF_TEXT, OF_NAME } kind;
} functions[] = {
    {"ABSOLUTE", OP_ABSOLUTE, OF_VALUE},
    {"ALIGN", OP_ALIGN, OF_VALUE},
    {"BLOCK", OP_ALIGN, OF_VALUE},
    {"NEXT", OP_NEXT, OF_VALUE},
    {"ASSERT", OP_ASSERT, OF_TEXT},
    {"MAX", OP_MAX, OF_TWO},
    {"MIN", OP_MIN, OF_TWO},
    {"ADDR", OP_ADDR, OF_NAME},
    {"LOADADDR", OP_LOADADDR, OF_NAME},
    {"SIZEOF", OP_SIZEOF, OF_NAME},
    {"DEFINED", OP_DEFINED, OF_NAME},
};

static struct expr *function(const struct function *f)
{
    struct expr *e = node(f->op, NULL, NULL);
    e->written = f->name;
    lex_next();
    if (lex_token != '(')
        fatal(0, "Missing (");
    lex_next();
    if (f->kind == OF_NAME) {
        if (lex_token != T_NAME || (!lex_quoted && script_keyword(lex_text)))
            fatal(0, "Operand must be a name");
        e->name = lex_text;
        lex_next();
        if (lex_token != ')')
            fatal(0, "Missing )");
    } else {
        e->a = expr_parse();
        if (f->kind == OF_TWO || f->kind == OF_TEXT) {
            if (lex_token != ',')
                fatal(0, "Missing comma between operands");
            lex_next();
            e->b = expr_parse();
            if (f->kind == OF_TEXT && e->b->op != OP_SYMBOL)
                fatal(0, "Second operand of ASSERT must be a name");
        }
        if (lex_token != ')')
            fatal(0, "Missing ) after operand");
    }
    lex_next();
    return e;
}

static struct expr *primary(void)
{
    struct expr *e;
    size_t i;
    switch (lex_token) {
    case T_NUMBER:
        e = expr_number(lex_value);
        lex_next();
        return e;
    case '(':
        lex_next();
        e = expr_parse();
        if (lex_token != ')')
            fatal(0, "Unmatched ( in expression");
        lex_next();
        return e;
    case '-':
        lex_next();
        return node('-', expr_number(0), primary());
    case '+':
        lex_next();
        return primary();
    case '~':
    case '!': {
        int op = lex_token;
        lex_next();
        return node(op, primary(), NULL);
    }
    case T_NAME:
        if (!lex_quoted) {
            for (i = 0; i < ARRAY_SIZE(functions); i++)
                if (!strcmp(lex_text, functions[i].name))
                    return function(&functions[i]);
            if (lex_is("SIZEOF_HEADERS") || lex_is("sizeof_headers")) {
                lex_next();
                e = expr_number(SIZEOF_HEADERS);
                e->written = "SIZEOF_HEADERS";
                return e;
            }
            if (script_keyword(lex_text))
                break;
        }
        e = expr_symbol(lex_text);
        lex_next();
        return e;
    }
    fatal(42, "Syntax error in expression");
}

/* The binary operators, from the loosest level to the tightest. */
static const int levels[][5] = {
    {T_OROR}, {T_ANDAND}, {'|'}, {'^'}, {'&'}, {T_EQ, T_NE}, {'<', '>', T_LE, T_GE},
    {T_SHL, T_SHR}, {'+', '-'}, {'*', '/', '%'},
};

/* Whether the current word is an operator of LEVEL. */
static int is_operator(size_t level)
{
    const int *op = levels[level];
    while (*op && *op != lex_token)
        op++;
    return *op != 0;
}

static struct expr *binary(size_t level)
{
    struct expr *e, *right;
    if (level == ARRAY_SIZE(levels))
        return primary();
    e = binary(level + 1);
    while (is_operator(level)) {
        int op = lex_token;
        lex_next();
        right = binary(level + 1);
        if (op == '<' || op == '>' || op == T_LE || op == T_GE) {
            /* What is done is what the operator behind the comparison says, and
               without one it has no value: 1 < 2 | 4 is (1 | 2) | 4.  A selection
               chooses one of the operands of the right side. */
            size_t i;
            if (lex_token == '?') {
                e = node('?', e, right->a);
                e->c = right->op == '?' ? NULL : right->b;
                continue;
            }
            for (i = 0; i < ARRAY_SIZE(levels) && !is_operator(i); i++)
                ;
            op = i < ARRAY_SIZE(levels) ? lex_token : 0;
            e = node(op, e, right);
            e->number = (uint32_t)lex_token;
            continue;
        }
        e = node(op, e, right);
    }
    return e;
}

struct expr *expr_parse(void)
{
    struct expr *e = binary(0);
    /* What a selection gives may be the condition of the next. */
    while (lex_token == '?') {
        lex_next();
        e = node('?', e, binary(0));
        if (lex_token != ':')
            fatal(0, "Expecting : in selection operator");
        lex_next();
        e->c = binary(0);
    }
    return e;
}

static int is_comparison(int op)
{
    return op == '<' || op == '>' || op == T_LE || op == T_GE;
}

uint32_t expr_parse_constant(void)
{
    struct value v;
    struct expr *e = expr_parse();
    if (expr_eval(e, 0, NULL, &v))
        return v.v;
    /* A number is an error behind any of them, which comes first behind a comparison. */
    if (!is_comparison(e->op) || lex_token != T_NUMBER)
        fatal(0, "Could not evaluate expression as a constant");
    return 0;
}

static int eval_section(const struct expr *e, struct value *r)
{
    const struct outsec *o = layout_find(e->name);
    if (!o)
        return 0;
    r->v = e->op == OP_ADDR ? o->addr : e->op == OP_LOADADDR ? o->lma : o->size;
    return 1;
}

static int eval_binary(int op, struct value x, struct value y, struct value *r)
{
    uint32_t a = x.v, b = y.v;
    switch (op) {
    case '+':
        r->v = a + b;
        r->sec = x.sec && y.sec ? NULL : x.sec ? x.sec : y.sec;
        return 1;
    case '-':
        r->v = a - b;
        r->sec = y.sec ? NULL : x.sec;
        return 1;
    case '*':
        r->v = a * b;
        return 1;
    case '/':
    case '%':
        if (!b)
            return 0;
        r->v = op == '/' ? a / b : a % b;
        return 1;
    case T_SHL:
        r->v = a << (b & 31);
        return 1;
    case T_SHR:
        r->v = a >> (b & 31);
        return 1;
    case '&':
        r->v = a & b;
        return 1;
    case '|':
        r->v = a | b;
        return 1;
    case '^':
        r->v = a ^ b;
        return 1;
    case T_EQ:
        r->v = a == b;
        return 1;
    case T_NE:
        r->v = a != b;
        return 1;
    case '<':
        r->v = a < b;
        return 1;
    case '>':
        r->v = a > b;
        return 1;
    case T_LE:
        r->v = a <= b;
        return 1;
    case T_GE:
        r->v = a >= b;
        return 1;
    case T_ANDAND:
        r->v = a && b;
        return 1;
    case T_OROR:
        r->v = a || b;
        return 1;
    case OP_MAX:
        r->v = a > b ? a : b;
        return 1;
    case OP_MIN:
        r->v = a < b ? a : b;
        return 1;
    default:
        return 0;
    }
}

int expr_eval(const struct expr *e, uint32_t dot, struct outsec *out, struct value *r)
{
    struct value x, y;
    r->v = 0;
    r->sec = NULL;
    switch (e->op) {
    case 0:
        return 0;
    case OP_NUMBER:
        r->v = e->number;
        return 1;
    case OP_SYMBOL:
        if (!strcmp(e->name, ".")) {
            r->v = dot;
            r->sec = out ? layout_anchor(out) : NULL;
            return 1;
        }
        return sym_value(e->name, r);
    case OP_ADDR:
    case OP_LOADADDR:
    case OP_SIZEOF:
        return eval_section(e, r);
    case OP_DEFINED:
        r->v = (uint32_t)sym_defined(e->name);
        return 1;
    case '?':
        if (!expr_eval(e->a, dot, out, &x))
            return 0;
        /* That of a comparison may have nothing to choose from. */
        if (!e->b)
            fatal(0, "Could not evaluate expression.");
        if (!x.v && !e->c)
            return 0;
        return expr_eval(x.v ? e->b : e->c, dot, out, r);
    }
    if (!expr_eval(e->a, dot, out, &x))
        return 0;
    switch (e->op) {
    case '~':
        r->v = ~x.v;
        return !x.sec;
    case '!':
        r->v = !x.v;
        return 1;
    case OP_ABSOLUTE:
        r->v = x.v;
        return 1;
    case OP_ASSERT:
        if (!x.v)
            error(0, "Assertion failure : %s", e->b->name);
        *r = x;
        return 1;
    case OP_NEXT:
        /* An address counts from its section. */
        r->v = align_up(dot, x.sec ? x.v - x.sec->addr : x.v);
        return 1;
    case OP_ALIGN:
        r->v = align_up(dot, x.v);
        return !x.sec;
    }
    if ((e->op == T_ANDAND && !x.v) || (e->op == T_OROR && x.v)) {
        r->v = e->op == T_OROR;
        return 1;
    }
    if (!expr_eval(e->b, dot, out, &y))
        return 0;
    return eval_binary(e->op, x, y, r);
}

static const char *operator_text(int op)
{
    static const struct { int op; const char *text; } two[] = {
        {T_EQ, "=="}, {T_NE, "!="}, {T_ANDAND, "&&"}, {T_OROR, "||"}, {T_SHL, "<<"}, {T_SHR, ">>"},
    };
    static char one[2];
    size_t i;
    for (i = 0; i < ARRAY_SIZE(two); i++)
        if (two[i].op == op)
            return two[i].text;
    one[0] = (char)op;
    return one;
}

void expr_write(const struct expr *e, FILE *f)
{
    switch (e->op) {
    case OP_NUMBER:
        if (e->written)
            fprintf(f, "%s ", e->written);
        else
            fprintf(f, e->number < 256 ? "%u " : "0x%x ", (unsigned)e->number);
        break;
    case OP_SYMBOL:
        fprintf(f, "%s ", e->name);
        break;
    case OP_ADDR: case OP_LOADADDR: case OP_SIZEOF: case OP_DEFINED:
        fprintf(f, "%s(%s) ", e->op == OP_LOADADDR ? "LOADADDR" : e->op == OP_SIZEOF ? "SIZEOF" :
                e->written, e->name);
        break;
    case OP_ALIGN: case OP_NEXT: case OP_ABSOLUTE: case OP_ASSERT: case OP_MAX: case OP_MIN:
        fprintf(f, "%s(", e->written);
        expr_write(e->a, f);
        if (e->b) {
            fputs(", ", f);
            expr_write(e->b, f);
        }
        fputs(") ", f);
        break;
    case 0:
        /* A comparison that no operator follows. */
        fprintf(f, "?%u? ", (unsigned)e->number);
        break;
    case '~':
    case '!':
        fprintf(f, "%c(", e->op);
        expr_write(e->a, f);
        fputs(") ", f);
        break;
    case '?':
        fputc('(', f);
        expr_write(e->a, f);
        fputs("? ( ", f);
        expr_write(e->b, f);
        fputs(": ", f);
        if (e->c)
            expr_write(e->c, f);
        fputs(")) ", f);
        break;
    default:
        fputc('(', f);
        expr_write(e->a, f);
        if (e->op != '%')
            fprintf(f, "%s ", operator_text(e->op));
        if (e->b)
            expr_write(e->b, f);
        fputs(") ", f);
        break;
    }
}
