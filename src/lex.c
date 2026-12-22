/* The words of a linker script.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#include <stdlib.h>
#include <string.h>

#include "lex.h"
#include "msg.h"
#include "util.h"

int lex_token;
char *lex_text;
uint32_t lex_value;
int lex_quoted;

/* The text being read, from the next character on, and its place. */
static const char *at;

/* The texts to go back to. */
static struct saved {
    struct saved *next;
    const char *at;
    struct place place;
    int token, quoted;
    char *text;
    uint32_t value;
} *stack;

/* What the characters from 0x80 on may be within a word.  They follow no
   alphabet; each letter of the table is '@' and the sum of these. */
enum { HIGH_NAME = 1, HIGH_PATTERN = 2, HIGH_DECIMAL = 4, HIGH_HEX = 8, HIGH_OCTAL = 16,
       HIGH_WILD = 32 };
static const char high_classes[] =
    "BQZNAMNQBFQI@@@@AY~fFUFNMR~RQQNF" "~EMVjMRVVQMARR@@FQBJQBMMVBBBQFAM"
    "EMJQFFBNFNMQZBQFEJMM@@@@FQBJQBMM" "VBBBQFAMEMJQFFBRQMEQBNBJFBFFQ@@@";

static int is_high(int c, int class)
{
    return c >= 0x80 && (high_classes[c - 0x80] & class);
}

static int is_name_start(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.' ||
           c == '$';
}

static int is_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int is_name(int c)
{
    return is_name_start(c) || is_digit(c) || is_high(c, HIGH_NAME);
}

static int is_wild(int c)
{
    return c == '*' || c == '?' || is_high(c, HIGH_WILD);
}

static int is_pattern(int c)
{
    return is_name(c) || is_wild(c) || (c && strchr("!+,-/:=\\~", c)) ||
           is_high(c, HIGH_PATTERN);
}

/* Whether a word that begins with C, which begins no name, and NEXT is that of
   a file or a pattern. */
static int starts_pattern(int c, int next)
{
    if (!is_pattern(next) || ((c == '*' || c == '/') && next == '='))
        return 0;
    return is_wild(c) || ((c == '/' || c == '\\') && !is_wild(next));
}

static int peekc(int i)
{
    return (unsigned char)at[i];
}

static void skip_blanks(void)
{
    for (;;) {
        int c = peekc(0);
        if (c == '\n') {
            msg_place.line++;
            at++;
        } else if (c && c <= ' ') {
            at++;
        } else if (c >= 0x80) {
            /* Between words these are skipped, each with the character behind
               it. */
            at += peekc(1) ? 2 : 1;
        } else if (c == '/' && peekc(1) == '*') {
            at += 2;
            while (*at && !(*at == '*' && at[1] == '/')) {
                if (*at == '\n')
                    msg_place.line++;
                /* Here, too, such a character goes with the one behind it. */
                at += peekc(0) >= 0x80 && peekc(1) ? 2 : 1;
            }
            if (*at)
                at += 2;
        } else {
            return;
        }
    }
}

static void take_text(int token, const char *from, const char *to)
{
    lex_token = token;
    lex_text = xstrndup(from, (size_t)(to - from));
}

/* The value of the character C as a digit of a number in BASE, or -1. */
static int digit(int c, int base)
{
    if (is_high(c, base == 16 ? HIGH_HEX : base == 10 ? HIGH_DECIMAL : HIGH_OCTAL))
        return (signed char)c - '0';
    c = lower(c);
    c = is_digit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    return c < base ? c : -1;
}

static void number(void)
{
    uint32_t v = 0;
    int base = 10, d;
    if (peekc(0) == '0' && (peekc(1) == 'x' || peekc(1) == 'X')) {
        base = 16;
        at += 2;
    } else if (peekc(0) == '0') {
        base = 8;
    }
    for (; (d = digit(peekc(0), base)) != -1; at++)
        v = v * (uint32_t)base + (uint32_t)d;
    if (peekc(0) == 'K' || peekc(0) == 'M')
        v <<= *at++ == 'K' ? 10 : 20;
    lex_token = T_NUMBER;
    lex_value = v;
}

/* An operator: the longest one of the table that is next, or a single
   character. */
static void operator(void)
{
    static const struct {
        char text[4];
        int token;
    } ops[] = {
        {"<<=", T_SHLSET}, {">>=", T_SHRSET}, {"<<", T_SHL}, {">>", T_SHR},
        {"<=", T_LE}, {">=", T_GE}, {"==", T_EQ}, {"!=", T_NE}, {"&&", T_ANDAND},
        {"||", T_OROR}, {"+=", T_ADDSET}, {"-=", T_SUBSET}, {"*=", T_MULSET},
        {"/=", T_DIVSET}, {"&=", T_ANDSET}, {"|=", T_ORSET},
    };
    size_t i;
    for (i = 0; i < ARRAY_SIZE(ops); i++) {
        size_t n = strlen(ops[i].text);
        if (!strncmp(at, ops[i].text, n)) {
            at += n;
            lex_token = ops[i].token;
            return;
        }
    }
    lex_token = peekc(0);
    at++;
}

void lex_next(void)
{
    const char *start;
    int c;
    skip_blanks();
    start = at;
    lex_text = NULL;
    lex_quoted = 0;
    c = peekc(0);
    if (!c) {
        lex_token = T_END;
    } else if (is_digit(c)) {
        number();
    } else if (c == '"') {
        size_t n = strcspn(at + 1, "\"\n");
        if (at[n + 1] != '"')
            fatal(0, "Unmatched quote");
        take_text(T_NAME, at + 1, at + 1 + n);
        lex_quoted = 1;
        at += n + 2;
    } else if (is_name_start(c) || starts_pattern(c, peekc(1))) {
        int token = is_name_start(c) ? T_NAME : T_FILE;
        do {
            if (is_wild(peekc(0)))
                token = T_PATTERN;
            else if (token == T_NAME && !is_name(peekc(0)))
                token = T_FILE;
            at++;
        } while (is_pattern(peekc(0)));
        take_text(token, start, at);
    } else {
        operator();
    }
}

/* Read the next word, whose kind is returned, and go back.  *IS is whether it
   is the keyword WORD. */
static int look_ahead(const char *word, int *is)
{
    const char *save_at = at;
    struct place save_place = msg_place;
    int token = lex_token, quoted = lex_quoted, next;
    char *text = lex_text;
    uint32_t value = lex_value;
    lex_next();
    next = lex_token;
    *is = lex_is(word);
    free(lex_text);
    at = save_at;
    msg_place = save_place;
    lex_token = token;
    lex_quoted = quoted;
    lex_text = text;
    lex_value = value;
    return next;
}

int lex_peek(void)
{
    int is;
    return look_ahead("", &is);
}

int lex_next_is(const char *word)
{
    int is;
    look_ahead(word, &is);
    return is;
}

int lex_next_behind(int c)
{
    if (peekc(0) != c || is_blank(peekc(1)) || peekc(1) == '\n')
        return 0;
    at++;
    lex_next();
    return 1;
}

const char *lex_rest(void)
{
    return at;
}

int lex_skip(const char *set)
{
    skip_blanks();
    while (peekc(0) && strchr(set, peekc(0))) {
        at++;
        skip_blanks();
    }
    return peekc(0);
}

int lex_is(const char *word)
{
    return lex_token == T_NAME && !lex_quoted && !strcmp(lex_text, word);
}

void lex_push(const char *file, const char *text)
{
    struct saved *s = xmalloc(sizeof *s);
    s->next = stack;
    s->at = at;
    s->place = msg_place;
    s->token = lex_token;
    s->quoted = lex_quoted;
    s->text = lex_text;
    s->value = lex_value;
    stack = s;
    at = text;
    msg_place.file = file;
    msg_place.line = 1;
    lex_next();
}

void lex_pop(void)
{
    struct saved *s = stack;
    at = s->at;
    msg_place = s->place;
    lex_token = s->token;
    lex_quoted = s->quoted;
    lex_text = s->text;
    lex_value = s->value;
    stack = s->next;
    free(s);
}
