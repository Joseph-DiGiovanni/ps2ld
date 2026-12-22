/* The words of a linker script.

   Copyright (c) 2026 Joseph DiGiovanni
   SPDX-License-Identifier: MIT */

#ifndef LEX_H
#define LEX_H

#include <stdint.h>

/* Operators of one character are their own code. */
enum token {
    T_END = 256,        /* the end of the text */
    T_NAME,             /* letters, digits, _ . and $ or a quoted string */
    T_FILE,             /* one with characters only a file name has:
                           ! + , - / : = \ ~ */
    T_PATTERN,          /* one with * or ? */
    T_NUMBER,
    T_EQ, T_NE, T_LE, T_GE, T_ANDAND, T_OROR, T_SHL, T_SHR,
    T_ADDSET, T_SUBSET, T_MULSET, T_DIVSET, T_ANDSET, T_ORSET, T_SHLSET, T_SHRSET
};

/* The current word. */
extern int lex_token;
extern char *lex_text;          /* of a name or a pattern */
extern uint32_t lex_value;      /* of a number */
extern int lex_quoted;          /* the name was quoted */

/* Start to read TEXT, whose messages name FILE, and its first word.
   What was being read is taken up again by lex_pop. */
void lex_push(const char *file, const char *text);
void lex_pop(void);
/* Read on into the next word. */
void lex_next(void);
/* Read the word that begins right behind the character C.  Returns 0 if that is not
   next or a blank is behind it. */
int lex_next_behind(int c);
/* The kind of the word after the current one. */
int lex_peek(void);
/* The text behind the current word. */
const char *lex_rest(void);
/* Read on over the characters SET and blanks.  Returns the character behind
   them. */
int lex_skip(const char *set);
/* Whether the current word is the keyword WORD, or the one after it. */
int lex_is(const char *word);
int lex_next_is(const char *word);

#endif
