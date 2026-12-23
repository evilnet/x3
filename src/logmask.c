/* logmask.c - keeps passwords out of logged protocol lines
 * Copyright 2000-2004 srvx Development Team
 *
 * This file is part of x3.
 *
 * x3 is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with srvx; if not, write to the Free Software Foundation,
 * Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA.
 */

/* This file uses nothing else from x3, so logmask-test can link it alone. */

#include "logmask.h"

#include <string.h>
#include <strings.h>

#define MASK "****"

static const char *
skip_spaces(const char *p)
{
    while (*p == ' ')
        p++;
    return p;
}

/* Start of the word after the one at p, or the end of the line. */
static const char *
next_word(const char *p)
{
    while (*p && *p != ' ')
        p++;
    return skip_spaces(p);
}

/* Skips up to count words, but stops at a word that starts with a colon:
 * it is the last parameter, spaces included.
 */
static const char *
skip_params(const char *p, int count)
{
    while (count-- > 0 && *p != ':')
        p = next_word(p);
    return p;
}

/* Is the word at p this command, by name or by token?  Case is ignored,
 * as it is when parse_line() looks the command up.
 */
static int
is_command(const char *p, const char *name, const char *token)
{
    size_t len = strcspn(p, " ");

    return (len == strlen(name) && !strncasecmp(p, name, len))
        || (len == strlen(token) && !strncasecmp(p, token, len));
}

/* Is the word at p this one letter, with or without a leading colon? */
static int
is_letter(const char *p, char letter)
{
    if (*p == ':')
        p++;
    return *p == letter && (p[1] == ' ' || p[1] == '\0');
}

/* Everything from the returned position on is masked; NULL if the line has
 * nothing to mask.  Sets *in_text when that is inside the last parameter.
 */
static const char *
find_secret(const char *line, int outgoing, int *in_text)
{
    const char *p, *cmd;

    p = skip_spaces(line);
    if (*p == '@') /* message tags */
        p = next_word(p);

    /* PASS comes before the servers know each other, so it has no source.
     * "PA" could also be the numeric of a server, but then a command
     * follows it, and no command starts with a colon.
     */
    cmd = next_word(p);
    if (is_command(p, "PASS", "PASS")
        || (*cmd == ':' && is_command(p, "PASS", "PA")))
        return cmd;

    p = next_word(cmd); /* first argument */
    if (is_command(cmd, "PASS", "PA"))
        return p;

    /* <server> SASL <target> <session> <C|S> <data>.  S is the mechanism
     * name, but it is whatever the client sent first, so mask it too.
     */
    if (is_command(cmd, "SASL", "SASL")) {
        p = skip_params(p, 2);
        if (is_letter(p, 'C') || is_letter(p, 'S'))
            return next_word(p);
        return NULL;
    }

    /* <server> ACCOUNT <user or server> <C|H|S> <cookie> ... :<password>.
     * The number of words before the password differs, and a line that has
     * too few of them is masked as well: only the cookie is kept.
     */
    if (is_command(cmd, "ACCOUNT", "AC")) {
        p = next_word(p);
        if (is_letter(p, 'C') || is_letter(p, 'H') || is_letter(p, 'S'))
            return skip_params(next_word(p), 1);
        return NULL;
    }

    /* A private message to a service.  Commands can be bound under any name
     * and to any service, so the text does not tell which ones carry a
     * password: keep only its first word.  What the services answer holds
     * no password.
     */
    if (outgoing)
        return NULL;
    if (is_command(cmd, "PRIVMSG", "P") || is_command(cmd, "NOTICE", "O")) {
        if (*p == '#' && p[strcspn(p, " ,")] != ',')
            return NULL; /* one channel, whose members see it anyway */
        p = skip_params(p, 1);
        if (*p == ':') {
            *in_text = 1;
            p = skip_spaces(p + 1);
        }
        return next_word(p);
    }

    return NULL;
}

void
logmask_line(const char *line, int outgoing, char *out, size_t outlen)
{
    const char *secret;
    size_t len;
    int in_text = 0;

    if (!outlen)
        return;
    secret = find_secret(line, outgoing, &in_text);
    if (secret && !*secret)
        secret = NULL;
    len = secret ? (size_t)(secret - line) : strlen(line);
    if (len >= outlen)
        len = outlen - 1;
    memcpy(out, line, len);
    out[len] = '\0';
    while (secret && *secret) {
        strncat(out, MASK, outlen - strlen(out) - 1);
        if (in_text || *secret == ':')
            break; /* the last parameter, spaces included */
        secret = next_word(secret);
        if (*secret)
            strncat(out, " ", outlen - strlen(out) - 1);
    }
}
