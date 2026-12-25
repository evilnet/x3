/* nsident.c - the pure rules behind binding an account handle to an identity.
 * See nsident.h.
 */
#include "nsident.h"

#include <stdlib.h>
#include <string.h>

char *
nsident_encode_value(const unsigned char *bytes, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    size_t ii;
    int printable = 1;
    char *out;

    if (!bytes || !len)
        return NULL;
    for (ii = 0; ii < len && printable; ii++)
        if (bytes[ii] < 0x21 || bytes[ii] > 0x7e)
            printable = 0;
    if (printable) {
        if (!(out = malloc(len + 1)))
            return NULL;
        memcpy(out, bytes, len);
        out[len] = '\0';
        return out;
    }
    if (!(out = malloc(2 * len + 1)))
        return NULL;
    for (ii = 0; ii < len; ii++) {
        out[2 * ii] = hex[bytes[ii] >> 4];
        out[2 * ii + 1] = hex[bytes[ii] & 15];
    }
    out[2 * len] = '\0';
    return out;
}

enum nsident_dir
nsident_dir_decide(const char *stored, const char *found)
{
    if (!found)
        return stored ? NSIDENT_DIR_UNVERIFIED : NSIDENT_DIR_UNAVAIL;
    if (!stored)
        return NSIDENT_DIR_ADOPT;
    return strcmp(stored, found) ? NSIDENT_DIR_MISMATCH : NSIDENT_DIR_OK;
}

enum nsident_adopt
nsident_adopt_decide(const struct nsident_adopt_in *in)
{
    /* A handle made for this very login is the login's own. */
    if (in->created_now)
        return NSIDENT_ADOPT;
    /* A handle bound to a directory entry belongs to whoever has that entry:
     * the id binds only while the name's entry is still the handle's, and
     * then whatever keycloak_id_adopt says, since the directory vouches for
     * the name. */
    if (in->dir_bound)
        return in->dir_check == 1 ? NSIDENT_ADOPT : NSIDENT_REFUSE_DIR;
    if (in->adopt_conf || in->adopt_once)
        return NSIDENT_ADOPT;
    return NSIDENT_REFUSE_POLICY;
}

enum nsident_bare
nsident_bare_decide(int changed_hands, enum nsident_dir dir)
{
    if (changed_hands)
        return NSIDENT_BARE_REFUSE_HANDS;
    /* An unreadable entry does not refuse: a directory outage during a burst
     * would log everyone out of their accounts, and a user the ircd holds an
     * account on cannot log in again. */
    return dir == NSIDENT_DIR_MISMATCH ? NSIDENT_BARE_REFUSE_DIR : NSIDENT_BARE_OK;
}

int
nsident_changed_hands(const char *saved, int id_replaced)
{
    return saved ? strtoul(saved, NULL, 0) != 0 : id_replaced;
}

time_t
nsident_next_registered(time_t now, time_t previous)
{
    return now > previous ? now : previous + 1;
}
