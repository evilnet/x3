/* nsident.h - the pure rules behind binding an account handle to an identity
 * (a Keycloak id, a directory entry).  No X3 state and no I/O, so that
 * nsident-test can pin them; nickserv.c applies them.
 */
#ifndef NSIDENT_H
#define NSIDENT_H

#include <stddef.h>
#include <time.h>

/* A directory attribute value as the string a handle stores: the text itself
 * when every byte is printable ASCII (entryUUID), otherwise lower-case hex
 * (objectGUID's 16 raw bytes).  NULL for an empty value.  malloc()ed. */
char *nsident_encode_value(const unsigned char *bytes, size_t len);

/* What a login's directory entry means for the handle.  stored is the entry
 * the handle is bound to (NULL: none yet); found is the entry the login bound
 * as (NULL: it could not be read). */
enum nsident_dir {
    NSIDENT_DIR_OK,         /* the same entry */
    NSIDENT_DIR_ADOPT,      /* unbound: bind found once the login goes through */
    NSIDENT_DIR_UNAVAIL,    /* unbound, unreadable: go on, unverified */
    NSIDENT_DIR_UNVERIFIED, /* bound, unreadable: refuse */
    NSIDENT_DIR_MISMATCH    /* bound to another entry: refuse */
};
enum nsident_dir nsident_dir_decide(const char *stored, const char *found);

/* Whether a stamp that carries a Keycloak id may bind a handle that has
 * none.  dir_check: for a handle bound to a directory entry, whether the
 * entry that has the name now is that one (1), another or unreadable (0);
 * ignored for a handle with no entry. */
enum nsident_adopt {
    NSIDENT_ADOPT,          /* bind the id */
    NSIDENT_REFUSE_POLICY,  /* keycloak_id_adopt is off */
    NSIDENT_REFUSE_DIR      /* the name's entry is not the handle's */
};
struct nsident_adopt_in {
    int adopt_conf;     /* keycloak_id_adopt */
    int created_now;    /* the LDAP autocreate made the handle for this login */
    int adopt_once;     /* X3 made the handle and no id has bound it yet */
    int dir_bound;      /* the handle is bound to a directory entry */
    int dir_check;
};
enum nsident_adopt nsident_adopt_decide(const struct nsident_adopt_in *in);

/* Whether a stamp with neither a Keycloak id nor a timestamp is refused:
 * for a handle that has changed hands it could be anyone's who held the
 * name. */
int nsident_refuse_bare_stamp(int has_wire_id, time_t wire_ts, int changed_hands);

/* The registration date a handle gets when it changes hands: now, but never
 * its previous date or an earlier one, or the previous owner's stamps
 * would still match. */
time_t nsident_next_registered(time_t now, time_t previous);

#endif
