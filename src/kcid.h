#ifndef KCID_H
#define KCID_H

/* Keycloak user ids in two forms: the 36-character UUID Keycloak uses, and
 * the 22-character unpadded base64url form the ircd announces and saxdb
 * stores.  Plain C, no X3 headers, so the standalone test links it alone. */

/* UUID (dashes optional, either case) -> 22 base64url characters.
 * Returns 1 on success, 0 if uuid is not exactly 32 hex digits. */
int kcid_from_uuid(const char *uuid, char out[23]);

/* 22 base64url characters -> lower-case 8-4-4-4-12 UUID.  Returns 1 on
 * success, 0 for anything that is not exactly 22 valid characters -- and
 * for a last character whose 4 spare bits are not 0 (a UUID has 128 bits,
 * 22 characters carry 132): only the canonical form decodes, so two
 * strings never stand for one user. */
int kcid_to_uuid(const char *compact, char out[37]);

/* The canonical form of a compact id that may have spare bits set in its
 * last character (written by something other than the ircd or
 * kcid_from_uuid()): out = the id with them cleared.  Returns 1, or 0 when
 * compact is not 22 base64url characters (out untouched).  Every id X3
 * takes in -- x3.db, an account stamp -- goes through this, so the
 * ids X3 holds compare equal exactly when they name the same user. */
int kcid_canonical(const char *compact, char out[23]);

/* What a login does with the Keycloak id it carries, once its account name
 * is the Keycloak user's: an id an ircd announced in an account stamp, or
 * the id of a password grant X3 made itself (AUTH, login-on-connect, SASL
 * PLAIN).  nickserv.c acts on the verdict (handle_kcid_decide()). */
enum kcid_verdict {
    KCID_PASS,              /* the stored id: go on */
    KCID_ADOPT,             /* none stored: store it once the login goes through */
    KCID_RESET,             /* another id: the user was recreated in Keycloak, and
                             * the handle starts over */
    KCID_REFUSE_STALE,      /* an id this handle had before a reset: refused */
    KCID_REFUSE_SUSPENDED   /* another id, handle suspended: refused */
};

/* The decision for id against a handle whose stored id is stored (NULL for
 * none).  Keycloak says who a user is, and X3 follows it:
 * - none stored: the first login under the handle's name gives it its id;
 * - the stored id: the same user;
 * - another id: the Keycloak user of that name was deleted and made again,
 *   so the handle is deleted and made again too (nickserv_reset_handle()).
 * replaced: id is one the handle had before a reset.  It is refused first:
 * a session of the previous owner that is still connected, or replayed in
 * a burst, must not reset the new owner's handle back.  suspended: the
 * handle is; it is not reset, or deleting and recreating the Keycloak user
 * would be a way out of a suspension. */
enum kcid_verdict kcid_decide(const char *stored, int replaced, int suspended,
                              const char *id);

/* The oper notices for refused ids (NSMSG_IDENTITY_*), rate-limited: the
 * first goes out at once and opens a minute; the ones that follow within
 * it are held and counted, and the count goes out when the minute is over
 * (which opens the next one).  A minute with nothing held lets the next
 * notice out at once again.  Every refusal is logged either way. */
struct kcid_notice_limit {
    long window_start;          /* 0: no minute open */
    unsigned int held;          /* notices held in the open minute */
};
#define KCID_NOTICE_WINDOW 60

/* 1: send this notice now; 0: it was held (counted). */
int kcid_notice_take(struct kcid_notice_limit *lim, long now);

/* When the held count is due (the end of the open minute), or 0 when
 * nothing is held. */
long kcid_notice_due(const struct kcid_notice_limit *lim);

/* At the end of the minute: returns the count held (0 for none) and
 * starts the next minute when there was one, so a steady stream gives one
 * count per minute. */
unsigned int kcid_notice_flush(struct kcid_notice_limit *lim, long now);

#endif
