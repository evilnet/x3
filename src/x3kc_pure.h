/* x3kc_pure.h - the pure pieces of X3's Keycloak seam (x3kc.c)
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
 *
 * No X3 headers and no network: x3kc-test links x3kc_pure.c alone.
 * Built only with WITH_KEYCLOAK.  x3kc_map_grant() is declared in x3kc.h.
 */

#ifndef X3KC_PURE_H
#define X3KC_PURE_H

#include <time.h>
#include <jansson.h>
#include "x3kc.h"

/* Longest reason (Keycloak's error_description) handed to a callback, in
 * bytes, without the NUL. */
#define X3KC_REASON_MAX 200

/* Longest email address accepted from Keycloak, in bytes, without the NUL.
 * X3 has no limit of its own (SET EMAIL is bounded only by the IRC line);
 * this is RFC 5321's limit for an address in a mail path. */
#define X3KC_EMAIL_MAX 254

/* What a write (delete, group change, user update) answered:
 * KC_SUCCESS -> X3KC_OK; KC_NOT_FOUND -> X3KC_NOT_FOUND (the user or the
 * group does not exist); KC_FORBIDDEN -> X3KC_REJECTED (Keycloak refused
 * X3's service account; see the note in x3kc.c: the kc copied today reports
 * an HTTP 403 on these calls as KC_ERROR); everything else ->
 * X3KC_UNREACHABLE. */
enum x3kc_result x3kc_map_write(int kc_result);

/* The AuthServ reply (a message id) for a password login's answer that
 * ends an AUTH before X3 looks at the handle: NSMSG_KC_DISABLED,
 * NSMSG_KC_NOT_SET_UP (takes the reason), NSMSG_KC_BUSY, and NSMSG_KC_FAIL
 * for an outage and for any answer a login is not supposed to get.  NULL
 * for X3KC_OK and X3KC_BAD_PASSWORD, which go on to the handle's checks
 * (the latter to the wrong-password path). */
const char *x3kc_login_reply(enum x3kc_result res);

/* 1 for the one answer that counts as a failed password -- the
 * wrong-password reply, the failpw hooks, the auth policer --
 * X3KC_BAD_PASSWORD; 0 for every other. */
int x3kc_failed_password(enum x3kc_result res);

/* How many requests in flight queued look-ups may fill, for a cap of
 * max_pending: the cap less a reserve of max(1, max_pending / 4) kept for
 * calls that do not queue (logins above all), but at least 1, so that
 * queued look-ups always make progress.  0 for a cap of 0. */
unsigned int x3kc_queue_slots(unsigned int max_pending);

/* The seam's two queues for calls past their share of the slots: queued
 * look-ups (a stamped user waits on each) and queued deletes (nobody
 * waits); either's deadline runs from its request's start.  Look-ups go
 * ahead of deletes, so an expiry run's thousands of deletes never hold a
 * stamp's look-up back; each queue is first come, first served. */
enum x3kc_queue_pick {
    X3KC_QUEUE_NONE,            /* nothing starts now */
    X3KC_QUEUE_LOOKUP,          /* the oldest queued look-up starts */
    X3KC_QUEUE_DELETE           /* the oldest queued delete starts */
};

/* Which queued call starts next, given whether look-ups and deletes are
 * waiting and whether the queued calls' share of the slots is full. */
enum x3kc_queue_pick x3kc_queue_next(int lookups_waiting, int deletes_waiting, int share_full);

/* Whether a new call that may queue (a look-up with `queue` set: is_delete
 * 0; a delete: 1) must wait in its queue rather than start now: its share
 * is full, or a call it may not overtake is waiting -- a look-up waits
 * behind look-ups only, a delete behind look-ups and deletes. */
int x3kc_queue_must_wait(int is_delete, int lookups_waiting, int deletes_waiting, int share_full);

/* The next step of an oper level change (x3kc_set_oper()).  The group's id
 * is looked up first (a read; a missing group refuses the change before
 * anything is written).  Then the order is chosen so that a change that
 * stops half-way never leaves the oper group ahead of X3: a promotion into
 * the group (in_group) writes the level attribute first and adds the group
 * last; a demotion removes the group first, then writes the attribute.
 * has_group / has_attr: that part is configured; group_known: its id is
 * known; group_done / attr_done: that write succeeded. */
enum x3kc_oper_step {
    X3KC_OPER_GROUP_LOOKUP,     /* look the group's id up */
    X3KC_OPER_GROUP_CHANGE,     /* add to / remove from the group */
    X3KC_OPER_ATTRIBUTE,        /* read the user, write the attribute */
    X3KC_OPER_DONE              /* every configured part succeeded */
};
enum x3kc_oper_step x3kc_oper_next(int has_group, int group_known, int group_done,
                                   int has_attr, int attr_done, int in_group);

/* What an oper level change that failed answers: res, except that a
 * refusal (X3KC_REJECTED, X3KC_NOT_FOUND) after a write already succeeded
 * (wrote) is X3KC_UNREACHABLE -- the change is partly made, and "refused"
 * would tell the oper nothing happened. */
enum x3kc_result x3kc_oper_failure(enum x3kc_result res, int wrote);

/* The hostmask a new owner gets from a login-on-connect or SASL request's
 * "ident@host:ip" ("ident@[host]:ip" when the host has a ':'): the mask
 * AUTH seeds for a connected user, generate_hostmask() with
 * GENMASK_OMITNICK|GENMASK_NO_HIDING|GENMASK_ANY_IDENT -- "*@" and the host
 * with its leading labels wildcarded (one or two labels kept as they are,
 * three -> the last two, more -> the last three), or for a host that is an
 * address the connection address's /16 (IPv4) or /48 (IPv6).  1 with the
 * mask in out, 0 if userhost is not of that form or the mask does not fit.
 * (X3's generate_hostmask() prints IPv6 words in network byte order; this
 * prints them as written.) */
int x3kc_loc_mask(const char *userhost, char *out, size_t outlen);

/* Copies in to out without control characters (bytes below 0x20, and 0x7f),
 * with every '$' doubled (X3 expands "$x" codes in replies; "$$" shows a
 * '$'), at most X3KC_REASON_MAX bytes, never ending in a cut UTF-8
 * character or half a "$$".  Returns out, or NULL when in is NULL or
 * nothing is left.  The result is meant for a reply, not a log line. */
const char *x3kc_clean_reason(const char *in, char out[X3KC_REASON_MAX + 1]);

/* Copies in to out if it may be an email address: 1 to X3KC_EMAIL_MAX
 * bytes, no control character, no space, an '@'.  Returns out, or NULL
 * (in refused).  x3kc.c also applies X3's own valid_email() rule. */
const char *x3kc_clean_email(const char *in, char out[X3KC_EMAIL_MAX + 1]);

/* 1 if id (a group id Keycloak sent) is 1 to 64 characters from
 * [A-Za-z0-9_-] -- safe to put in a URL path as it is -- else 0. */
int x3kc_safe_id(const char *id);

/* Sets the user attribute attr in the user representation repr to the one
 * value "<level>" (Keycloak attributes are arrays of strings), or removes
 * it when level is 0.  Everything else in repr stays as read.  A missing or
 * null "attributes" counts as an empty one: set creates the map, remove
 * leaves it alone.  A removal keeps the (possibly now empty) map, since a
 * user PUT without "attributes" would leave them all unchanged.
 * Returns 0, or -1 with repr unchanged: repr is not an object, its
 * "attributes" is neither an object nor null, attr is NULL or empty, or an
 * allocation failed. */
int x3kc_repr_set_level(json_t *repr, const char *attr, unsigned int level);

/* What the answer to the Keycloak look-up for an account stamp does
 * (handle_account(), for a name X3 had no handle for, with
 * keycloak_autocreate on). */
enum x3kc_stamp_step {
    X3KC_STAMP_DROP,            /* the user left, or is logged in to X3 by now: nothing */
    X3KC_STAMP_UNKNOWN,         /* Keycloak has no user of that name (and X3 still has no
                                 * handle): unknown stamp, as before */
    X3KC_STAMP_RETRY_LATER,     /* no usable answer (outage, deadline, ...) and still no
                                 * handle: the user stays unbound in X3; the next event for
                                 * it tries again */
    X3KC_STAMP_ID_MISMATCH,     /* the stamp announced another id than Keycloak's user of
                                 * that name has: ignored (and logged) */
    X3KC_STAMP_KNOWN,           /* a handle of that name appeared meanwhile, and the stamp
                                 * announced an id or Keycloak gave none: the stamp as it came
                                 * goes the way of one for a known handle (handle_account()) */
    X3KC_STAMP_BIND_LOOKED_UP,  /* a handle of that name appeared meanwhile, the stamp
                                 * announced no id, Keycloak gave one: the caller lets the
                                 * stamp go on (handle_account()) only if that id is the
                                 * handle's; a handle with no id is refused as unlinked, one
                                 * with another id is left alone -- a looked-up id never binds
                                 * or resets a handle */
    X3KC_STAMP_OLD,             /* no id announced, a non-zero account timestamp, and still
                                 * no handle: X3's own stamp for a handle it no longer has
                                 * (deleted, perhaps registered again since); never created
                                 * from: the user stays unbound */
    X3KC_STAMP_CREATE           /* confirmed and still no handle: create it, bind the user */
};

/* Whether a stamp for a name X3 has no handle for may create one, by its
 * form alone: it announced a Keycloak id, or it carries no account
 * timestamp (0; the fork's own Keycloak logins stamp 0).  A non-zero
 * timestamp without an id is X3's own stamp (name:registered): the handle
 * it named is gone, and the account timestamp exists to refuse exactly
 * that stamp -- a handle made now would be a different account. */
int x3kc_stamp_may_create(const char *announced_id, unsigned long timestamp);

/* The step for look-up answer res (found_id: the id it carries, if any),
 * given whether the stamped user is still connected (user_present) and
 * already logged in to X3 (user_authed), the id the stamp announced
 * (announced_id; NULL or "" for none), the stamp's account timestamp (0
 * for none) and whether X3 has a handle of the name now (handle_exists).
 * A stamp x3kc_stamp_may_create() refuses is never CREATE.  Only X3KC_OK with a non-empty id confirms the
 * account; an announced id that differs from a confirmed one is refused
 * before anything else is done with the confirmation. */
enum x3kc_stamp_step x3kc_stamp_step(enum x3kc_result res, int user_present, int user_authed,
                                     const char *announced_id, unsigned long timestamp,
                                     const char *found_id, int handle_exists);

/* Cross-connection limit on failed password logins in Keycloak mode (AUTH,
 * login-on-connect, SASL PLAIN), checked before Keycloak is asked.
 * Keycloak sees every login from X3's own address, so its brute-force
 * detection cannot tell one end user from another by address; this limit
 * refuses a guess before it reaches Keycloak:
 *   - per source address (an IPv4 address, an IPv6 /64): src_limit failures
 *     per src_period seconds.
 * Nothing is counted per account here: that is left to Keycloak's own
 * brute-force detection.  A login with no address is never limited.
 * An attempt counts when it is let through (x3kc_throttle_admit()); it is
 * given back only for answers that show it was no failed guess or that it
 * never reached Keycloak (x3kc_throttle_counts()).  A refusal here counts
 * nothing and a success resets nothing.  A limit or period of 0 turns the
 * limit off.  Counters live in a fixed-size table keyed with a keyed hash
 * (x3kc_throttle_seed()); a full bucket drops its oldest entry. */
struct x3kc_throttle_limits {
    int src_limit, src_period;
};

enum x3kc_throttle_verdict {
    X3KC_THROTTLE_OK,
    X3KC_THROTTLE_SOURCE        /* the source used up its failures */
};

/* Sets the hash key (16 random bytes) and empties the table. */
void x3kc_throttle_seed(const unsigned char key[16]);

/* The key for a source address in text form (IPv4, IPv6, v4-mapped IPv6;
 * an IPv6 address counts by its /64).  0 if text is not an address. */
int x3kc_throttle_source(const char *text, unsigned long long *out);

/* The address from a login-on-connect or SASL "ident@host:ip"
 * ("ident@[host]:ip"), as x3kc_throttle_source().  0 if there is none. */
int x3kc_throttle_loc_source(const char *userhost, unsigned long long *out);

/* The address text from a login-on-connect or SASL "ident@host:ip"
 * ("ident@[host]:ip"): 1 with out filled, or 0 with out[0] = '\0' (NULL, no
 * address, not an address, or out too small: never a cut address). */
int x3kc_loc_address(const char *userhost, char *out, size_t outlen);

/* Shared addresses (IRCCloud, bouncer hosts, carrier NAT: many users behind
 * one address): a login from one skips the per-address limit.  The list is
 * CIDR entries ("192.0.2.0/24", "2001:db8::/48", a bare address is a host),
 * at most X3KC_CIDRS_MAX, literals only (no DNS, ever).  Whitespace around
 * an entry is ignored and an empty entry is skipped; a prefix has no leading
 * zero; an IPv6 prefix below 96 may not take in the v4-mapped block
 * (::ffff:0:0/96), so "::/0" is refused and a mapped literal's prefix, which
 * counts its 96 mapping bits, is at least 96.  parse replaces the list and answers 1, or answers 0 with *bad the
 * offending entry (or a short text, if the list is too long) and keeps the
 * old list; (NULL, 0) empties it.  contain matches the full address, before
 * any /64 collapse; a v4-mapped IPv6 address matches an IPv4 entry. */
#define X3KC_CIDRS_MAX 64
int x3kc_cidrs_parse(const char *const *entries, unsigned int count, const char **bad);
int x3kc_cidrs_contain(const char *address_text);
/* The number of entries in the list in force. */
unsigned int x3kc_cidrs_count(void);

/* has_src: whether src is known (no address: never limited).  check
 * records nothing.
 * admit is check, and when it answers X3KC_THROTTLE_OK the attempt is
 * counted as a failure at once (*src_charged: whether the window was
 * charged), so logins in flight together cannot all pass a limit none of
 * them has reached yet; refund gives back what an attempt admitted at `at`
 * was charged, if the window it charged is still the live one.  failed
 * counts a failure outright (tests). */
enum x3kc_throttle_verdict x3kc_throttle_check(int has_src, unsigned long long src,
                                               time_t now,
                                               const struct x3kc_throttle_limits *lim);
enum x3kc_throttle_verdict x3kc_throttle_admit(int has_src, unsigned long long src,
                                               time_t now,
                                               const struct x3kc_throttle_limits *lim,
                                               int *src_charged);
void x3kc_throttle_refund(unsigned long long src, time_t at, int src_charged, time_t now,
                          const struct x3kc_throttle_limits *lim);
/* check/admit by address text.  No address, or one in the shared list:
 * *has_src = 0, X3KC_THROTTLE_OK, nothing counted.  Otherwise *has_src = 1,
 * *src the source key, and the answer and charge of x3kc_throttle_admit(). */
enum x3kc_throttle_verdict x3kc_throttle_admit_text(const char *address_text, time_t now,
                                                    const struct x3kc_throttle_limits *lim,
                                                    int *has_src, unsigned long long *src,
                                                    int *src_charged);
void x3kc_throttle_failed(int has_src, unsigned long long src, time_t now,
                          const struct x3kc_throttle_limits *lim);

/* SipHash-2-4 of in under the seeded key (exposed for x3kc-test). */
unsigned long long x3kc_throttle_hash(const void *in, size_t len);

/* 1 for the Keycloak answers that keep an admitted attempt's charge: a
 * wrong password, an unknown user, a disabled or refused account (Keycloak
 * reports a temporarily locked account as one of these), and
 * X3KC_UNREACHABLE -- also the answer at keycloak_timeout, when the request
 * was sent and Keycloak may still check the password and count it.  0 for
 * X3KC_OK, X3KC_BUSY (never sent) and X3KC_NOT_SET_UP (said only for a
 * right password). */
int x3kc_throttle_counts(enum x3kc_result res);

#endif /* X3KC_PURE_H */
