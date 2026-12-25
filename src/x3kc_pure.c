/* x3kc_pure.c - the pure pieces of X3's Keycloak seam (x3kc.c)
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
 * No X3 headers: x3kc-test links this file alone.  Its contents exist only
 * with WITH_KEYCLOAK (x3kc-test is built either way).
 */

#include "config.h"

#ifdef WITH_KEYCLOAK

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include <kc/kc_keycloak.h>
#include "x3kc_pure.h"

enum x3kc_result
x3kc_map_grant(int kc_result)
{
    switch (kc_result) {
    case KC_SUCCESS:
        return X3KC_OK;
    case KC_FORBIDDEN:
    case KC_NOT_FOUND:
        return X3KC_BAD_PASSWORD;
    case KC_DISABLED:
        return X3KC_DISABLED;
    case KC_UNVERIFIED:
        return X3KC_NOT_SET_UP;
    case KC_CLIENT_REFUSED:     /* X3's own client: logged by the caller */
    default:
        return X3KC_UNREACHABLE;
    }
}

const char *
x3kc_login_reply(enum x3kc_result res)
{
    switch (res) {
    case X3KC_OK:
    case X3KC_BAD_PASSWORD:
        return NULL;
    case X3KC_DISABLED:
        return "NSMSG_KC_DISABLED";
    case X3KC_NOT_SET_UP:
        return "NSMSG_KC_NOT_SET_UP";
    case X3KC_BUSY:
        return "NSMSG_KC_BUSY";
    case X3KC_UNREACHABLE:
    default:
        return "NSMSG_KC_FAIL";
    }
}

int
x3kc_failed_password(enum x3kc_result res)
{
    return res == X3KC_BAD_PASSWORD;
}

enum x3kc_result
x3kc_map_write(int kc_result)
{
    switch (kc_result) {
    case KC_SUCCESS:
        return X3KC_OK;
    case KC_NOT_FOUND:
        return X3KC_NOT_FOUND;
    case KC_FORBIDDEN:
        return X3KC_REJECTED;
    default:
        return X3KC_UNREACHABLE;
    }
}

unsigned int
x3kc_queue_slots(unsigned int max_pending)
{
    unsigned int reserve = max_pending / 4;

    if (max_pending == 0)
        return 0;
    if (reserve < 1)
        reserve = 1;
    return max_pending > reserve + 1 ? max_pending - reserve : 1;
}

enum x3kc_queue_pick
x3kc_queue_next(int lookups_waiting, int deletes_waiting, int share_full)
{
    if (share_full)
        return X3KC_QUEUE_NONE;
    if (lookups_waiting)
        return X3KC_QUEUE_LOOKUP;
    if (deletes_waiting)
        return X3KC_QUEUE_DELETE;
    return X3KC_QUEUE_NONE;
}

int
x3kc_queue_must_wait(int is_delete, int lookups_waiting, int deletes_waiting, int share_full)
{
    if (share_full || lookups_waiting)
        return 1;
    return is_delete && deletes_waiting;
}

enum x3kc_oper_step
x3kc_oper_next(int has_group, int group_known, int group_done,
               int has_attr, int attr_done, int in_group)
{
    int group_left = has_group && !group_done;
    int attr_left = has_attr && !attr_done;

    if (group_left && !group_known)
        return X3KC_OPER_GROUP_LOOKUP;
    if (in_group) {
        if (attr_left)
            return X3KC_OPER_ATTRIBUTE;
        if (group_left)
            return X3KC_OPER_GROUP_CHANGE;
    } else {
        if (group_left)
            return X3KC_OPER_GROUP_CHANGE;
        if (attr_left)
            return X3KC_OPER_ATTRIBUTE;
    }
    return X3KC_OPER_DONE;
}

enum x3kc_result
x3kc_oper_failure(enum x3kc_result res, int wrote)
{
    if (wrote && (res == X3KC_REJECTED || res == X3KC_NOT_FOUND))
        return X3KC_UNREACHABLE;
    return res;
}

int
x3kc_loc_mask(const char *userhost, char *out, size_t outlen)
{
    const char *at, *host, *hend, *ip;
    char hostbuf[256], ipbuf[64], gen[256 + 4];
    unsigned char a[16];
    size_t hlen;
    int n, dots, i;

    if (!userhost || !(at = strchr(userhost, '@')))
        return 0;
    host = at + 1;
    if (*host == '[') {
        host++;
        if (!(hend = strchr(host, ']')) || hend[1] != ':')
            return 0;
        ip = hend + 2;
    } else {
        if (!(hend = strchr(host, ':')))
            return 0;
        ip = hend + 1;
    }
    hlen = hend - host;
    if (!hlen || hlen >= sizeof(hostbuf) || !*ip || strlen(ip) >= sizeof(ipbuf))
        return 0;
    memcpy(hostbuf, host, hlen);
    hostbuf[hlen] = '\0';
    strcpy(ipbuf, ip);

    if (inet_pton(AF_INET, hostbuf, a) == 1 || inet_pton(AF_INET6, hostbuf, a) == 1) {
        /* The host is an address: the mask is the connection address's
         * /16 (IPv4, also v4-mapped) or /48 (IPv6). */
        static const unsigned char v4mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };

        if (inet_pton(AF_INET, ipbuf, a) == 1)
            snprintf(gen, sizeof(gen), "%d.%d.*", a[0], a[1]);
        else if (inet_pton(AF_INET6, ipbuf, a) == 1 && !memcmp(a, v4mapped, 12))
            snprintf(gen, sizeof(gen), "%d.%d.*", a[12], a[13]);
        else if (inet_pton(AF_INET6, ipbuf, a) == 1)
            snprintf(gen, sizeof(gen), "%x:%x:%x:*", (a[0] << 8) | a[1], (a[2] << 8) | a[3], (a[4] << 8) | a[5]);
        else
            snprintf(gen, sizeof(gen), "%s", ipbuf);
    } else {
        /* A name: one or two labels as it is; three, the last two; more,
         * the last three. */
        for (i = dots = 0; hostbuf[i]; i++)
            if (hostbuf[i] == '.')
                dots++;
        if (dots < 2) {
            snprintf(gen, sizeof(gen), "%s", hostbuf);
        } else {
            int keep = dots == 2 ? 2 : 3, seen = 0;

            for (i = (int)hlen - 1; i >= 0; i--)
                if (hostbuf[i] == '.' && ++seen == keep)
                    break;
            snprintf(gen, sizeof(gen), "*.%s", hostbuf + i + 1);
        }
    }
    n = snprintf(out, outlen, "*@%s", gen);
    return n > 0 && (size_t)n < outlen;
}

static int
is_control(unsigned char c)
{
    return c < 0x20 || c == 0x7f;
}

const char *
x3kc_clean_reason(const char *in, char out[X3KC_REASON_MAX + 1])
{
    const unsigned char *p;
    size_t n = 0;
    int truncated = 0;

    if (!in)
        return NULL;
    for (p = (const unsigned char *)in; *p; p++) {
        if (is_control(*p))
            continue;
        /* '$' starts an X3 message code when the reason goes into a
         * reply: doubled, it shows as itself.  The pair is never cut. */
        if (n + (*p == '$' ? 2 : 1) > X3KC_REASON_MAX) {
            truncated = 1;
            break;
        }
        if (*p == '$')
            out[n++] = '$';
        out[n++] = (char)*p;
    }
    if (truncated && n > 0) {
        /* Never end in part of a UTF-8 character: find where the last
         * character starts and drop it if not all of its bytes made it. */
        size_t start = n;
        unsigned char lead;
        size_t want;

        while (start > 0 && start > n - 4
               && ((unsigned char)out[start - 1] & 0xc0) == 0x80)
            start--;
        if (start > 0) {
            lead = (unsigned char)out[start - 1];
            if (lead >= 0xc0) {
                start--;
                want = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : 2;
                if (n - start < want)
                    n = start;
            }
        }
    }
    out[n] = '\0';
    return n ? out : NULL;
}

const char *
x3kc_clean_email(const char *in, char out[X3KC_EMAIL_MAX + 1])
{
    const unsigned char *p;
    size_t len;

    if (!in)
        return NULL;
    len = strlen(in);
    if (len == 0 || len > X3KC_EMAIL_MAX || !strchr(in, '@'))
        return NULL;
    for (p = (const unsigned char *)in; *p; p++)
        if (is_control(*p) || *p == ' ')
            return NULL;
    memcpy(out, in, len + 1);
    return out;
}

int
x3kc_safe_id(const char *id)
{
    size_t n;

    if (!id)
        return 0;
    for (n = 0; id[n]; n++) {
        char c = id[n];
        if (n == 64)
            return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return n > 0;
}

int
x3kc_repr_set_level(json_t *repr, const char *attr, unsigned int level)
{
    json_t *attrs, *values, *fresh = NULL;
    char text[16];

    if (!json_is_object(repr) || !attr || !*attr)
        return -1;
    attrs = json_object_get(repr, "attributes");
    if (attrs && !json_is_object(attrs) && !json_is_null(attrs))
        return -1;

    if (level == 0) {
        /* Nothing to remove from an absent or null map. */
        if (json_is_object(attrs))
            json_object_del(attrs, attr);
        return 0;
    }

    snprintf(text, sizeof(text), "%u", level);
    values = json_array();
    if (!values || json_array_append_new(values, json_string(text)) != 0) {
        json_decref(values);
        return -1;
    }
    if (!json_is_object(attrs)) {
        fresh = json_object();
        if (!fresh) {
            json_decref(values);
            return -1;
        }
        attrs = fresh;
    }
    /* json_object_set_new() takes values in every case. */
    if (json_object_set_new(attrs, attr, values) != 0) {
        json_decref(fresh);
        return -1;
    }
    if (fresh && json_object_set_new(repr, "attributes", fresh) != 0)
        return -1;      /* fresh is released; repr is as it was */
    return 0;
}

int
x3kc_stamp_may_create(const char *announced_id, unsigned long timestamp)
{
    return (announced_id && *announced_id) || timestamp == 0;
}

enum x3kc_stamp_step
x3kc_stamp_step(enum x3kc_result res, int user_present, int user_authed,
                const char *announced_id, unsigned long timestamp,
                const char *found_id, int handle_exists)
{
    int confirmed = res == X3KC_OK && found_id && *found_id;
    int announced = announced_id && *announced_id;

    if (!user_present || user_authed)
        return X3KC_STAMP_DROP;
    if (confirmed && announced && strcmp(announced_id, found_id))
        return X3KC_STAMP_ID_MISMATCH;
    if (handle_exists)
        return (confirmed && !announced) ? X3KC_STAMP_BIND_LOOKED_UP : X3KC_STAMP_KNOWN;
    if (!x3kc_stamp_may_create(announced_id, timestamp))
        return X3KC_STAMP_OLD;
    if (res == X3KC_NOT_FOUND)
        return X3KC_STAMP_UNKNOWN;
    if (!confirmed)
        return X3KC_STAMP_RETRY_LATER;
    return X3KC_STAMP_CREATE;
}

/* ---- Failed-login limits (x3kc_throttle_*; see x3kc_pure.h) ---- */

#define TH_SRC_BITS 10
#define TH_DEPTH 4

struct th_window {
    unsigned long long key;
    time_t start;               /* when the window opened */
    int count;                  /* failures counted in it */
    int in_use;
};

static struct th_window th_src[1 << TH_SRC_BITS][TH_DEPTH];
static unsigned char th_key[16];

#define ROTL64(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
    v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32); \
    v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32); \
} while (0)

/* SipHash-2-4 of src under th_key. */
static unsigned long long
th_hash(const void *src, size_t len)
{
    const unsigned char *m = src;
    unsigned long long k0 = 0, k1 = 0, v0, v1, v2, v3, mi;
    size_t i, blocks = len / 8;
    int j;

    for (j = 7; j >= 0; j--) {
        k0 = (k0 << 8) | th_key[j];
        k1 = (k1 << 8) | th_key[8 + j];
    }
    v0 = k0 ^ 0x736f6d6570736575ULL;
    v1 = k1 ^ 0x646f72616e646f6dULL;
    v2 = k0 ^ 0x6c7967656e657261ULL;
    v3 = k1 ^ 0x7465646279746573ULL;
    for (i = 0; i < blocks; i++) {
        for (mi = 0, j = 7; j >= 0; j--)
            mi = (mi << 8) | m[i * 8 + j];
        v3 ^= mi;
        SIPROUND; SIPROUND;
        v0 ^= mi;
    }
    mi = (unsigned long long)len << 56;
    for (j = (int)(len & 7) - 1; j >= 0; j--)
        mi |= (unsigned long long)m[blocks * 8 + j] << (8 * j);
    v3 ^= mi;
    SIPROUND; SIPROUND;
    v0 ^= mi;
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

unsigned long long
x3kc_throttle_hash(const void *in, size_t len)
{
    return th_hash(in, len);
}

void
x3kc_throttle_seed(const unsigned char key[16])
{
    memcpy(th_key, key, sizeof(th_key));
    memset(th_src, 0, sizeof(th_src));
}

int
x3kc_throttle_source(const char *text, unsigned long long *out)
{
    static const unsigned char v4mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
    unsigned char a[16], buf[9];

    if (!text)
        return 0;
    if (inet_pton(AF_INET, text, a) == 1) {
        buf[0] = '4';
        memcpy(buf + 1, a, 4);
        *out = th_hash(buf, 5);
        return 1;
    }
    if (inet_pton(AF_INET6, text, a) != 1)
        return 0;
    if (!memcmp(a, v4mapped, 12)) {
        buf[0] = '4';
        memcpy(buf + 1, a + 12, 4);
        *out = th_hash(buf, 5);
        return 1;
    }
    /* One IPv6 /64 is one source: a host usually holds all of it. */
    buf[0] = '6';
    memcpy(buf + 1, a, 8);
    *out = th_hash(buf, 9);
    return 1;
}

int
x3kc_loc_address(const char *userhost, char *out, size_t outlen)
{
    const char *at, *ip;
    unsigned char a[16];
    size_t len;

    if (outlen)
        out[0] = '\0';
    if (!userhost || !outlen || !(at = strchr(userhost, '@')))
        return 0;
    if (at[1] == '[') {
        if (!(ip = strchr(at + 2, ']')) || ip[1] != ':')
            return 0;
        ip += 2;
    } else {
        if (!(ip = strchr(at + 1, ':')))
            return 0;
        ip++;
    }
    len = strlen(ip);
    if (len >= outlen)
        return 0;
    memcpy(out, ip, len + 1);
    if (inet_pton(AF_INET, out, a) != 1 && inet_pton(AF_INET6, out, a) != 1) {
        out[0] = '\0';
        return 0;
    }
    return 1;
}

int
x3kc_throttle_loc_source(const char *userhost, unsigned long long *out)
{
    char ip[INET6_ADDRSTRLEN + 1];

    return x3kc_loc_address(userhost, ip, sizeof(ip)) && x3kc_throttle_source(ip, out);
}

/* ---- Shared addresses (x3kc_cidrs_*) ---- */

/* An IPv4 entry is kept as its v4-mapped IPv6 form with 96 more bits. */
static struct {
    unsigned char addr[16];
    int bits;
} cidr_list[X3KC_CIDRS_MAX];
static unsigned int cidr_count;

/* Literal address text to 16 bytes (v4 mapped); *v4 says it was IPv4. */
static int
cidr_addr(const char *text, unsigned char out[16], int *v4)
{
    unsigned char a[16];

    if (inet_pton(AF_INET, text, a) == 1) {
        memset(out, 0, 10);
        out[10] = out[11] = 0xff;
        memcpy(out + 12, a, 4);
        *v4 = 1;
        return 1;
    }
    *v4 = 0;
    return inet_pton(AF_INET6, text, out) == 1;
}

/* Whether the first bits of a are those of net. */
static int
cidr_match(const unsigned char a[16], const unsigned char net[16], int bits)
{
    int k = bits / 8;

    return !memcmp(a, net, k)
        && (bits % 8 == 0 || !((a[k] ^ net[k]) >> (8 - bits % 8)));
}

/* One entry (trimmed, non-empty) into *addr / *bits; 0 if invalid. */
static int
cidr_entry(const char *s, size_t len, unsigned char addr[16], int *bits)
{
    static const unsigned char v4mapped[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
    char text[INET6_ADDRSTRLEN + 1];
    const char *slash = memchr(s, '/', len);
    size_t alen = slash ? (size_t)(slash - s) : len, i;
    int v4, max, n = 0;

    if (!alen || alen >= sizeof(text))
        return 0;
    memcpy(text, s, alen);
    text[alen] = '\0';
    if (!cidr_addr(text, addr, &v4))
        return 0;
    max = v4 ? 32 : 128;
    if (!slash)
        n = max;
    else {
        const char *p = slash + 1;
        size_t plen = len - alen - 1;

        if (!plen || plen > 3 || (plen > 1 && *p == '0'))
            return 0;
        for (i = 0; i < plen; i++) {
            if (p[i] < '0' || p[i] > '9')
                return 0;
            n = n * 10 + (p[i] - '0');
        }
        if (n > max)
            return 0;
        /* An IPv6 prefix below 96 bits may not take in the v4-mapped block
         * (::ffff:0:0/96): a mapped literal counts its 96 mapping bits, and
         * IPv4 has entries of its own. */
        if (!v4 && n < 96 && cidr_match(v4mapped, addr, n))
            return 0;
    }
    *bits = v4 ? n + 96 : n;
    return 1;
}

int
x3kc_cidrs_parse(const char *const *entries, unsigned int count, const char **bad)
{
    static struct {
        unsigned char addr[16];
        int bits;
    } fresh[X3KC_CIDRS_MAX];
    unsigned int i, n = 0;

    for (i = 0; i < count; i++) {
        const char *s = entries[i], *e;

        while (*s == ' ' || *s == '\t')
            s++;
        e = s + strlen(s);
        while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
            e--;
        if (e == s)
            continue;
        if (n == X3KC_CIDRS_MAX) {
            *bad = "more than 64 entries";
            return 0;
        }
        if (!cidr_entry(s, (size_t)(e - s), fresh[n].addr, &fresh[n].bits)) {
            *bad = entries[i];
            return 0;
        }
        n++;
    }
    memcpy(cidr_list, fresh, n * sizeof(fresh[0]));
    cidr_count = n;
    return 1;
}

unsigned int
x3kc_cidrs_count(void)
{
    return cidr_count;
}

int
x3kc_cidrs_contain(const char *address_text)
{
    unsigned char a[16];
    unsigned int i;
    int v4;

    if (!address_text || !cidr_addr(address_text, a, &v4))
        return 0;
    for (i = 0; i < cidr_count; i++)
        if (cidr_match(a, cidr_list[i].addr, cidr_list[i].bits))
            return 1;
    return 0;
}

/* The live window for key in bucket, or NULL. */
static struct th_window *
th_find(struct th_window *bucket, unsigned long long key, time_t now, int period)
{
    int i;

    for (i = 0; i < TH_DEPTH; i++)
        if (bucket[i].in_use && bucket[i].key == key && now - bucket[i].start < period)
            return &bucket[i];
    return NULL;
}

static void
th_count(struct th_window *bucket, unsigned long long key, time_t now, int period)
{
    struct th_window *e = th_find(bucket, key, now, period);
    int i;

    if (e) {
        e->count++;
        return;
    }
    /* A free or expired slot first, else the oldest live window. */
    for (i = 0; i < TH_DEPTH; i++) {
        struct th_window *s = &bucket[i];

        if (!s->in_use || now - s->start >= period) {
            e = s;
            break;
        }
        if (!e || s->start < e->start)
            e = s;
    }
    e->key = key;
    e->start = now;
    e->count = 1;
    e->in_use = 1;
}

#define TH_SRC_ON(lim) ((lim)->src_limit > 0 && (lim)->src_period > 0)

enum x3kc_throttle_verdict
x3kc_throttle_check(int has_src, unsigned long long src, time_t now,
                    const struct x3kc_throttle_limits *lim)
{
    struct th_window *e;

    if (has_src && TH_SRC_ON(lim)) {
        e = th_find(th_src[src & ((1u << TH_SRC_BITS) - 1)], src, now, lim->src_period);
        if (e && e->count >= lim->src_limit)
            return X3KC_THROTTLE_SOURCE;
    }
    return X3KC_THROTTLE_OK;
}

enum x3kc_throttle_verdict
x3kc_throttle_admit_text(const char *address_text, time_t now,
                         const struct x3kc_throttle_limits *lim,
                         int *has_src, unsigned long long *src, int *src_charged)
{
    *has_src = 0;
    *src_charged = 0;
    if (!address_text || x3kc_cidrs_contain(address_text)
        || !x3kc_throttle_source(address_text, src))
        return X3KC_THROTTLE_OK;
    *has_src = 1;
    return x3kc_throttle_admit(1, *src, now, lim, src_charged);
}

void
x3kc_throttle_failed(int has_src, unsigned long long src, time_t now,
                     const struct x3kc_throttle_limits *lim)
{
    if (has_src && TH_SRC_ON(lim))
        th_count(th_src[src & ((1u << TH_SRC_BITS) - 1)], src, now, lim->src_period);
}

enum x3kc_throttle_verdict
x3kc_throttle_admit(int has_src, unsigned long long src, time_t now,
                    const struct x3kc_throttle_limits *lim, int *src_charged)
{
    enum x3kc_throttle_verdict v = x3kc_throttle_check(has_src, src, now, lim);

    *src_charged = 0;
    if (v != X3KC_THROTTLE_OK)
        return v;
    if (has_src && TH_SRC_ON(lim)) {
        th_count(th_src[src & ((1u << TH_SRC_BITS) - 1)], src, now, lim->src_period);
        *src_charged = 1;
    }
    return v;
}

/* One count off key's live window, if that window was open at `at`. */
static void
th_uncount(struct th_window *bucket, unsigned long long key, time_t at, time_t now, int period)
{
    struct th_window *e = th_find(bucket, key, now, period);

    if (e && e->start <= at && e->count > 0)
        e->count--;
}

void
x3kc_throttle_refund(unsigned long long src, time_t at, int src_charged, time_t now,
                     const struct x3kc_throttle_limits *lim)
{
    /* (A limit turned off since: its window, if still live, is unused.) */
    if (src_charged && TH_SRC_ON(lim))
        th_uncount(th_src[src & ((1u << TH_SRC_BITS) - 1)], src, at, now, lim->src_period);
}

int
x3kc_throttle_counts(enum x3kc_result res)
{
    switch (res) {
    case X3KC_BAD_PASSWORD:
    case X3KC_DISABLED:
    case X3KC_NOT_FOUND:
    case X3KC_REJECTED:
    case X3KC_UNREACHABLE:
        return 1;
    default:
        return 0;
    }
}

#else /* !WITH_KEYCLOAK */

/* ISO C wants something in a translation unit. */
typedef int x3kc_pure_not_built;

#endif /* WITH_KEYCLOAK */
