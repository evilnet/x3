/* nsident-test.c - pins the rules in nsident.c.  Run by make check. */
#include "nsident.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "%s:%d: FAILED: %s\n", __FILE__, __LINE__, #cond); \
    failures++; } } while (0)

static void
test_encode(void)
{
    static const unsigned char guid[16] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    const char *uuid = "1852a07c-86ec-1041-90a8-9f4a816ee41e";
    char *s;

    s = nsident_encode_value((const unsigned char *)uuid, strlen(uuid));
    CHECK(s && !strcmp(s, uuid));
    free(s);
    /* objectGUID: raw bytes, a NUL among them, no terminator. */
    s = nsident_encode_value(guid, sizeof(guid));
    CHECK(s && !strcmp(s, "00112233445566778899aabbccddeeff"));
    free(s);
    /* One unprintable byte makes the whole value hex. */
    s = nsident_encode_value((const unsigned char *)"a b", 3);
    CHECK(s && !strcmp(s, "612062"));
    free(s);
    CHECK(nsident_encode_value((const unsigned char *)"", 0) == NULL);
    CHECK(nsident_encode_value(NULL, 4) == NULL);
}

static void
test_dir_decide(void)
{
    CHECK(nsident_dir_decide(NULL, NULL) == NSIDENT_DIR_UNAVAIL);
    CHECK(nsident_dir_decide(NULL, "u1") == NSIDENT_DIR_ADOPT);
    CHECK(nsident_dir_decide("u1", NULL) == NSIDENT_DIR_UNVERIFIED);
    CHECK(nsident_dir_decide("u1", "u1") == NSIDENT_DIR_OK);
    CHECK(nsident_dir_decide("u1", "u2") == NSIDENT_DIR_MISMATCH);
}

static void
test_adopt_decide(void)
{
    struct nsident_adopt_in in;
    int conf, once;

    for (conf = 0; conf < 2; conf++)
        for (once = 0; once < 2; once++) {
            memset(&in, 0, sizeof(in));
            in.adopt_conf = conf;
            in.adopt_once = once;
            /* No directory entry: the option, or a handle X3 made. */
            CHECK(nsident_adopt_decide(&in)
                  == ((conf || once) ? NSIDENT_ADOPT : NSIDENT_REFUSE_POLICY));
            /* Bound to an entry: only while the name's entry is the handle's,
             * whatever the option says. */
            in.dir_bound = 1;
            in.dir_check = 1;
            CHECK(nsident_adopt_decide(&in) == NSIDENT_ADOPT);
            in.dir_check = 0;
            CHECK(nsident_adopt_decide(&in) == NSIDENT_REFUSE_DIR);
            /* Made for this login: always. */
            in.created_now = 1;
            CHECK(nsident_adopt_decide(&in) == NSIDENT_ADOPT);
        }
}

static void
test_bare_stamp(void)
{
    int dir;

    for (dir = NSIDENT_DIR_OK; dir <= NSIDENT_DIR_MISMATCH; dir++) {
        CHECK(nsident_bare_decide(1, dir) == NSIDENT_BARE_REFUSE_HANDS);
        CHECK(nsident_bare_decide(0, dir)
              == (dir == NSIDENT_DIR_MISMATCH ? NSIDENT_BARE_REFUSE_DIR : NSIDENT_BARE_OK));
    }
}

static void
test_changed_hands(void)
{
    CHECK(!nsident_changed_hands(NULL, 0));
    CHECK(nsident_changed_hands(NULL, 1));  /* a record from before the mark */
    CHECK(nsident_changed_hands("1", 0));
    CHECK(!nsident_changed_hands("0", 1));  /* cleared by staff, stays so */
}

static void
test_next_registered(void)
{
    CHECK(nsident_next_registered(2000, 1000) == 2000);
    CHECK(nsident_next_registered(1000, 1000) == 1001); /* same second */
    CHECK(nsident_next_registered(1000, 1500) == 1501); /* clock behind */
}

int
main(void)
{
    test_encode();
    test_dir_decide();
    test_adopt_decide();
    test_bare_stamp();
    test_changed_hands();
    test_next_registered();
    if (failures) {
        fprintf(stderr, "nsident-test: %d failure(s)\n", failures);
        return 1;
    }
    printf("nsident-test: all passed\n");
    return 0;
}
