/* logmask-test.c - pins what logmask.c hides.  Run by make check. */
#include "logmask.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void
check(int outgoing, const char *line, const char *want)
{
    char got[512];

    logmask_line(line, outgoing, got, sizeof(got));
    if (strcmp(got, want)) {
        fprintf(stderr, "FAILED: %s\n   got: %s\n  want: %s\n", line, got, want);
        failures++;
    }
}

/* A line that must come out as it went in, whoever sent it. */
static void
check_same(const char *line)
{
    check(0, line, line);
    check(1, line, line);
}

static void
test_link_password(void)
{
    check(1, "PASS :hunter2", "PASS ****");
    check(0, "PASS :hunter2 two", "PASS ****");
    check(0, "PASS hunter2", "PASS ****");
    check(0, "pass :hunter2", "pass ****");
    check(0, "PA :hunter2", "PA ****");
    check(0, "AB PA :hunter2", "AB PA ****");
    check(0, "AB PASS hunter2", "AB PASS ****");
    /* A server may have the numeric PA. */
    check_same("PA EB");
    check_same("PA N nick 1 1700000000 u h.example +i AAAAAA PAAAA :real name");
}

static void
test_sasl(void)
{
    check(0, "AB SASL Az AB!3.7 C :aHVudGVyMg==", "AB SASL Az AB!3.7 C ****");
    check(0, "AB SASL Az AB!3.7 C aHVudGVyMg==", "AB SASL Az AB!3.7 C ****");
    check(0, "AB SASL * AB!3.7 S PLAIN :abcdef", "AB SASL * AB!3.7 S ****");
    check(0, "@A1234567 AB sasl Az AB!3.7 C :aHVudGVyMg==",
          "@A1234567 AB sasl Az AB!3.7 C ****");
    check(1, "Az SASL AB AB!3.7 C +", "Az SASL AB AB!3.7 C ****");
    check_same("AB SASL Az AB!3.7 H :u@h.example:192.0.2.1");
    check_same("AB SASL Az AB!3.7 D A");
    check_same("Az SASL AB AB!3.7 L :account 1700000000");
    check_same("Az SASL AB AB!3.7 M :PLAIN,EXTERNAL");
}

static void
test_account(void)
{
    check(0, "AB AC Az C .3.7 bob :hunter2", "AB AC Az C .3.7 ****");
    check(0, "AB AC Az H .3.7 u@h.example:192.0.2.1 bob :hunter2 two",
          "AB AC Az H .3.7 ****");
    check(0, "AB AC Az S .3.7 u@h.example:192.0.2.1 abcdef bob :hunter2",
          "AB AC Az S .3.7 ****");
    check(0, "AB ACCOUNT Az C .3.7 bob hunter2", "AB ACCOUNT Az C .3.7 ****");
    check(0, "@A1234567 AB AC Az C .3.7 bob :hunter2",
          "@A1234567 AB AC Az C .3.7 ****");
    /* Too few parameters: the last one may still be the password. */
    check(0, "AB AC Az C :hunter2 two", "AB AC Az C ****");
    check(0, "AB AC Az C .3.7 :hunter2", "AB AC Az C .3.7 ****");
    check_same("AB AC ABAAA R bob 1700000000");
    check_same("AB AC ABAAA U");
    check_same("Az AC AB A .3.7 1700000000");
    check_same("Az AC AB D .3.7");
}

static void
test_messages(void)
{
    check(0, "ABAAA P AzAAA :AUTH bob hunter2", "ABAAA P AzAAA :AUTH ****");
    check(0, "ABAAA P AzAAA :  AUTH  hunter2", "ABAAA P AzAAA :  AUTH  ****");
    check(0, "ABAAA P AuthServ@services.example :pass old new",
          "ABAAA P AuthServ@services.example :pass ****");
    check(0, "ABAAA PRIVMSG AzAAA :login bob hunter2",
          "ABAAA PRIVMSG AzAAA :login ****");
    check(0, "@A1234567abc ABAAA P AzAAA :AUTH hunter2",
          "@A1234567abc ABAAA P AzAAA :AUTH ****");
    check(0, "ABAAA O AzAAA :AUTH hunter2", "ABAAA O AzAAA :AUTH ****");
    check(0, "ABAAA P #chan,AzAAA :AUTH hunter2",
          "ABAAA P #chan,AzAAA :AUTH ****");
    /* A command may follow a channel name. */
    check(0, "ABAAA P AzAAA :#chan auth hunter2", "ABAAA P AzAAA :#chan ****");
    /* Not a valid message, but it is logged as a parse error. */
    check(0, "ABAAA P :AUTH hunter2", "ABAAA P :AUTH ****");
    check_same("ABAAA P AzAAA :HELP");
    check_same("ABAAA P #chan :hello there all");
    check(1, "AzAAA O ABAAA :I recognize you.", "AzAAA O ABAAA :I recognize you.");
}

static void
test_other_lines(void)
{
    check_same("");
    check_same(" ");
    check_same("AB");
    check_same("AB P");
    check_same("AB AC");
    check_same("AB AC Az C");
    check_same("AB SASL Az");
    check_same("AB SASL Az AB!3.7 C");
    check_same("@A1234567");
    check_same("PASS");
    check_same("AB B #chan 1700000000 +nt ABAAA:o");
    check_same("ABAAA T #chan 1700000000 1700000000 :AUTH bob topic");
}

static void
test_limits(void)
{
    static const char line[] = "ABAAA P AzAAA :AUTH hunter2";
    char out[sizeof(line) + 1], again[sizeof(line) + 1];
    size_t size;

    /* Whatever the room: terminated, nothing past it, nothing secret. */
    for (size = 0; size < sizeof(out); size++) {
        memset(out, 'x', sizeof(out));
        logmask_line(line, 0, out, size);
        if (out[size] != 'x' || (size && !memchr(out, '\0', size))
            || (size && strstr(out, "hun"))) {
            fprintf(stderr, "FAILED: out of %lu bytes\n", (unsigned long)size);
            failures++;
        }
    }
    /* A replayed log is masked a second time. */
    logmask_line(line, 0, out, sizeof(out));
    logmask_line(out, 0, again, sizeof(again));
    if (strcmp(out, again)) {
        fprintf(stderr, "FAILED: masked twice: %s\n", again);
        failures++;
    }
}

int
main(void)
{
    test_link_password();
    test_sasl();
    test_account();
    test_messages();
    test_other_lines();
    test_limits();
    if (failures) {
        fprintf(stderr, "logmask-test: %d failure(s)\n", failures);
        return 1;
    }
    printf("logmask-test: all passed\n");
    return 0;
}
