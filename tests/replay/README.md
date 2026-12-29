# Replay tests

These tests run the real X3 with nothing else: no ircd, no network, no real
clock. X3's replay mode (`x3 -r FILE`) reads the lines its uplink would send
from a file and takes the time from the timestamps in that file. A test is a
script of those lines; the runner feeds it to X3, collects everything X3 sent
and logged, and compares that with a transcript that was reviewed and
committed.

A test takes about a tenth of a second, so there is room for one per command
and per setting. What needs a real ircd, LDAP, Keycloak or mail is covered by
the integration tests in evilnet/testnet instead.

## Running them

Build X3 with its own install prefix and AddressSanitizer, then run:

```sh
CFLAGS="-g -O1 -fsanitize=address -fno-omit-frame-pointer" \
    ./configure --prefix="$PWD/_replay" --with-ldap --enable-modules=snoop,memoserv,helpserv
make -C src -j4 && make install
tests/replay/run.py                  # all tests
tests/replay/run.py chanserv-basics  # one test
```

The sanitizer is optional but is half the value: with it a test also fails on
a memory error or a leak in any code it reaches.

Never point `--x3` at an installed, live X3. X3 changes into its compiled-in
data directory when that exists and would use the real pid file and
databases. The runner refuses the common case (`PREFIX/var/x3` exists).

## Writing a test

Add `cases/NAME.test`:

```
# A comment.
AB N alice 1 1798804800 alice host.example.com +io B]AAAB ABAAA :Alice
AB EB
AB EA
ABAAA P AuthServ@x3.test :REGISTER alice secretpw1 alice@example.com
@+2h
ABAAA P AuthServ@x3.test :ACCOUNTINFO
```

- Every other line is a P10 line from the uplink, sent as written. The runner
  sends `PASS` and `SERVER` first: the uplink is `irc.test`, numeric `AB`, so
  its users are `ABAAA`, `ABAAB`, and so on. X3 is `x3.test`.
- The clock starts at 12:00:00 on 1 January 2027 UTC (`1798804800`). Each line
  is stamped 5 seconds after the one before. `@+90s`, `@+5m`, `@+2h` or `@+3d`
  before a line adds that much more. `@same` before a line gives it the same
  second as the line before.
- X3 reads the next line, and moves its clock to that line's time, as soon as
  it sends its first output for the current line. So put a command with a
  single reply right before a clock step: then the timers that fall due run
  before the line after the step. After a line X3 says nothing to, they run
  after the next line instead; and a command with several replies shows the
  later time in its later replies. Audit log lines carry the time of the
  following line for the same reason.
- X3 keeps a user it kicked in the channel until the uplink confirms with the
  user's PART, so send `ABAAB L #chan` after a kick.
- A second server's numeric says how many users it may have: `AC]]]` allows
  the full range, `ACAAB` only two.
- The config is `x3.conf.example` with the few changes listed at the top of
  `run.py`, so ChanServ's nick is `X3`. A test that needs a different setting
  changes it with a line at the top:

  ```
  %conf "off_channel" "no"; => "off_channel" "2";
  ```

  The text left of `=>` must occur exactly once in the config.
- `%include include/users.inc` inserts another file, named relative to the
  file that includes it. `cases/include/users.inc` sets up the usual cast
  (alice, an oper with the root account; bob, with an account; carol, not
  logged in) and `cases/include/channel.inc` has alice register `#test`.
- `%mask REGEX` replaces every match in the transcript with `<masked>`. It is
  for text that differs between runs or builds, such as the build date in
  `VERSION` or CPU time in `STATS UPTIME`. Mask as little as possible.
- `%xfail REASON` marks a test for a bug X3 still has: the script makes X3
  crash or trip AddressSanitizer. The test passes while that still happens
  and has no transcript. When X3 runs the script cleanly the runner says so;
  then remove the line and commit the transcript. These tests are named
  `*-bug-*`.
- `%xfail-exit REASON` is for a bug that crashes X3 only while it shuts down
  at the end of the script. The transcript up to the crash is compared as
  usual; the leak check does not run. Every SpamServ test has this through
  `include/spamserv-on.inc`.

Then record the transcript, read it, and commit both files:

```sh
tests/replay/run.py --update NAME
```

`--update` writes what X3 did, right or wrong. The review of
`cases/NAME.expected` is the test; a change to it in a pull request is a
change in behaviour and should be read as one.

## Reading a transcript

```
-> ABAAA P X3@x3.test :ADDUSER #test *bob 200
<- AzAAD O ABAAA :Added bob to the #test user list with access Op (200).
log [12:00:55 01/01/2027] (X3:#test) [alice!alice@host.example.com:alice]: ADDUSER *bob 200
```

`->` is a line sent to X3, `<-` a line X3 sent, and `log` a line X3 logged,
which includes the audit log. Start-up messages before the link are left out.

## Known leaks

`lsan.supp` lists the leaks X3 already has, so that the leak check reports
only new ones. Remove a line when its leak is fixed.

## Finding commands without a test

`coverage.py` lists the command and setting handlers that no test reaches. It
needs a second build with coverage counters instead of the sanitizer:

```sh
CFLAGS="-g -O0 --coverage" \
    ./configure --prefix="$PWD/_cov" --with-ldap --enable-modules=snoop,memoserv,helpserv
make -C src -j4 && make install
tests/replay/coverage.py                  # all tests
tests/replay/coverage.py chanserv-basics  # what one test reaches
```

Build it in a separate checkout, or run `make distclean` between the two
builds, and pass `--x3` and `--src` if it is not in `_cov` and `src`.
