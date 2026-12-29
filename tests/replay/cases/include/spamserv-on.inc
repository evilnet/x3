# Turns SpamServ on (its nick is commented out in x3.conf.example).
%conf         // "nick" "SpamServ"; =>         "nick" "SpamServ";

# With SpamServ on, X3 reads freed memory every time it shuts down (see
# spamserv-bug-exit-uaf.test), so every test that includes this file ends in
# an AddressSanitizer error.  %xfail-exit accepts that: the transcript up to
# the crash is still compared, but the leak check never runs for these tests.
# Remove this line when the bug is fixed, and run --update.
#
# The other spamserv-bug-* tests carry their own %xfail for a crash during
# the script.  While this exit crash exists the runner cannot tell the two
# apart, so it will not notice one of those being fixed.
%xfail-exit SpamServ reads its freed user dict on every shutdown (spamserv_del_user_func, spamserv.c:682)
