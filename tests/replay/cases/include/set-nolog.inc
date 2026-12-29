# Works around the bug recorded in chanserv-set-bug-set-audit-uaf.test: a
# SET that succeeds makes X3 read a dead stack buffer when it writes the
# audit log line.  This has OpServ turn the audit log off for ChanServ's SET,
# so the tests that include it can use SET.  When that bug is fixed, delete
# this file and its %include lines; the transcripts then gain the SET audit
# lines.  Needs users.inc first (alice sends it).

ABAAA P O3@x3.test :MODCMD X3.SET FLAGS +nolog
