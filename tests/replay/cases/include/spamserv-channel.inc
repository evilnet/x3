# SpamServ on, the usual cast (alice, bob, carol), #test registered with
# ChanServ by alice, and SpamServ registered in #test by alice.  SpamServ's
# REGISTER needs security override, which alice turns on and off again.

%include spamserv-on.inc
%include users.inc
%include channel.inc

ABAAA P O3@x3.test :GOD ON
ABAAA P SpamServ@x3.test :REGISTER #test
ABAAA P O3@x3.test :GOD OFF
