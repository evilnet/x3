# The cast for the chanserv-access-* tests: users.inc and channel.inc, plus
#
#   dave   ABAAD  account dave
#   erin   ABAAE  account erin
#   frank  ABAAF  account frank
#   gina   ABAAG  account gina
#   hank   ABAAH  not logged in, host bad.example.org
#
# After this alice owns #test and nobody else has access.  Everyone but hank
# is in #test; alice has ops there (she created the channel).

%include users.inc
%include channel.inc

AB N dave 1 1798804800 dave fourth.example.com +i B]AAAE ABAAD :Dave
AB N erin 1 1798804800 erin fifth.example.net +i B]AAAF ABAAE :Erin
AB N frank 1 1798804800 frank sixth.example.org +i B]AAAG ABAAF :Frank
AB N gina 1 1798804800 gina seventh.example.com +i B]AAAH ABAAG :Gina
AB N hank 1 1798804800 hank bad.example.org +i B]AAAI ABAAH :Hank

ABAAD P AuthServ@x3.test :REGISTER dave secretpw4 dave@example.com
ABAAE P AuthServ@x3.test :REGISTER erin secretpw5 erin@example.net
ABAAF P AuthServ@x3.test :REGISTER frank secretpw6 frank@example.org
ABAAG P AuthServ@x3.test :REGISTER gina secretpw7 gina@example.com

ABAAD J #test 1798804830
ABAAE J #test 1798804830
ABAAF J #test 1798804830
ABAAG J #test 1798804830
