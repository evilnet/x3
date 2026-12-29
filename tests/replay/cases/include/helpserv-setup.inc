# The cast and the bot for the HelpServ tests (use instead of users.inc).
#
#   alice  ABAAA  IRC operator (+o) with the root account; runs the
#                 HELPSERV command through OpServ (O3)
#   bob    ABAAB  account bob, owner of the bot
#   carol  ABAAC  not logged in; asks for help
#   dave   ABAAD  account dave; added as a helper by the tests
#   erin   ABAAE  account erin; asks for help
#   frank  ABAAF  account frank; added as a trial or manager by the tests
#
# The HelpServ module registers one command, "helpserv", and binds it to no
# service.  alice binds it to OpServ and registers the bot HelpBot for #helpdesk
# with bob as owner.  bob, dave, frank, carol and erin are in #helpdesk.

AB N alice 1 1798804800 alice host.example.com +io B]AAAB ABAAA :Alice
AB N bob 1 1798804800 bob other.example.net +i B]AAAC ABAAB :Bob
AB N carol 1 1798804800 carol third.example.org +i B]AAAD ABAAC :Carol
AB N dave 1 1798804800 dave fourth.example.com +i B]AAAE ABAAD :Dave
AB N erin 1 1798804800 erin fifth.example.net +i B]AAAF ABAAE :Erin
AB N frank 1 1798804800 frank sixth.example.org +i B]AAAG ABAAF :Frank
AB EB
AB EA

ABAAA P AuthServ@x3.test :REGISTER alice secretpw1 alice@example.com
ABAAB P AuthServ@x3.test :REGISTER bob secretpw2 bob@example.net
ABAAD P AuthServ@x3.test :REGISTER dave secretpw4 dave@example.com
ABAAE P AuthServ@x3.test :REGISTER erin secretpw5 erin@example.net
ABAAF P AuthServ@x3.test :REGISTER frank secretpw6 frank@example.org

ABAAB C #helpdesk 1798804830
ABAAD J #helpdesk 1798804830
ABAAF J #helpdesk 1798804830
ABAAC J #helpdesk 1798804830
ABAAE J #helpdesk 1798804830

ABAAA P O3@x3.test :BIND O3 helpserv *helpserv.helpserv
ABAAA P O3@x3.test :HELPSERV REGISTER HelpBot #helpdesk *bob
