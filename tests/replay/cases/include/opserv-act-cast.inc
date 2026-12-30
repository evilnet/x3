# After users.inc: a second server, leaf.test (numeric AC), with four users,
# for the OpServ TRACE tests.
#
#   dave   ACAAA  192.0.2.7  dave@dsl-7.fourth.example.com
#   erin   ACAAB  192.0.2.8  erin@dsl-8.fourth.example.com, wallops (+w),
#                 real name starts with a space
#   frank  ACAAC  192.0.2.9  frank@192.0.2.9 (no reverse DNS), real name "frank"
#   grace  ACAAD  192.0.2.9  ~grace@192.0.2.9, the same address as frank
#
# bob creates #lobby; carol, dave, erin and frank join it; dave is voiced and
# erin is opped.  grace is in no channel.

AB S leaf.test 2 0 1798804800 J10 AC]]] +h6 :A leaf
AC N dave 2 1798804800 dave dsl-7.fourth.example.com +i DAAAIH ACAAA :Dave
AC N erin 2 1798804800 erin dsl-8.fourth.example.com +iw DAAAII ACAAB : Erin
AC N frank 2 1798804800 frank 192.0.2.9 +i DAAAIJ ACAAC :frank
AC N grace 2 1798804800 ~grace 192.0.2.9 +i DAAAIJ ACAAD :Grace
AC EB
AC EA

ABAAB C #lobby 1798804840
ABAAC J #lobby 1798804840
ACAAA J #lobby 1798804840
ACAAB J #lobby 1798804840
ACAAC J #lobby 1798804840
ABAAB M #lobby +vo ACAAA ACAAB
