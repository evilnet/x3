# After users.inc: alice creates #test and registers it with ChanServ (whose
# nick is X3), and bob and carol join it.  bob and carol have no access.

ABAAA C #test 1798804830
ABAAA P X3@x3.test :REGISTER #test
ABAAB J #test 1798804830
ABAAC J #test 1798804830
