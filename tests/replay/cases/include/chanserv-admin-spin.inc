# For the chanserv-admin-spin-* tests, after users.inc and channel.inc.  Each
# of those tests reduces the "wheel" list of the configuration to a single
# outcome, so that SPIN, which picks from that list with rand(), can only
# land on that one.
#
# bob is put in a second channel, registered by alice, because several
# outcomes act on every channel the spinner is in.

ABAAA C #second 1798804900
ABAAA P X3@x3.test :REGISTER #second
ABAAB J #second 1798804900
