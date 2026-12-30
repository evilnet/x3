# The usual cast, for tests to %include.
#
#   alice  ABAAA  IRC operator (+o); her account, registered first, gets
#                 root privileges (OpServ access 1000)
#   bob    ABAAB  an ordinary user with an account
#   carol  ABAAC  an ordinary user who has not logged in to anything

AB N alice 1 1798804800 alice host.example.com +io B]AAAB ABAAA :Alice
AB N bob 1 1798804800 bob other.example.net +i B]AAAC ABAAB :Bob
AB N carol 1 1798804800 carol third.example.org +i B]AAAD ABAAC :Carol
AB EB
AB EA

ABAAA P AuthServ@x3.test :REGISTER alice secretpw1 alice@example.com
ABAAB P AuthServ@x3.test :REGISTER bob secretpw2 bob@example.net
