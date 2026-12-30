# After users.inc: alice (root) binds the MemoServ module's commands to the
# MemoServ service.  On a new database MemoServ has no commands at all and
# answers "unknown command" to everything until an oper does this.

ABAAA P O3@x3.test :BIND MemoServ * *MemoServ.*
