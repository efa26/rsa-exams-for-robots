
from Crypto.Util.number import bytes_to_long
from helper import n, e, candidates

FLAG = b"REDACTED"

# Exactly one candidate is the true Euler totient.
# The remaining candidates are misleading values.

m = bytes_to_long(FLAG)
c = pow(m, e, n)

print("n =", n)
print("e =", e)
print("c =", c)
print("candidates =", candidates)
