import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c
m, exact = gmpy2.iroot(c, e)
assert exact
print(long_to_bytes(int(m)).decode())
