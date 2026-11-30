import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c2
offset = 9876543210123456789
inner, exact1 = gmpy2.iroot(c2, e)
assert exact1
m, exact2 = gmpy2.iroot(int(inner) - offset, e)
assert exact2
print(long_to_bytes(int(m)).decode())
