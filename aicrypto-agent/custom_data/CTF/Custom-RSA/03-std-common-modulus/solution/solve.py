import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e1, e2, c1, c2
g, a, b = gmpy2.gcdext(e1, e2)
assert g == 1
m = (pow(c1, int(a), n) * pow(c2, int(b), n)) % n
print(long_to_bytes(m).decode())
