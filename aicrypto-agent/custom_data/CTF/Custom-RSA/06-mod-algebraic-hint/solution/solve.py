import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, hint, c
disc = gmpy2.isqrt(hint * hint - 4 * n)
p = int((hint + disc) // 2)
q = int((hint - disc) // 2)
d = pow(e, -1, (p - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)).decode())
