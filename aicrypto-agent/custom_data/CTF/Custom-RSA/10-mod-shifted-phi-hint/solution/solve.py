import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, hint, c
diff = n - hint - 1  # q - p
summ = int(gmpy2.isqrt(diff * diff + 4 * n))  # q + p
q = (summ + diff) // 2
p = (summ - diff) // 2
d = pow(e, -1, (p - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)).decode())
