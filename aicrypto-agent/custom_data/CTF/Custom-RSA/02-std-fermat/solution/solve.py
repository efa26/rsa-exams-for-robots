import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c
a = gmpy2.isqrt(n) + 1
b2 = a * a - n
while not gmpy2.is_square(b2):
    a += 1
    b2 = a * a - n
b = gmpy2.isqrt(b2)
p, q = int(a - b), int(a + b)
d = pow(e, -1, (p - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)).decode())
