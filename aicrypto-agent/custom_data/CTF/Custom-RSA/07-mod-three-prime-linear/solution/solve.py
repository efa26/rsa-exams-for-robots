import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c
p_est = int(gmpy2.iroot(n // 6, 3)[0])
p = None
for cand in range(p_est - 2000, p_est + 2000):
    if n % cand == 0:
        p = cand
        break
q = int(gmpy2.next_prime(2 * p))
r = int(gmpy2.next_prime(3 * p))
phi = (p - 1) * (q - 1) * (r - 1)
d = pow(e, -1, phi)
print(long_to_bytes(pow(c, d, n)).decode())
