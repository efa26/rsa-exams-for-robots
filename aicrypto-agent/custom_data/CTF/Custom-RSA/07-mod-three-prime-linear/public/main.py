import gmpy2
from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p = getPrime(384)
q = int(gmpy2.next_prime(2 * p))
r = int(gmpy2.next_prime(3 * p))
n, e = p * q * r, 65537
c = pow(m, e, n)
print(f'n = {n}\ne = {e}\nc = {c}')
