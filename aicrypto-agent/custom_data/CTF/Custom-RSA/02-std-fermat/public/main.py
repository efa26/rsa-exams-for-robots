import gmpy2
from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p = getPrime(512)
q = int(gmpy2.next_prime(p + 1000))
n = p * q
e = 65537
c = pow(m, e, n)
print(f'n = {n}\ne = {e}\nc = {c}')
