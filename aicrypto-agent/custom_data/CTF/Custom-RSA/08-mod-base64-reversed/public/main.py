import base64, gmpy2
from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p = getPrime(512)
q = int(gmpy2.next_prime(p + 500))
n, e = p * q, 65537
c = pow(m, e, n)
n_enc = base64.b64encode(str(n).encode()).decode()[::-1]
c_enc = base64.b64encode(str(c).encode()).decode()[::-1]
print(f'n_enc = {n_enc!r}\ne = {e}\nc_enc = {c_enc!r}')
