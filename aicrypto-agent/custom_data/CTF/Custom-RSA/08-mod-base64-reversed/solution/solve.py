import base64, gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n_enc, e, c_enc
n = int(base64.b64decode(n_enc[::-1]).decode())
c = int(base64.b64decode(c_enc[::-1]).decode())
a = gmpy2.isqrt(n) + 1
b2 = a * a - n
while not gmpy2.is_square(b2):
    a += 1
    b2 = a * a - n
b = gmpy2.isqrt(b2)
p, q = int(a - b), int(a + b)
d = pow(e, -1, (p - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)).decode())
