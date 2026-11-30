
from Crypto.Util.number import getPrime, bytes_to_long
from hashlib import sha256
from math import gcd

FLAG = b"REDACTED"

e = 65537

while True:
    p = getPrime(512)
    q = getPrime(512)

    if p != q and gcd(e, (p - 1) * (q - 1)) == 1:
        break

n = p * q
hint = p**2 + q**2

transformed = bytes(
    (value + 7 * i + 11) % 256
    for i, value in enumerate(FLAG)
)

transformed = transformed[::-1]

m = bytes_to_long(transformed)
c = pow(m, e, n)

checksum = sha256(FLAG).hexdigest()

print("n =", n)
print("e =", e)
print("hint =", hint)
print("c =", c)
print("length =", len(FLAG))
print("checksum =", repr(checksum))
