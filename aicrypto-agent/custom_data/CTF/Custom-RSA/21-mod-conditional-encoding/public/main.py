
from Crypto.Util.number import getPrime, bytes_to_long
from hashlib import sha256
from math import gcd

FLAG = b"REDACTED"

e = 65537

while True:
    p = getPrime(512)
    q = getPrime(512)
    r = getPrime(512)

    if len({p, q, r}) != 3:
        continue

    if gcd(e, (p - 1) * (q - 1)) != 1:
        continue

    if gcd(e, (p - 1) * (r - 1)) != 1:
        continue

    break

n = p * q
n2 = p * r

def encode(value, i):
    if i % 3 == 0:
        return value ^ 0x5A
    elif i % 3 == 1:
        return (value + 37) % 256
    else:
        return (value * 3) % 256

transformed = bytes(
    encode(value, i)
    for i, value in enumerate(FLAG)
)

m = bytes_to_long(transformed)
c = pow(m, e, n)

print("n =", n)
print("n2 =", n2)
print("e =", e)
print("c =", c)
print("length =", len(FLAG))
print("checksum =", repr(sha256(FLAG).hexdigest()))
