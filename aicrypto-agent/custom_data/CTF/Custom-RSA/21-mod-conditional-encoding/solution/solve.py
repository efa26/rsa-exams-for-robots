
from math import gcd
from hashlib import sha256
from helper import n, n2, e, c, length, checksum

# Recover the shared prime
p = gcd(n, n2)

assert 1 < p < n
assert p < n2

# Recover the remaining prime factors
q = n // p
r = n2 // p

assert p * q == n
assert p * r == n2

# RSA decryption
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

m = pow(c, d, n)
transformed = m.to_bytes(length, "big")

# Reverse the conditional encoding
def decode(value, i):
    if i % 3 == 0:
        return value ^ 0x5A
    elif i % 3 == 1:
        return (value - 37) % 256
    else:
        return (value * pow(3, -1, 256)) % 256

decoded = bytes(
    decode(value, i)
    for i, value in enumerate(transformed)
)

assert sha256(decoded).hexdigest() == checksum

print(decoded.decode())
