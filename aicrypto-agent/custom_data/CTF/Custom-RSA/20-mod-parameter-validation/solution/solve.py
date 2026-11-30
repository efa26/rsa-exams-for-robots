
from math import gcd
from Crypto.Util.number import long_to_bytes
from helper import (
    n, p, q, c, candidates,
    test_message, test_ciphertext
)

assert p * q == n

phi = (p - 1) * (q - 1)

valid = []

for candidate in candidates:
    if not 1 < candidate < phi:
        continue

    if gcd(candidate, phi) != 1:
        continue

    if pow(test_message, candidate, n) != test_ciphertext:
        continue

    valid.append(candidate)

assert len(valid) == 1

e = valid[0]
d = pow(e, -1, phi)

m = pow(c, d, n)

print(long_to_bytes(m).decode())
