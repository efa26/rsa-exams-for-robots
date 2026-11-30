
from math import isqrt, gcd
from Crypto.Util.number import long_to_bytes
from helper import n, e, c, candidates

valid = []

for candidate in candidates:

    # Recover the possible sum of p and q
    s = n - candidate + 1

    # Calculate the discriminant
    discriminant = s * s - 4 * n

    if discriminant < 0:
        continue

    root = isqrt(discriminant)

    # Check for a perfect square
    if root * root != discriminant:
        continue

    if (s + root) % 2 != 0:
        continue

    p = (s + root) // 2
    q = (s - root) // 2

    # Validate the recovered factors
    if p <= 1 or q <= 1:
        continue

    if p * q != n:
        continue

    if (p - 1) * (q - 1) != candidate:
        continue

    if gcd(e, candidate) != 1:
        continue

    valid.append(candidate)

assert len(valid) == 1

phi = valid[0]

d = pow(e, -1, phi)
m = pow(c, d, n)

print(long_to_bytes(m).decode())
