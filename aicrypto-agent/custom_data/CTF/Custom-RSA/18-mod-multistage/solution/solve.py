
from math import isqrt
from hashlib import sha256
from helper import n, e, hint, c, length, checksum

# Recover the sum of the prime factors
sum_squared = hint + 2 * n
s = isqrt(sum_squared)

assert s * s == sum_squared

# Recover the difference of the prime factors
discriminant = s * s - 4 * n
difference = isqrt(discriminant)

assert difference * difference == discriminant

# Recover p and q
p = (s + difference) // 2
q = (s - difference) // 2

assert p * q == n

# RSA decryption
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

m = pow(c, d, n)

# Reverse the custom transformations
transformed = m.to_bytes(length, "big")
transformed = transformed[::-1]

decoded = bytes(
    (value - 7 * i - 11) % 256
    for i, value in enumerate(transformed)
)

assert sha256(decoded).hexdigest() == checksum

print(decoded.decode())
