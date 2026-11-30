
import sys
from pathlib import Path
from math import gcd

from Crypto.Util.number import long_to_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "public"))
from helper import n, e, c1, c2, delta


def trim(poly):
    """Remove zero leading coefficients."""
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return poly


def poly_remainder(a, b, modulus):
    """Calculate a(x) mod b(x) over Z/nZ."""
    a = trim(a[:])
    b = trim(b[:])

    if b == [0]:
        raise ZeroDivisionError("Polynomial division by zero")

    leading_inverse = pow(b[-1], -1, modulus)

    while len(a) >= len(b) and a != [0]:
        shift = len(a) - len(b)
        factor = (a[-1] * leading_inverse) % modulus

        for i in range(len(b)):
            index = i + shift
            a[index] = (a[index] - factor * b[i]) % modulus

        trim(a)

    return a


def poly_gcd(a, b, modulus):
    """Euclidean polynomial GCD over Z/nZ."""
    while b != [0]:
        a, b = b, poly_remainder(a, b, modulus)

    if a == [0]:
        return a

    # Normalize the result to make it monic.
    inverse = pow(a[-1], -1, modulus)
    return [(coefficient * inverse) % modulus for coefficient in a]


# Construct:
# f1(x) = x^3 - c1
# f2(x) = (x + delta)^3 - c2
f1 = [(-c1) % n, 0, 0, 1]
f2 = [
    (delta**3 - c2) % n,
    (3 * delta**2) % n,
    (3 * delta) % n,
    1
]

if gcd(3 * delta, n) != 1:
    raise ValueError("Polynomial leading coefficient is not invertible")

g = poly_gcd(f1, f2, n)

if len(g) != 2:
    raise ValueError(f"Expected a linear polynomial, got degree {len(g) - 1}")

# The monic GCD is x - m.
m = (-g[0]) % n

if pow(m, e, n) != c1:
    raise ValueError("Recovered message does not match c1")

if pow(m + delta, e, n) != c2:
    raise ValueError("Recovered message does not match c2")

print(long_to_bytes(m).decode())

