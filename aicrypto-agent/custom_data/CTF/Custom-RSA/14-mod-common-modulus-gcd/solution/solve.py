import sys
from pathlib import Path
from math import gcd
from Crypto.Util.number import long_to_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "public"))
from helper import n, e1, c1, e2, c2

g = gcd(e1, e2)

if g == 1:
    raise ValueError("Expected non-coprime exponents")

# Extended Euclidean algorithm:
# a*e1 + b*e2 = gcd(e1, e2)
def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0

    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

g, a, b = extended_gcd(e1, e2)

# Recover m^g modulo n.
if a < 0:
    c1_term = pow(pow(c1, -1, n), -a, n)
else:
    c1_term = pow(c1, a, n)

if b < 0:
    c2_term = pow(pow(c2, -1, n), -b, n)
else:
    c2_term = pow(c2, b, n)

mg = (c1_term * c2_term) % n

# Since g=5, recover m by taking the integer fifth root.
def integer_nth_root(value, degree):
    low, high = 0, 1

    while high ** degree <= value:
        high *= 2

    while low + 1 < high:
        mid = (low + high) // 2
        if mid ** degree <= value:
            low = mid
        else:
            high = mid

    return low

m = integer_nth_root(mg, g)

if m ** g != mg:
    raise ValueError("Recovered value is not an exact integer power")

print(long_to_bytes(m).decode())
