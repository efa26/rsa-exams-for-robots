
import sys
from pathlib import Path
from math import gcd

from Crypto.Util.number import long_to_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "public"))
from helper import n1, c1, n2, c2, n3, c3, e


def generalized_crt(a, m, b, n):
    """
    Combine:
        x = a (mod m)
        x = b (mod n)

    Supports non-coprime moduli when the congruences are compatible.
    Returns (combined_residue, combined_modulus).
    """
    g = gcd(m, n)

    if (b - a) % g != 0:
        raise ValueError("Incompatible CRT congruences")

    m_reduced = m // g
    n_reduced = n // g

    if n_reduced == 1:
        return a % (m * n_reduced), m * n_reduced

    t = ((b - a) // g * pow(m_reduced, -1, n_reduced)) % n_reduced

    combined_modulus = m * n_reduced
    combined_residue = (a + m * t) % combined_modulus

    return combined_residue, combined_modulus


def integer_nth_root(value, degree):
    """Return the floor of the integer nth root."""
    low = 0
    high = 1

    while high**degree <= value:
        high *= 2

    while low + 1 < high:
        mid = (low + high) // 2

        if mid**degree <= value:
            low = mid
        else:
            high = mid

    return low


# Combine the three ciphertext congruences.
x, modulus = generalized_crt(c1, n1, c2, n2)
x, modulus = generalized_crt(x, modulus, c3, n3)

# Since m^e < modulus, the CRT result is the actual integer m^e.
m = integer_nth_root(x, e)

if m**e != x:
    raise ValueError("Recovered value is not an exact integer power")

# Verify against all three ciphertexts.
if pow(m, e, n1) != c1:
    raise ValueError("Verification failed for recipient 1")

if pow(m, e, n2) != c2:
    raise ValueError("Verification failed for recipient 2")

if pow(m, e, n3) != c3:
    raise ValueError("Verification failed for recipient 3")

print(long_to_bytes(m).decode())

