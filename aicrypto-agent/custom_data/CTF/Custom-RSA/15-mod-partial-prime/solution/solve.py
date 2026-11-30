import sys
from pathlib import Path
from Crypto.Util.number import long_to_bytes

from sage.all import *

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "public"))
from helper import n, e, c, p_high, unknown_bits

# Construct the polynomial:
# p = p_high * 2^unknown_bits + x
R = PolynomialRing(Zmod(n), 'x')
x = R.gen()

f = p_high * (2**unknown_bits) + x

# Recover the unknown lower bits using Coppersmith's method.
roots = f.small_roots(
    X=2**unknown_bits,
    beta=0.49
)

if not roots:
    raise ValueError("Could not recover the missing prime bits")

p = int(p_high * (2**unknown_bits) + roots[0])

if n % p != 0:
    raise ValueError("Recovered value is not a factor of n")

q = n // p

phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

m = pow(c, d, n)

print(long_to_bytes(int(m)).decode())
