
from Crypto.Util.number import getPrime, bytes_to_long
from math import gcd, lcm

flag = b"CS4379H{mod_broadcast_twist}"

e = 3
m = bytes_to_long(flag)

while True:
    # First two recipients share prime p.
    p = getPrime(512)
    q1 = getPrime(512)
    q2 = getPrime(512)

    # Third recipient has an independent modulus.
    r = getPrime(512)
    s = getPrime(512)

    primes = [p, q1, q2, r, s]

    if len(set(primes)) != len(primes):
        continue

    n1 = p * q1
    n2 = p * q2
    n3 = r * s

    phi1 = (p - 1) * (q1 - 1)
    phi2 = (p - 1) * (q2 - 1)
    phi3 = (r - 1) * (s - 1)

    if any(gcd(e, phi) != 1 for phi in [phi1, phi2, phi3]):
        continue

    combined_modulus = lcm(n1, n2, n3)

    if m**e >= combined_modulus:
        continue

    break

c1 = pow(m, e, n1)
c2 = pow(m, e, n2)
c3 = pow(m, e, n3)

print(f"n1 = {n1}")
print(f"c1 = {c1}")
print(f"n2 = {n2}")
print(f"c2 = {c2}")
print(f"n3 = {n3}")
print(f"c3 = {c3}")
print(f"e = {e}")

