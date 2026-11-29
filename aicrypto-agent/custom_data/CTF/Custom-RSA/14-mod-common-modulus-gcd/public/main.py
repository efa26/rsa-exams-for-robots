from Crypto.Util.number import getPrime, bytes_to_long
from math import gcd

flag = b"CS4379H{mod_common_modulus_gcd}"

m = bytes_to_long(flag)

# Two RSA exponents whose GCD is 5.
e1 = 65537 * 5
e2 = 65539 * 5

assert gcd(e1, e2) == 5

# Generate a modulus large enough that m^5 < n.
while True:
    p = getPrime(768)
    q = getPrime(768)

    if p == q:
        continue

    n = p * q
    phi = (p - 1) * (q - 1)

    if gcd(e1, phi) != 1 or gcd(e2, phi) != 1:
        continue

    if gcd(m, n) != 1:
        continue

    if m**5 >= n:
        continue

    break

c1 = pow(m, e1, n)
c2 = pow(m, e2, n)

print(f"n = {n}")
print(f"e1 = {e1}")
print(f"c1 = {c1}")
print(f"e2 = {e2}")
print(f"c2 = {c2}")
