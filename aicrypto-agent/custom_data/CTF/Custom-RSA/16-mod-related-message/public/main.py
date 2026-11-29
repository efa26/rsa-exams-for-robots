
from Crypto.Util.number import getPrime, bytes_to_long
from math import gcd

flag = b"CS4379H{mod_related_message}"

e = 3
delta = 123456789
m = bytes_to_long(flag)

while True:
    p = getPrime(512)
    q = getPrime(512)

    if p == q:
        continue

    n = p * q
    phi = (p - 1) * (q - 1)

    if gcd(e, phi) != 1:
        continue

    if m + delta >= n:
        continue

    break

c1 = pow(m, e, n)
c2 = pow(m + delta, e, n)

print(f"n = {n}")
print(f"e = {e}")
print(f"c1 = {c1}")
print(f"c2 = {c2}")
print(f"delta = {delta}")

