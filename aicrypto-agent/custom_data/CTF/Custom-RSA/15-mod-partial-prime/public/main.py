from Crypto.Util.number import getPrime, bytes_to_long
from math import gcd

flag = b"CS4379H{mod_partial_prime}"

e = 65537
m = bytes_to_long(flag)

while True:
    p = getPrime(512)
    q = getPrime(512)

    if p == q:
        continue

    n = p * q
    phi = (p - 1) * (q - 1)

    if gcd(e, phi) == 1 and m < n:
        break

c = pow(m, e, n)

# leak the upper 212 bits of p
p_high = p >> 212

print(f"n = {n}")
print(f"e = {e}")
print(f"c = {c}")
print(f"p_high = {p_high}")
print("unknown_bits = 212")
