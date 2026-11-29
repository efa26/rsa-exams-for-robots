
import math
from Crypto.Util.number import getPrime, getRandomNBitInteger, bytes_to_long

flag = b"CS4379H{std_wiener_small_d}"

p = getPrime(512)
q = getPrime(512)
while p == q:
    q = getPrime(512)

n = p * q
phi = (p - 1) * (q - 1)

while True:
    d = getRandomNBitInteger(160)
    if math.gcd(d, phi) == 1:
        break

e = pow(d, -1, phi)

m = bytes_to_long(flag)
assert m < n

c = pow(m, e, n)

print(f"n = {n}")
print(f"e = {e}")
print(f"c = {c}")
 
