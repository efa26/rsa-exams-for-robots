import math
from Crypto.Util.number import long_to_bytes
from helper import n1, n2, e, c1
p = math.gcd(n1, n2)
q1 = n1 // p
d = pow(e, -1, (p - 1) * (q1 - 1))
print(long_to_bytes(pow(c1, d, n1)).decode())
