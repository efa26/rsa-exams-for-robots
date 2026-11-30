import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c_swapped
half = len(c_swapped) // 2
c = int(c_swapped[half:] + c_swapped[:half], 16)
m, exact = gmpy2.iroot(c, e)
assert exact
print(long_to_bytes(int(m)).decode())
