import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c
mask = 0xDEADBEEFCAFEBABE123456789ABCDEF0
m, exact = gmpy2.iroot(c ^ mask, e)
assert exact
print(long_to_bytes(int(m)).decode())
