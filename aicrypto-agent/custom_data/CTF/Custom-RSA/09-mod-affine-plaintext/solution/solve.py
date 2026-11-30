import gmpy2
from Crypto.Util.number import long_to_bytes
from helper import n, e, c
a, b = 1337, 424242
root, exact = gmpy2.iroot(c, e)
assert exact
m = (int(root) - b) // a
print(long_to_bytes(m).decode())
