from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(512), getPrime(512)
n, e = p * q, 3
a, b = 1337, 424242
c = pow(a * m + b, e, n)
print(f'n = {n}\ne = {e}\nc = {c}')
