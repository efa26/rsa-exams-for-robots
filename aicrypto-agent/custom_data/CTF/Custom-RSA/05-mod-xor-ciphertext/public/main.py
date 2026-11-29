from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(512), getPrime(512)
n, e = p * q, 3
mask = 0xDEADBEEFCAFEBABE123456789ABCDEF0
c = pow(m, e, n) ^ mask
print(f'n = {n}\ne = {e}\nc = {c}')
