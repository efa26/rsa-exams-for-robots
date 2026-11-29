from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(512), getPrime(512)
n = p * q
e = 3
c = pow(m, e, n)
print(f'n = {n}\ne = {e}\nc = {c}')
