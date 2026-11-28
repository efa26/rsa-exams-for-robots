from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(1280), getPrime(1280)
n, e = p * q, 3
offset = 9876543210123456789
c1 = pow(m, e, n)
c2 = pow(c1 + offset, e, n)
print(f'n = {n}\ne = {e}\nc2 = {c2}')
