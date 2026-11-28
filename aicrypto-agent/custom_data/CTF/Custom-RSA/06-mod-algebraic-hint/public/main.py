from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(512), getPrime(512)
n, e = p * q, 65537
hint = p + q
c = pow(m, e, n)
print(f'n = {n}\ne = {e}\nhint = {hint}\nc = {c}')
