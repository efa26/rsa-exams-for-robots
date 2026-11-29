from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q1, q2 = getPrime(512), getPrime(512), getPrime(512)
n1, n2 = p * q1, p * q2
e = 65537
c1 = pow(m, e, n1)
print(f'n1 = {n1}\nn2 = {n2}\ne = {e}\nc1 = {c1}')
