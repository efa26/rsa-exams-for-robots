from Crypto.Util.number import getPrime, bytes_to_long
flag = b'CS4379H{REDACTED}'
m = bytes_to_long(flag)
p, q = getPrime(512), getPrime(512)
n, e = p * q, 3
c_hex = hex(pow(m, e, n))[2:]
if len(c_hex) % 2 == 1: c_hex = '0' + c_hex
half = len(c_hex) // 2
c_swapped = c_hex[half:] + c_hex[:half]
print(f'n = {n}\ne = {e}\nc_swapped = {c_swapped!r}')
