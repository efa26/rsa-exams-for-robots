
from Crypto.Util.number import bytes_to_long
from helper import n, candidates, test_message

FLAG = b"REDACTED"

# The original exponent was selected from candidates.
# Its value is intentionally withheld.

e = None

if e is not None:
    m = bytes_to_long(FLAG)
    c = pow(m, e, n)
    test_ciphertext = pow(test_message, e, n)

    print("c =", c)
    print("test_ciphertext =", test_ciphertext)
