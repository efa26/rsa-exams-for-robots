import math
import sys
from pathlib import Path
from Crypto.Util.number import long_to_bytes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "public"))
from helper import n, e, c


def convergents(num, den):
    p_prev2, p_prev1 = 0, 1
    q_prev2, q_prev1 = 1, 0

    while den:
        a = num // den

        p = a * p_prev1 + p_prev2
        q = a * q_prev1 + q_prev2

        yield p, q

        p_prev2, p_prev1 = p_prev1, p
        q_prev2, q_prev1 = q_prev1, q

        num, den = den, num - a * den


def wiener_attack(n, e):
    for k, d in convergents(e, n):
        if k == 0:
            continue

        if (e * d - 1) % k != 0:
            continue

        phi = (e * d - 1) // k
        s = n - phi + 1
        discriminant = s * s - 4 * n

        if discriminant < 0:
            continue

        root = math.isqrt(discriminant)

        if root * root != discriminant:
            continue

        p = (s + root) // 2
        q = (s - root) // 2

        if p * q == n:
            return d

    return None


d = wiener_attack(n, e)

if d is None:
    raise ValueError("Wiener's attack failed to recover d")

plaintext = long_to_bytes(pow(c, d, n))
print(plaintext.decode())
