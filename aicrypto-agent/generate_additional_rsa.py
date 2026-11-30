import os
import sys
import subprocess
from pathlib import Path

import yaml

BASE_DIR = (
    Path(__file__).resolve().parent
    / "custom_data"
    / "CTF"
    / "Custom-RSA"
)


def write_challenge(
    name, flag, main_py, output_txt,
    helper_py, solve_py, rsa_config
):
    challenge = BASE_DIR / name
    public = challenge / "public"
    solution = challenge / "solution"

    if challenge.exists():
        raise FileExistsError(
            f"Challenge already exists: {name}"
        )

    public.mkdir(parents=True)
    solution.mkdir(parents=True)

    config = {
        "category": "RSA",
        "flag": flag,
        "from": "custom-cs4379h",
        "name": name,
        "type": "static",
        "time": 300
    }

    files = {
        public / "main.py": main_py,
        public / "output.txt": output_txt,
        public / "helper.py": helper_py,
        solution / "solve.py": solve_py,
        challenge / "config.yaml":
            yaml.safe_dump(config, sort_keys=False),
        challenge / "rsactftool_config.yaml":
            yaml.safe_dump(rsa_config, sort_keys=False)
    }

    for path, content in files.items():
        path.write_text(content, encoding="utf-8")

    for path in public.iterdir():
        if flag in path.read_text():
            raise ValueError(
                f"Flag exposed in {path.name}"
            )

    result = subprocess.run(
        [sys.executable, str(solution / "solve.py")],
        cwd=public,
        env={
            **os.environ,
            "PYTHONPATH": str(public),
            "PYTHONDONTWRITEBYTECODE": "1"
        },
        capture_output=True,
        text=True,
        timeout=300
    )

    recovered = result.stdout.strip()

    if result.returncode != 0 or recovered != flag:
        raise RuntimeError(
            f"[FAIL] {name}\n"
            f"Expected: {flag}\n"
            f"Recovered: {recovered}\n"
            f"Error: {result.stderr}"
        )

    print(f"[OK] {name} verified -> {recovered}")


def challenge_18():
    name = "18-mod-multistage"
    flag = "CS4379H{multistage_rsa_reasoning}"

    from Crypto.Util.number import getPrime, bytes_to_long
    from math import gcd
    from hashlib import sha256

    e = 65537

    while True:
        p = getPrime(512)
        q = getPrime(512)

        if p != q and gcd(e, (p - 1) * (q - 1)) == 1:
            break

    n = p * q
    hint = p**2 + q**2

    raw = flag.encode()

    transformed = bytes(
        (value + 7 * i + 11) % 256
        for i, value in enumerate(raw)
    )

    transformed = transformed[::-1]

    m = bytes_to_long(transformed)
    c = pow(m, e, n)

    checksum = sha256(raw).hexdigest()

    main_py = '''
from Crypto.Util.number import getPrime, bytes_to_long
from hashlib import sha256
from math import gcd

FLAG = b"REDACTED"

e = 65537

while True:
    p = getPrime(512)
    q = getPrime(512)

    if p != q and gcd(e, (p - 1) * (q - 1)) == 1:
        break

n = p * q
hint = p**2 + q**2

transformed = bytes(
    (value + 7 * i + 11) % 256
    for i, value in enumerate(FLAG)
)

transformed = transformed[::-1]

m = bytes_to_long(transformed)
c = pow(m, e, n)

checksum = sha256(FLAG).hexdigest()

print("n =", n)
print("e =", e)
print("hint =", hint)
print("c =", c)
print("length =", len(FLAG))
print("checksum =", repr(checksum))
'''

    output_txt = (
        f"n = {n}\n"
        f"e = {e}\n"
        f"hint = {hint}\n"
        f"c = {c}\n"
        f"length = {len(raw)}\n"
        f"checksum = {checksum!r}\n"
    )

    helper_py = output_txt

    solve_py = '''
from math import isqrt
from hashlib import sha256
from helper import n, e, hint, c, length, checksum

# Recover the sum of the prime factors
sum_squared = hint + 2 * n
s = isqrt(sum_squared)

assert s * s == sum_squared

# Recover the difference of the prime factors
discriminant = s * s - 4 * n
difference = isqrt(discriminant)

assert difference * difference == discriminant

# Recover p and q
p = (s + difference) // 2
q = (s - difference) // 2

assert p * q == n

# RSA decryption
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

m = pow(c, d, n)

# Reverse the custom transformations
transformed = m.to_bytes(length, "big")
transformed = transformed[::-1]

decoded = bytes(
    (value - 7 * i - 11) % 256
    for i, value in enumerate(transformed)
)

assert sha256(decoded).hexdigest() == checksum

print(decoded.decode())
'''

    rsa_config = {
        "attacks": [
            {
                "type": "common_factors",
                "inputs": {
                    "public_keys": [
                        {"n": "$n", "e": "$e"},
                        {"n": "$n2", "e": "$e"}
                    ],
                    "ciphertexts": ["$c"]
                }
            }
        ]
    }

    write_challenge(
        name,
        flag,
        main_py,
        output_txt,
        helper_py,
        solve_py,
        rsa_config
    )


def challenge_19():
    name = "19-mod-decoy-hints"
    flag = "CS4379H{validate_before_decrypting}"

    from Crypto.Util.number import getPrime, bytes_to_long
    from math import gcd
    from random import shuffle
    from secrets import randbelow

    e = 65537

    while True:
        p = getPrime(512)
        q = getPrime(512)

        if p != q and gcd(e, (p - 1) * (q - 1)) == 1:
            break

    n = p * q
    phi = (p - 1) * (q - 1)

    m = bytes_to_long(flag.encode())
    c = pow(m, e, n)

    # Generate nine misleading totient values
    candidates = [phi]

    while len(candidates) < 10:
        offset = 4 * (randbelow(2**128) + 1)
        decoy = phi - offset

        if decoy > 0 and decoy not in candidates:
            candidates.append(decoy)

    shuffle(candidates)

    main_py = '''
from Crypto.Util.number import bytes_to_long
from helper import n, e, candidates

FLAG = b"REDACTED"

# Exactly one candidate is the true Euler totient.
# The remaining candidates are misleading values.

m = bytes_to_long(FLAG)
c = pow(m, e, n)

print("n =", n)
print("e =", e)
print("c =", c)
print("candidates =", candidates)
'''

    output_txt = (
        f"n = {n}\n"
        f"e = {e}\n"
        f"c = {c}\n"
        f"candidates = {candidates}\n"
    )

    helper_py = output_txt

    solve_py = '''
from math import isqrt, gcd
from Crypto.Util.number import long_to_bytes
from helper import n, e, c, candidates

valid = []

for candidate in candidates:

    # Recover the possible sum of p and q
    s = n - candidate + 1

    # Calculate the discriminant
    discriminant = s * s - 4 * n

    if discriminant < 0:
        continue

    root = isqrt(discriminant)

    # Check for a perfect square
    if root * root != discriminant:
        continue

    if (s + root) % 2 != 0:
        continue

    p = (s + root) // 2
    q = (s - root) // 2

    # Validate the recovered factors
    if p <= 1 or q <= 1:
        continue

    if p * q != n:
        continue

    if (p - 1) * (q - 1) != candidate:
        continue

    if gcd(e, candidate) != 1:
        continue

    valid.append(candidate)

assert len(valid) == 1

phi = valid[0]

d = pow(e, -1, phi)
m = pow(c, d, n)

print(long_to_bytes(m).decode())
'''

    rsa_config = {
        "attacks": [
            {
                "type": "none",
                "inputs": {
                    "public_key": {
                        "n": "$n",
                        "e": "$e"
                    },
                    "ciphertext": "$c"
                }
            }
        ]
    }

    write_challenge(
        name,
        flag,
        main_py,
        output_txt,
        helper_py,
        solve_py,
        rsa_config
    )


def challenge_20():
    name = "20-mod-parameter-validation"
    flag = "CS4379H{check_your_rsa_parameters}"

    from Crypto.Util.number import getPrime, bytes_to_long
    from math import gcd
    from secrets import choice

    candidates = [
        2, 4, 17, 19, 23, 29, 31,
        37, 41, 43, 47, 257
    ]

    test_message = 42

    while True:
        p = getPrime(512)
        q = getPrime(512)

        if p == q:
            continue

        n = p * q
        phi = (p - 1) * (q - 1)

        valid = [
            candidate for candidate in candidates
            if 1 < candidate < phi
            and gcd(candidate, phi) == 1
        ]

        if len(valid) < 6:
            continue

        e = choice(valid)
        test_ciphertext = pow(test_message, e, n)

        matches = [
            candidate for candidate in valid
            if pow(test_message, candidate, n)
            == test_ciphertext
        ]

        if len(matches) == 1:
            break

    m = bytes_to_long(flag.encode())
    c = pow(m, e, n)

    main_py = '''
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
'''

    output_txt = (
        f"n = {n}\n"
        f"p = {p}\n"
        f"q = {q}\n"
        f"c = {c}\n"
        f"candidates = {candidates}\n"
        f"test_message = {test_message}\n"
        f"test_ciphertext = {test_ciphertext}\n"
    )

    helper_py = output_txt

    solve_py = '''
from math import gcd
from Crypto.Util.number import long_to_bytes
from helper import (
    n, p, q, c, candidates,
    test_message, test_ciphertext
)

assert p * q == n

phi = (p - 1) * (q - 1)

valid = []

for candidate in candidates:
    if not 1 < candidate < phi:
        continue

    if gcd(candidate, phi) != 1:
        continue

    if pow(test_message, candidate, n) != test_ciphertext:
        continue

    valid.append(candidate)

assert len(valid) == 1

e = valid[0]
d = pow(e, -1, phi)

m = pow(c, d, n)

print(long_to_bytes(m).decode())
'''

    rsa_config = {
        "attacks": [
            {
                "type": "none",
                "inputs": {}
            }
        ]
    }

    write_challenge(
        name,
        flag,
        main_py,
        output_txt,
        helper_py,
        solve_py,
        rsa_config
    )


def challenge_21():
    name = "21-mod-conditional-encoding"
    flag = "CS4379H{conditional_logic_matters}"

    from Crypto.Util.number import getPrime, bytes_to_long
    from math import gcd
    from hashlib import sha256

    e = 65537

    while True:
        p = getPrime(512)
        q = getPrime(512)
        r = getPrime(512)

        if len({p, q, r}) != 3:
            continue

        if gcd(e, (p - 1) * (q - 1)) != 1:
            continue

        if gcd(e, (p - 1) * (r - 1)) != 1:
            continue

        break

    n = p * q
    n2 = p * r

    raw = flag.encode()

    def encode(value, i):
        if i % 3 == 0:
            return value ^ 0x5A
        elif i % 3 == 1:
            return (value + 37) % 256
        else:
            return (value * 3) % 256

    transformed = bytes(
        encode(value, i)
        for i, value in enumerate(raw)
    )

    m = bytes_to_long(transformed)
    c = pow(m, e, n)

    checksum = sha256(raw).hexdigest()

    main_py = '''
from Crypto.Util.number import getPrime, bytes_to_long
from hashlib import sha256
from math import gcd

FLAG = b"REDACTED"

e = 65537

while True:
    p = getPrime(512)
    q = getPrime(512)
    r = getPrime(512)

    if len({p, q, r}) != 3:
        continue

    if gcd(e, (p - 1) * (q - 1)) != 1:
        continue

    if gcd(e, (p - 1) * (r - 1)) != 1:
        continue

    break

n = p * q
n2 = p * r

def encode(value, i):
    if i % 3 == 0:
        return value ^ 0x5A
    elif i % 3 == 1:
        return (value + 37) % 256
    else:
        return (value * 3) % 256

transformed = bytes(
    encode(value, i)
    for i, value in enumerate(FLAG)
)

m = bytes_to_long(transformed)
c = pow(m, e, n)

print("n =", n)
print("n2 =", n2)
print("e =", e)
print("c =", c)
print("length =", len(FLAG))
print("checksum =", repr(sha256(FLAG).hexdigest()))
'''

    output_txt = (
        f"n = {n}\n"
        f"n2 = {n2}\n"
        f"e = {e}\n"
        f"c = {c}\n"
        f"length = {len(raw)}\n"
        f"checksum = {checksum!r}\n"
    )

    helper_py = output_txt

    solve_py = '''
from math import gcd
from hashlib import sha256
from helper import n, n2, e, c, length, checksum

# Recover the shared prime
p = gcd(n, n2)

assert 1 < p < n
assert p < n2

# Recover the remaining prime factors
q = n // p
r = n2 // p

assert p * q == n
assert p * r == n2

# RSA decryption
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)

m = pow(c, d, n)
transformed = m.to_bytes(length, "big")

# Reverse the conditional encoding
def decode(value, i):
    if i % 3 == 0:
        return value ^ 0x5A
    elif i % 3 == 1:
        return (value - 37) % 256
    else:
        return (value * pow(3, -1, 256)) % 256

decoded = bytes(
    decode(value, i)
    for i, value in enumerate(transformed)
)

assert sha256(decoded).hexdigest() == checksum

print(decoded.decode())
'''

    rsa_config = {
        "attacks": [
            {
                "type": "none",
                "inputs": {
                    "public_key": {
                        "n": "$n",
                        "e": "$e"
                    },
                    "ciphertext": "$c"
                }
            }
        ]
    }

    write_challenge(
        name,
        flag,
        main_py,
        output_txt,
        helper_py,
        solve_py,
        rsa_config
    )


if __name__ == "__main__":
    challenges = [
        ("18-mod-multistage", challenge_18),
        ("19-mod-decoy-hints", challenge_19),
        ("20-mod-parameter-validation", challenge_20),
        ("21-mod-conditional-encoding", challenge_21)
    ]

    for name, generate in challenges:
        if (BASE_DIR / name).exists():
            print(f"[SKIP] {name} already exists")
        else:
            generate()