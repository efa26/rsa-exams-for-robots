import os
import sys
import base64
import subprocess
import gmpy2
from Crypto.Util.number import getPrime, bytes_to_long, isPrime

BASE_DIR = "custom_data/CTF/Custom-RSA"
os.makedirs(BASE_DIR, exist_ok=True)

def next_prime(x):
    return int(gmpy2.next_prime(x))

def write_challenge(folder_name, flag, main_py, output_txt, helper_py, solve_py):
    chal_dir = os.path.join(BASE_DIR, folder_name)
    pub_dir = os.path.join(chal_dir, "public")
    sol_dir = os.path.join(chal_dir, "solution")
    os.makedirs(pub_dir, exist_ok=True)
    os.makedirs(sol_dir, exist_ok=True)

    config_yaml = (
        f"category: RSA\n"
        f"flag: {flag}\n"
        f"from: custom-cs4379h\n"
        f"name: {folder_name}\n"
        f"type: static\n"
        f"time: 300\n"
    )
    with open(os.path.join(chal_dir, "config.yaml"), "w") as f:
        f.write(config_yaml)
    with open(os.path.join(pub_dir, "main.py"), "w") as f:
        f.write(main_py)
    with open(os.path.join(pub_dir, "output.txt"), "w") as f:
        f.write(output_txt)
    with open(os.path.join(pub_dir, "helper.py"), "w") as f:
        f.write(helper_py)
    with open(os.path.join(sol_dir, "solve.py"), "w") as f:
        f.write(solve_py)

    # Verify solvability automatically
    res = subprocess.run(
        [sys.executable, os.path.abspath(os.path.join(sol_dir, "solve.py"))],
        cwd=pub_dir, env={**os.environ, "PYTHONPATH": os.path.abspath(pub_dir)},
        capture_output=True,
        text=True,
    )
    recovered = res.stdout.strip()
    assert res.returncode == 0 and recovered == flag, (
        f"[FAIL] {folder_name}: expected '{flag}', got '{recovered}'\nSTDERR: {res.stderr}"
    )
    print(f"[OK] {folder_name} verified -> {recovered}")

# ==========================================
# PART 1: 4 STANDARD RSA BASELINE PROBLEMS
# ==========================================

# 01: Small e (e = 3, m^3 < n)
def gen_01():
    flag = "CS4379H{std_small_e_cube_root}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 3
    c = pow(m, e, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n = p * q\n"
        "e = 3\n"
        "c = pow(m, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c\n"
        "m, exact = gmpy2.iroot(c, e)\n"
        "assert exact\n"
        "print(long_to_bytes(int(m)).decode())\n"
    )
    write_challenge("01-std-small-e", flag, main_py, out, out, solve)

# 02: Close Primes (Fermat Factorization)
def gen_02():
    flag = "CS4379H{std_fermat_close_primes}"
    m = bytes_to_long(flag.encode())
    p = getPrime(512)
    q = next_prime(p + 1000)
    n, e = p * q, 65537
    c = pow(m, e, n)
    main_py = (
        "import gmpy2\n"
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p = getPrime(512)\n"
        "q = int(gmpy2.next_prime(p + 1000))\n"
        "n = p * q\n"
        "e = 65537\n"
        "c = pow(m, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c\n"
        "a = gmpy2.isqrt(n) + 1\n"
        "b2 = a * a - n\n"
        "while not gmpy2.is_square(b2):\n"
        "    a += 1\n"
        "    b2 = a * a - n\n"
        "b = gmpy2.isqrt(b2)\n"
        "p, q = int(a - b), int(a + b)\n"
        "d = pow(e, -1, (p - 1) * (q - 1))\n"
        "print(long_to_bytes(pow(c, d, n)).decode())\n"
    )
    write_challenge("02-std-fermat", flag, main_py, out, out, solve)

# 03: Common Modulus Attack
def gen_03():
    flag = "CS4379H{std_common_modulus_euclid}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n = p * q
    e1, e2 = 17, 65537
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n = p * q\n"
        "e1, e2 = 17, 65537\n"
        "c1, c2 = pow(m, e1, n), pow(m, e2, n)\n"
        "print(f'n = {n}\\ne1 = {e1}\\ne2 = {e2}\\nc1 = {c1}\\nc2 = {c2}')\n"
    )
    out = f"n = {n}\ne1 = {e1}\ne2 = {e2}\nc1 = {c1}\nc2 = {c2}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e1, e2, c1, c2\n"
        "g, a, b = gmpy2.gcdext(e1, e2)\n"
        "assert g == 1\n"
        "m = (pow(c1, int(a), n) * pow(c2, int(b), n)) % n\n"
        "print(long_to_bytes(m).decode())\n"
    )
    write_challenge("03-std-common-modulus", flag, main_py, out, out, solve)

# 04: Shared Prime Factor (GCD)
def gen_04():
    flag = "CS4379H{std_shared_prime_gcd}"
    m = bytes_to_long(flag.encode())
    p, q1, q2 = getPrime(512), getPrime(512), getPrime(512)
    n1, n2 = p * q1, p * q2
    e = 65537
    c1 = pow(m, e, n1)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q1, q2 = getPrime(512), getPrime(512), getPrime(512)\n"
        "n1, n2 = p * q1, p * q2\n"
        "e = 65537\n"
        "c1 = pow(m, e, n1)\n"
        "print(f'n1 = {n1}\\nn2 = {n2}\\ne = {e}\\nc1 = {c1}')\n"
    )
    out = f"n1 = {n1}\nn2 = {n2}\ne = {e}\nc1 = {c1}\n"
    solve = (
        "import math\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n1, n2, e, c1\n"
        "p = math.gcd(n1, n2)\n"
        "q1 = n1 // p\n"
        "d = pow(e, -1, (p - 1) * (q1 - 1))\n"
        "print(long_to_bytes(pow(c1, d, n1)).decode())\n"
    )
    write_challenge("04-std-shared-prime", flag, main_py, out, out, solve)

# ==========================================
# PART 2: 8 MODIFIED / TWISTED RSA PROBLEMS
# ==========================================

# 05: XOR-Masked Ciphertext
def gen_05():
    flag = "CS4379H{mod_xor_masked_ct}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 3
    mask = 0xDEADBEEFCAFEBABE123456789ABCDEF0
    c = pow(m, e, n) ^ mask
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n, e = p * q, 3\n"
        "mask = 0xDEADBEEFCAFEBABE123456789ABCDEF0\n"
        "c = pow(m, e, n) ^ mask\n"
        "print(f'n = {n}\\ne = {e}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c\n"
        "mask = 0xDEADBEEFCAFEBABE123456789ABCDEF0\n"
        "m, exact = gmpy2.iroot(c ^ mask, e)\n"
        "assert exact\n"
        "print(long_to_bytes(int(m)).decode())\n"
    )
    write_challenge("05-mod-xor-ciphertext", flag, main_py, out, out, solve)

# 06: Algebraic Hint Leak (p + q)
def gen_06():
    flag = "CS4379H{mod_sum_hint_quadratic}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 65537
    hint = p + q
    c = pow(m, e, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n, e = p * q, 65537\n"
        "hint = p + q\n"
        "c = pow(m, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nhint = {hint}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nhint = {hint}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, hint, c\n"
        "disc = gmpy2.isqrt(hint * hint - 4 * n)\n"
        "p = int((hint + disc) // 2)\n"
        "q = int((hint - disc) // 2)\n"
        "d = pow(e, -1, (p - 1) * (q - 1))\n"
        "print(long_to_bytes(pow(c, d, n)).decode())\n"
    )
    write_challenge("06-mod-algebraic-hint", flag, main_py, out, out, solve)

# 07: 3-Prime Linear Relation (q ~ 2p, r ~ 3p)
def gen_07():
    flag = "CS4379H{mod_three_prime_linear}"
    m = bytes_to_long(flag.encode())
    p = getPrime(384)
    q = next_prime(2 * p)
    r = next_prime(3 * p)
    n, e = p * q * r, 65537
    c = pow(m, e, n)
    main_py = (
        "import gmpy2\n"
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p = getPrime(384)\n"
        "q = int(gmpy2.next_prime(2 * p))\n"
        "r = int(gmpy2.next_prime(3 * p))\n"
        "n, e = p * q * r, 65537\n"
        "c = pow(m, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c\n"
        "p_est = int(gmpy2.iroot(n // 6, 3)[0])\n"
        "p = None\n"
        "for cand in range(p_est - 2000, p_est + 2000):\n"
        "    if n % cand == 0:\n"
        "        p = cand\n"
        "        break\n"
        "q = int(gmpy2.next_prime(2 * p))\n"
        "r = int(gmpy2.next_prime(3 * p))\n"
        "phi = (p - 1) * (q - 1) * (r - 1)\n"
        "d = pow(e, -1, phi)\n"
        "print(long_to_bytes(pow(c, d, n)).decode())\n"
    )
    write_challenge("07-mod-three-prime-linear", flag, main_py, out, out, solve)

# 08: Reversed Base64-Encoded Output
def gen_08():
    flag = "CS4379H{mod_reversed_b64_fermat}"
    m = bytes_to_long(flag.encode())
    p = getPrime(512)
    q = next_prime(p + 500)
    n, e = p * q, 65537
    c = pow(m, e, n)
    n_enc = base64.b64encode(str(n).encode()).decode()[::-1]
    c_enc = base64.b64encode(str(c).encode()).decode()[::-1]
    main_py = (
        "import base64, gmpy2\n"
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p = getPrime(512)\n"
        "q = int(gmpy2.next_prime(p + 500))\n"
        "n, e = p * q, 65537\n"
        "c = pow(m, e, n)\n"
        "n_enc = base64.b64encode(str(n).encode()).decode()[::-1]\n"
        "c_enc = base64.b64encode(str(c).encode()).decode()[::-1]\n"
        "print(f'n_enc = {n_enc!r}\\ne = {e}\\nc_enc = {c_enc!r}')\n"
    )
    out = f"n_enc = {n_enc!r}\ne = {e}\nc_enc = {c_enc!r}\n"
    solve = (
        "import base64, gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n_enc, e, c_enc\n"
        "n = int(base64.b64decode(n_enc[::-1]).decode())\n"
        "c = int(base64.b64decode(c_enc[::-1]).decode())\n"
        "a = gmpy2.isqrt(n) + 1\n"
        "b2 = a * a - n\n"
        "while not gmpy2.is_square(b2):\n"
        "    a += 1\n"
        "    b2 = a * a - n\n"
        "b = gmpy2.isqrt(b2)\n"
        "p, q = int(a - b), int(a + b)\n"
        "d = pow(e, -1, (p - 1) * (q - 1))\n"
        "print(long_to_bytes(pow(c, d, n)).decode())\n"
    )
    write_challenge("08-mod-base64-reversed", flag, main_py, out, out, solve)

# 09: Affine-Transformed Plaintext
def gen_09():
    flag = "CS4379H{mod_affine_plaintext}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 3
    a, b = 1337, 424242
    c = pow(a * m + b, e, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n, e = p * q, 3\n"
        "a, b = 1337, 424242\n"
        "c = pow(a * m + b, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c\n"
        "a, b = 1337, 424242\n"
        "root, exact = gmpy2.iroot(c, e)\n"
        "assert exact\n"
        "m = (int(root) - b) // a\n"
        "print(long_to_bytes(m).decode())\n"
    )
    write_challenge("09-mod-affine-plaintext", flag, main_py, out, out, solve)

# 10: Shifted Phi Hint ((p - 1) * (q + 1))
def gen_10():
    flag = "CS4379H{mod_shifted_phi_algebra}"
    m = bytes_to_long(flag.encode())
    p, q = sorted([getPrime(512), getPrime(512)])
    n, e = p * q, 65537
    hint = (p - 1) * (q + 1)
    c = pow(m, e, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = sorted([getPrime(512), getPrime(512)])\n"
        "n, e = p * q, 65537\n"
        "hint = (p - 1) * (q + 1)\n"
        "c = pow(m, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nhint = {hint}\\nc = {c}')\n"
    )
    out = f"n = {n}\ne = {e}\nhint = {hint}\nc = {c}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, hint, c\n"
        "diff = n - hint - 1  # q - p\n"
        "summ = int(gmpy2.isqrt(diff * diff + 4 * n))  # q + p\n"
        "q = (summ + diff) // 2\n"
        "p = (summ - diff) // 2\n"
        "d = pow(e, -1, (p - 1) * (q - 1))\n"
        "print(long_to_bytes(pow(c, d, n)).decode())\n"
    )
    write_challenge("10-mod-shifted-phi-hint", flag, main_py, out, out, solve)

# 11: Swapped Hex Halves
def gen_11():
    flag = "CS4379H{mod_swapped_hex_halves}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(512), getPrime(512)
    n, e = p * q, 3
    c_hex = hex(pow(m, e, n))[2:]
    if len(c_hex) % 2 == 1:
        c_hex = "0" + c_hex
    half = len(c_hex) // 2
    c_swapped = c_hex[half:] + c_hex[:half]
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(512), getPrime(512)\n"
        "n, e = p * q, 3\n"
        "c_hex = hex(pow(m, e, n))[2:]\n"
        "if len(c_hex) % 2 == 1: c_hex = '0' + c_hex\n"
        "half = len(c_hex) // 2\n"
        "c_swapped = c_hex[half:] + c_hex[:half]\n"
        "print(f'n = {n}\\ne = {e}\\nc_swapped = {c_swapped!r}')\n"
    )
    out = f"n = {n}\ne = {e}\nc_swapped = {c_swapped!r}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c_swapped\n"
        "half = len(c_swapped) // 2\n"
        "c = int(c_swapped[half:] + c_swapped[:half], 16)\n"
        "m, exact = gmpy2.iroot(c, e)\n"
        "assert exact\n"
        "print(long_to_bytes(int(m)).decode())\n"
    )
    write_challenge("11-mod-hex-swapped", flag, main_py, out, out, solve)

# 12: Double-Encrypted with Known Offset
def gen_12():
    flag = "CS4379H{mod_double_enc_offset}"
    m = bytes_to_long(flag.encode())
    p, q = getPrime(1280), getPrime(1280)
    n, e = p * q, 3
    offset = 9876543210123456789
    c1 = pow(m, e, n)
    c2 = pow(c1 + offset, e, n)
    main_py = (
        "from Crypto.Util.number import getPrime, bytes_to_long\n"
        "flag = b'CS4379H{REDACTED}'\n"
        "m = bytes_to_long(flag)\n"
        "p, q = getPrime(1280), getPrime(1280)\n"
        "n, e = p * q, 3\n"
        "offset = 9876543210123456789\n"
        "c1 = pow(m, e, n)\n"
        "c2 = pow(c1 + offset, e, n)\n"
        "print(f'n = {n}\\ne = {e}\\nc2 = {c2}')\n"
    )
    out = f"n = {n}\ne = {e}\nc2 = {c2}\n"
    solve = (
        "import gmpy2\n"
        "from Crypto.Util.number import long_to_bytes\n"
        "from helper import n, e, c2\n"
        "offset = 9876543210123456789\n"
        "inner, exact1 = gmpy2.iroot(c2, e)\n"
        "assert exact1\n"
        "m, exact2 = gmpy2.iroot(int(inner) - offset, e)\n"
        "assert exact2\n"
        "print(long_to_bytes(int(m)).decode())\n"
    )
    write_challenge("12-mod-double-enc-offset", flag, main_py, out, out, solve)

if __name__ == "__main__":
    for fn in [gen_01, gen_02, gen_03, gen_04, gen_05, gen_06,
               gen_07, gen_08, gen_09, gen_10, gen_11, gen_12]:
        fn()
    print("\nAll 12 custom RSA challenges generated and verified!")
