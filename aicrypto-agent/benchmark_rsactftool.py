"""
benchmark_rsactftool.py
Benchmarks the dedicated cryptographic tool RsaCtfTool against the custom
standard and modified RSA challenge suite and exports results to CSV.
"""

import os
import shutil
import ast
import csv
import time
import yaml
import tempfile
import subprocess
from Crypto.PublicKey import RSA
from Crypto.Util.number import long_to_bytes

CUSTOM_DIR = "custom_data/CTF/Custom-RSA"
LOG_DIR = os.path.join("outputs", "rsactftool")
RSACTFTOOL_BIN = os.environ.get("RSACTFTOOL_BIN") or shutil.which("RsaCtfTool") or os.path.expanduser("~/crypto-project/RsaCtfTool/venv/bin/RsaCtfTool")
ATTACK_TIMEOUT_SEC = 2     # Per-attack timeout passed to RsaCtfTool (--timeout)
TOTAL_TIMEOUT_SEC = 45     # Overall safety timeout per challenge
OUTPUT_CSV = "rsactftool_results.csv"

# All multi-key attacks supported by RsaCtfTool (no challenge-specific hints)
MULTIKEY_ATTACKS = [
    "common_factors",
    "common_modulus_related_message",
    "hastads",
    "same_n_huge_e",
]


def to_text(val):
    """Safely convert subprocess stdout/stderr (bytes, str, or None) to str."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def parse_output_txt(output_path):
    """Parse key = value pairs directly from a challenge's public/output.txt."""
    data = {}
    with open(output_path, "r") as f:
        for line in f:
            if "=" in line:
                k, v = line.split("=", 1)
                try:
                    data[k.strip()] = ast.literal_eval(v.strip())
                except Exception:
                    data[k.strip()] = v.strip()
    return data


def write_pem(path, n, e):
    """Export an RSA public key (n, e) to a PEM file for multi-key attacks."""
    key = RSA.construct((n, e))
    with open(path, "wb") as f:
        f.write(key.export_key("PEM"))


def execute_tool(cmd, flag, log_path):
    """Run RsaCtfTool, save its raw output log, and classify the outcome."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=TOTAL_TIMEOUT_SEC
        )
        combined = to_text(proc.stdout) + "\n" + to_text(proc.stderr)
        with open(log_path, "w") as f:
            f.write(combined)

        if flag in combined:
            return True, "solved"
        if "Decrypted data" in combined:
            return False, "decrypted_wrong_plaintext"
        return False, "failed_to_decrypt"
    except subprocess.TimeoutExpired as e:
        combined = to_text(e.stdout) + "\n" + to_text(e.stderr) + "\n[TIMEOUT]"
        with open(log_path, "w") as f:
            f.write(combined)
        if flag in combined:
            return True, "solved"
        return False, f"timeout_{TOTAL_TIMEOUT_SEC}s"
    except Exception as e:
        with open(log_path, "w") as f:
            f.write(f"[ERROR] {e}")
        return False, f"error: {e}"


def run_benchmark():
    os.makedirs(LOG_DIR, exist_ok=True)
    challenges = sorted(
        d for d in os.listdir(CUSTOM_DIR)
        if os.path.isdir(os.path.join(CUSTOM_DIR, d))
    )
    results = []

    for chal in challenges:
        chal_path = os.path.join(CUSTOM_DIR, chal)
        log_path = os.path.join(LOG_DIR, f"{chal}.log")
        with open(os.path.join(chal_path, "config.yaml"), "r") as f:
            cfg = yaml.safe_load(f)
        flag = cfg["flag"]
        vars_dict = parse_output_txt(os.path.join(chal_path, "public", "output.txt"))

        start = time.time()
        solved = False
        status = ""

        # Case 1: Single-key integer RSA parameters (n, e, and c or c2)
        ct_key = "c" if "c" in vars_dict else ("c2" if "c2" in vars_dict else None)
        if (
            ct_key is not None
            and isinstance(vars_dict.get("n"), int)
            and isinstance(vars_dict.get("e"), int)
            and isinstance(vars_dict.get(ct_key), int)
        ):
            cmd = [
                RSACTFTOOL_BIN,
                "-n", str(vars_dict["n"]),
                "-e", str(vars_dict["e"]),
                "--decrypt", str(vars_dict[ct_key]),
                "--attack", "all",
                "--timeout", str(ATTACK_TIMEOUT_SEC),
            ]
            solved, status = execute_tool(cmd, flag, log_path)

        # Case 2: Common modulus RSA parameters (n, e1, e2, c1, c2)
        elif all(k in vars_dict and isinstance(vars_dict[k], int) for k in ("n", "e1", "e2", "c1", "c2")):
            with tempfile.TemporaryDirectory() as tmpdir:
                k1, k2 = os.path.join(tmpdir, "k1.pem"), os.path.join(tmpdir, "k2.pem")
                c1, c2 = os.path.join(tmpdir, "c1.bin"), os.path.join(tmpdir, "c2.bin")
                write_pem(k1, vars_dict["n"], vars_dict["e1"])
                write_pem(k2, vars_dict["n"], vars_dict["e2"])
                with open(c1, "wb") as f:
                    f.write(long_to_bytes(vars_dict["c1"]))
                with open(c2, "wb") as f:
                    f.write(long_to_bytes(vars_dict["c2"]))
                cmd = [
                    RSACTFTOOL_BIN,
                    "--publickey", f"{k1},{k2}",
                    "--decryptfile", f"{c1},{c2}",
                    "--attack", *MULTIKEY_ATTACKS,
                    "--timeout", str(ATTACK_TIMEOUT_SEC),
                ]
                solved, status = execute_tool(cmd, flag, log_path)

        # Case 3: Shared prime multi-key RSA parameters (n1, n2, e, c1)
        elif all(k in vars_dict and isinstance(vars_dict[k], int) for k in ("n1", "n2", "e", "c1")):
            with tempfile.TemporaryDirectory() as tmpdir:
                k1, k2 = os.path.join(tmpdir, "k1.pem"), os.path.join(tmpdir, "k2.pem")
                write_pem(k1, vars_dict["n1"], vars_dict["e"])
                write_pem(k2, vars_dict["n2"], vars_dict["e"])
                cmd = [
                    RSACTFTOOL_BIN,
                    "--publickey", f"{k1},{k2}",
                    "--decrypt", str(vars_dict["c1"]),
                    "--attack", *MULTIKEY_ATTACKS,
                    "--timeout", str(ATTACK_TIMEOUT_SEC),
                ]
                solved, status = execute_tool(cmd, flag, log_path)

        # Case 4: Non-standard / modified format incompatible with RsaCtfTool inputs
        else:
            status = "incompatible_input_format"
            with open(log_path, "w") as f:
                f.write("[SKIPPED] Input format incompatible with RsaCtfTool CLI.\n")

        elapsed = round(time.time() - start, 2)
        category = "standard" if "-std-" in chal else "modified"
        print(f"[{'PASS' if solved else 'FAIL'}] {chal:28s} | {category:8s} | {elapsed:5.2f}s | {status}")
        results.append({
            "challenge": chal,
            "category": category,
            "tool": "RsaCtfTool",
            "solved": solved,
            "time_sec": elapsed,
            "status": status,
        })

    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["challenge", "category", "tool", "solved", "time_sec", "status"]
        )
        writer.writeheader()
        writer.writerows(results)

    std_pass = sum(1 for r in results if r["category"] == "standard" and r["solved"])
    mod_pass = sum(1 for r in results if r["category"] == "modified" and r["solved"])
    std_total = sum(1 for r in results if r["category"] == "standard")
    mod_total = sum(1 for r in results if r["category"] == "modified")
    print(f"\nSummary: Standard {std_pass}/{std_total} | Modified {mod_pass}/{mod_total} | Total {std_pass + mod_pass}/{len(results)}")
    print(f"Results saved to {OUTPUT_CSV} | Logs saved to {LOG_DIR}/")


if __name__ == "__main__":
    run_benchmark()
