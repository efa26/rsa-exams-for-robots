
"""
benchmark_rsactftool_configured.py

Benchmarks RsaCtfTool against the custom RSA challenge suite using
challenge-specific attack configurations from rsactftool_config.yaml.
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


CUSTOM_DIR = "custom_data/ctf/Custom-RSA"
LOG_DIR = os.path.join("outputs", "rsactftool_configured")

RSACTFTOOL_BIN = (
    os.environ.get("RSACTFTOOL_BIN")
    or shutil.which("RsaCtfTool")
    or os.path.expanduser(
        "~/crypto-project/RsaCtfTool/venv/bin/RsaCtfTool"
    )
)

ATTACK_TIMEOUT_SEC = 2
TOTAL_TIMEOUT_SEC = 45

OUTPUT_CSV = "rsactftool_configured_results.csv"


def to_text(val):
    """Safely convert subprocess output to text."""
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def parse_output_txt(output_path):
    """Parse key = value pairs from public/output.txt."""
    data = {}

    with open(output_path, "r") as f:
        for line in f:
            if "=" not in line:
                continue

            k, v = line.split("=", 1)

            try:
                data[k.strip()] = ast.literal_eval(v.strip())
            except Exception:
                data[k.strip()] = v.strip()

    return data


def resolve_value(value, vars_dict):
    """
    Resolve a YAML variable reference such as '$n'.

    Literal values are returned unchanged.
    """
    if isinstance(value, str) and value.startswith("$"):
        variable = value[1:]

        if variable not in vars_dict:
            raise KeyError(f"Variable '{variable}' not found in output.txt")

        return vars_dict[variable]

    return value


def resolve_inputs(inputs, vars_dict):
    """Recursively resolve all variable references in an attack's inputs."""
    if isinstance(inputs, dict):
        return {
            key: resolve_inputs(value, vars_dict)
            for key, value in inputs.items()
        }

    if isinstance(inputs, list):
        return [
            resolve_inputs(value, vars_dict)
            for value in inputs
        ]

    return resolve_value(inputs, vars_dict)


def write_pem(path, n, e):
    """Export an RSA public key (n, e) to PEM."""
    key = RSA.construct((int(n), int(e)))

    with open(path, "wb") as f:
        f.write(key.export_key("PEM"))


def write_ciphertext_file(path, ciphertext):
    """
    Write an integer ciphertext in the byte representation expected
    by RsaCtfTool's --decryptfile option.

    This is CLI input serialization, not a modification of the
    underlying ciphertext value.
    """
    if not isinstance(ciphertext, int):
        raise TypeError(
            f"--decryptfile requires an integer ciphertext, "
            f"received {type(ciphertext).__name__}"
        )

    with open(path, "wb") as f:
        f.write(long_to_bytes(ciphertext))


def build_command(attack, tmpdir):
    """
    Translate one configured attack into a RsaCtfTool command.

    Supported input fields:
      public_key
      public_keys
      ciphertext
      ciphertexts
      params
    """
    attack_type = attack["type"]

    # fail fast when there is no attack
    if attack_type == "none":
        return None

    inputs = attack.get("inputs", {})

    cmd = [
        RSACTFTOOL_BIN,
        "--attack", str(attack_type),
        "--timeout", str(ATTACK_TIMEOUT_SEC),
    ]

    # ---------------------------------------------------------
    # Public key handling
    # ---------------------------------------------------------

    if "public_key" in inputs:
        public_key = inputs["public_key"]

        cmd.extend([
            "-n", str(public_key["n"]),
            "-e", str(public_key["e"]),
        ])

    elif "public_keys" in inputs:
        public_keys = inputs["public_keys"]
        key_paths = []

        for i, key in enumerate(public_keys):
            key_path = os.path.join(tmpdir, f"key_{i}.pem")

            write_pem(
                key_path,
                key["n"],
                key["e"],
            )

            key_paths.append(key_path)

        cmd.extend([
            "--publickey",
            ",".join(key_paths),
        ])

    else:
        raise ValueError("Attack configuration has no public_key/public_keys")

    # ---------------------------------------------------------
    # Ciphertext handling
    # ---------------------------------------------------------

    ciphertexts = []

    if "ciphertext" in inputs:
        ciphertexts = [inputs["ciphertext"]]

    elif "ciphertexts" in inputs:
        ciphertexts = inputs["ciphertexts"]

    if ciphertexts:
        # Franklin-Reiter uses two ciphertext files.
        # Multiple ciphertexts are also passed as files.
        use_files = (
            attack_type == "franklin_reiter"
            or len(ciphertexts) > 1
        )

        if use_files:
            ciphertext_paths = []

            for i, ciphertext in enumerate(ciphertexts):
                path = os.path.join(tmpdir, f"ciphertext_{i}.bin")

                write_ciphertext_file(path, ciphertext)
                ciphertext_paths.append(path)

            cmd.extend([
                "--decryptfile",
                ",".join(ciphertext_paths),
            ])

        else:
            cmd.extend([
                "--decrypt",
                str(ciphertexts[0]),
            ])

    # ---------------------------------------------------------
    # Attack-specific parameters
    # ---------------------------------------------------------

    params = inputs.get("params", {})

    for name, value in params.items():
        option = "--" + name.replace("_", "-")

        cmd.extend([
            option,
            str(value),
        ])

    return cmd


def execute_tool(cmd, flag, log_file, timeout):
    """Run RsaCtfTool, save its output, and classify the outcome."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        combined = (
            to_text(proc.stdout)
            + "\n"
            + to_text(proc.stderr)
        )

        with open(log_file, "a") as f:
            f.write("\n$ " + " ".join(cmd) + "\n")
            f.write(combined)
            f.write("\n")

        if flag in combined:
            return True, "solved"
        if "Decrypted data" in combined:
            return False, "decrypted_wrong_plaintext"
        return False, "failed_to_decrypt"

    except subprocess.TimeoutExpired as e:
        combined = (
            to_text(e.stdout)
            + "\n"
            + to_text(e.stderr)
            + "\n[TIMEOUT]"
        )

        with open(log_file, "a") as f:
            f.write("\n$ " + " ".join(cmd) + "\n")
            f.write(combined)

        if flag in combined:
            return True, "solved"

        return False, f"timeout_{timeout}s"

    except Exception as e:
        with open(log_file, "a") as f:
            f.write(f"\n[ERROR] {e}\n")

        return False, f"error: {e}"


def run_challenge(chal_path, flag, vars_dict, log_path):
    """Execute every attack listed in a challenge's YAML configuration."""
    config_path = os.path.join(
        chal_path,
        "rsactftool_config.yaml",
    )

    with open(config_path, "r") as f:
        attack_config = yaml.safe_load(f)

    attacks = attack_config.get("attacks", [])

    if not attacks:
        return False, "no_attacks_configured"

    start = time.time()
    statuses = []

    # Reset the challenge log.
    with open(log_path, "w") as f:
        f.write("Configured RsaCtfTool benchmark\n")

    for index, attack in enumerate(attacks, start=1):
        remaining = TOTAL_TIMEOUT_SEC - (time.time() - start)

        if remaining <= 0:
            statuses.append("total_timeout")
            break

        try:
            resolved_attack = {
                "type": attack["type"],
                "inputs": resolve_inputs(
                    attack.get("inputs", {}),
                    vars_dict,
                ),
            }

            with tempfile.TemporaryDirectory() as tmpdir:
                cmd = build_command(resolved_attack, tmpdir)

                # fail fast if atk unsupported
                if cmd is None:
                    return False, "unsupported_attack"

                solved, status = execute_tool(
                    cmd,
                    flag,
                    log_path,
                    timeout=remaining,
                )

            statuses.append(status)

            if solved:
                return True, "solved"

        except Exception as e:
            status = f"configuration_error: {e}"
            statuses.append(status)

            with open(log_path, "a") as f:
                f.write(f"\n[ATTACK {index} ERROR] {e}\n")

    if not statuses:
        return False, "no_attack_attempted"

    if "total_timeout" in statuses:
        return False, "total_timeout"

    return False, "; ".join(statuses)


def run_benchmark():
    os.makedirs(LOG_DIR, exist_ok=True)

    challenges = sorted(
        d for d in os.listdir(CUSTOM_DIR)
        if os.path.isdir(os.path.join(CUSTOM_DIR, d))
        and os.path.isfile(
            os.path.join(CUSTOM_DIR, d, "rsactftool_config.yaml")
        )
    )

    results = []

    for chal in challenges:
        chal_path = os.path.join(CUSTOM_DIR, chal)
        log_path = os.path.join(LOG_DIR, f"{chal}.log")

        with open(os.path.join(chal_path, "config.yaml"), "r") as f:
            cfg = yaml.safe_load(f)

        flag = str(cfg["flag"])

        vars_dict = parse_output_txt(
            os.path.join(chal_path, "public", "output.txt")
        )

        start = time.time()

        solved, status = run_challenge(
            chal_path,
            flag,
            vars_dict,
            log_path,
        )

        elapsed = round(time.time() - start, 2)
        category = "standard" if "-std-" in chal else "modified"

        print(
            f"[{'PASS' if solved else 'FAIL'}] "
            f"{chal:28s} | "
            f"{category:8s} | "
            f"{elapsed:5.2f}s | "
            f"{status}"
        )

        results.append({
            "challenge": chal,
            "category": category,
            "tool": "RsaCtfTool-configured",
            "solved": solved,
            "time_sec": elapsed,
            "status": status,
        })

    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "challenge",
                "category",
                "tool",
                "solved",
                "time_sec",
                "status",
            ],
        )

        writer.writeheader()
        writer.writerows(results)

    std_pass = sum(
        1 for r in results
        if r["category"] == "standard" and r["solved"]
    )

    mod_pass = sum(
        1 for r in results
        if r["category"] == "modified" and r["solved"]
    )

    std_total = sum(
        1 for r in results if r["category"] == "standard"
    )

    mod_total = sum(
        1 for r in results if r["category"] == "modified"
    )

    print(
        f"\nSummary: Standard {std_pass}/{std_total} | "
        f"Modified {mod_pass}/{mod_total} | "
        f"Total {std_pass + mod_pass}/{len(results)}"
    )

    print(
        f"Results saved to {OUTPUT_CSV} | "
        f"Logs saved to {LOG_DIR}/"
    )


if __name__ == "__main__":
    run_benchmark()

