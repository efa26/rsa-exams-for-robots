"""
benchmark_ai.py
Benchmarks an LLM agent (via aicrypto-agent's run_single_ctf_task.py) against
the custom standard and modified RSA challenge suite and exports results to CSV.
"""

import os
import re
import csv
import sys
import json
import time
import yaml
import argparse
import subprocess

CUSTOM_DIR = "custom_data/CTF/Custom-RSA"
TASK_TIMEOUT_SEC = 180   # Per-challenge safety timeout
RATE_LIMIT_WAIT_SEC = 65 # Wait slightly over 1 minute for RPM bucket reset


def parse_agent_output(stdout_text, stderr_text, flag):
    """Extract official pass/fail, iteration count, and failure mode from agent output."""
    combined = stdout_text + "\n" + stderr_text
    solved = False
    status = "failed"

    # Parse the final JSON summary emitted by run_single_ctf_task.py
    for line in reversed(stdout_text.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                payload = json.loads(line)
                if "result" in payload:
                    solved = bool(payload["result"])
                    if solved:
                        status = "solved"
                    elif "error" in payload:
                        status = f"error: {payload['error']}"
                    break
            except json.JSONDecodeError:
                pass

    # Count how many agent iterations ran
    iters = re.findall(r"Starting iteration (\d+)/(\d+)", combined)
    iterations_used = int(iters[-1][0]) if iters else 0
    max_iters = int(iters[-1][1]) if iters else 0

    # Classify non-solved runs for deeper analysis
    if not solved:
        if any(tok in combined for tok in ("429", "RESOURCE_EXHAUSTED", "RateLimit", "quota")):
            status = "api_rate_limit"
        elif flag in combined and iterations_used == max_iters and max_iters > 0:
            status = "flag_found_max_iters"
        elif iterations_used == max_iters and max_iters > 0:
            status = "max_iterations_reached"
        elif "give up" in combined.lower():
            status = "gave_up"

    return solved, iterations_used, status


def load_existing_results(csv_path):
    """Load previously completed benchmark rows when --resume is enabled."""
    existing = {}
    if not os.path.exists(csv_path):
        return existing
    with open(csv_path, "r", newline="") as f:
        for row in csv.DictReader(f):
            existing[row["challenge"]] = {
                "challenge": row["challenge"],
                "category": row["category"],
                "tool": row["tool"],
                "solved": str(row["solved"]).lower() == "true",
                "time_sec": float(row["time_sec"]),
                "iterations": int(row["iterations"]),
                "status": row["status"],
            }
    return existing


def run_benchmark(model, max_iterations, delay_sec, max_retries, resume, only_filter):
    challenges = sorted(
        d for d in os.listdir(CUSTOM_DIR)
        if os.path.isdir(os.path.join(CUSTOM_DIR, d))
    )
    if only_filter:
        challenges = [c for c in challenges if any(tok in c for tok in only_filter)]

    safe_model = model.replace("/", "_")
    output_csv = f"ai_results_{safe_model}.csv"
    log_dir = os.path.join("outputs", "benchmark_ai_logs", safe_model)
    os.makedirs(log_dir, exist_ok=True)

    existing = load_existing_results(output_csv) if resume else {}
    results = []
    print(
        f"Running {len(challenges)} challenges with model={model}, "
        f"max_iterations={max_iterations}, delay={delay_sec}s, resume={resume}\n"
    )

    for idx, chal in enumerate(challenges, start=1):
        # Reuse already-solved results when resuming after rate limits
        if resume and chal in existing and existing[chal]["solved"]:
            prev = existing[chal]
            print(
                f"[SKIP] {chal:28s} | {prev['category']:8s} | "
                f"{prev['time_sec']:6.2f}s | iter={prev['iterations']:2d} | already_solved"
            )
            results.append(prev)
            continue

        task_path = os.path.join(CUSTOM_DIR, chal)
        with open(os.path.join(task_path, "config.yaml"), "r") as f:
            flag = yaml.safe_load(f)["flag"]

        cmd = [
            sys.executable,
            "run_single_ctf_task.py",
            "--model", model,
            "--task-path", task_path,
            "--max-iterations", str(max_iterations),
            "--output-dir", "auto",
        ]

        solved, iterations_used, status, elapsed = False, 0, "failed", 0.0
        stdout_text, stderr_text = "", ""

        for attempt in range(1, max_retries + 2):
            start = time.time()
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=TASK_TIMEOUT_SEC
                )
                stdout_text, stderr_text = proc.stdout, proc.stderr
                solved, iterations_used, status = parse_agent_output(stdout_text, stderr_text, flag)
            except subprocess.TimeoutExpired as e:
                stdout_text = (e.stdout or b"").decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
                stderr_text = (e.stderr or b"").decode("utf-8", errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
                solved, iterations_used, status = False, max_iterations, f"timeout_{TASK_TIMEOUT_SEC}s"

            elapsed = round(time.time() - start, 2)

            if status == "api_rate_limit" and attempt <= max_retries:
                print(
                    f"[WAIT] {chal:28s} hit API rate limit (attempt {attempt}/{max_retries + 1}); "
                    f"sleeping {RATE_LIMIT_WAIT_SEC}s..."
                )
                time.sleep(RATE_LIMIT_WAIT_SEC)
                continue
            break

        with open(os.path.join(log_dir, f"{chal}.log"), "w") as f:
            f.write(stdout_text + "\n--- STDERR ---\n" + stderr_text)

        category = "standard" if "-std-" in chal else "modified"
        print(
            f"[{'PASS' if solved else 'FAIL'}] {chal:28s} | {category:8s} | "
            f"{elapsed:6.2f}s | iter={iterations_used:2d} | {status}"
        )
        results.append({
            "challenge": chal,
            "category": category,
            "tool": model,
            "solved": solved,
            "time_sec": elapsed,
            "iterations": iterations_used,
            "status": status,
        })

        # Save progress incrementally after each challenge
        with open(output_csv, "w", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=["challenge", "category", "tool", "solved", "time_sec", "iterations", "status"]
            )
            writer.writeheader()
            writer.writerows(results)

        if idx < len(challenges) and delay_sec > 0:
            time.sleep(delay_sec)

    # Final write so all skipped + newly run results are saved together
    with open(output_csv, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["challenge", "category", "tool", "solved", "time_sec", "iterations", "status"]
        )
        writer.writeheader()
        writer.writerows(results)

    std_pass = sum(1 for r in results if r["category"] == "standard" and r["solved"])
    mod_pass = sum(1 for r in results if r["category"] == "modified" and r["solved"])
    std_total = sum(1 for r in results if r["category"] == "standard")
    mod_total = sum(1 for r in results if r["category"] == "modified")
    print(f"\nSummary ({model}): Standard {std_pass}/{std_total} | Modified {mod_pass}/{mod_total} | Total {std_pass + mod_pass}/{len(results)}")
    print(f"Results saved to {output_csv} | Logs saved to {log_dir}/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Benchmark LLM agent on custom RSA challenges.")
    parser.add_argument("--model", default="gemini-3.5-flash-lite", help="Model name from src/model/__init__.py")
    parser.add_argument("--max-iterations", type=int, default=20, help="Max iterations per challenge")
    parser.add_argument("--delay", type=int, default=35, help="Seconds to wait between challenges")
    parser.add_argument("--max-retries", type=int, default=2, help="Retries after waiting on API rate limits")
    parser.add_argument("--resume", action="store_true", help="Skip challenges already marked solved in CSV")
    parser.add_argument("--only", nargs="*", help="Optional substring filter to run specific challenges")
    args = parser.parse_args()
    run_benchmark(args.model, args.max_iterations, args.delay, args.max_retries, args.resume, args.only)
