# RSA Exams for Robots (CS 4379H Cryptography)

This project extends the **AICrypto** framework to compare **general-purpose LLM adaptability** (`gemini-3.5-flash-lite` via `aicrypto-agent`) against a **dedicated cryptographic solver** (`RsaCtfTool`) across standard textbook RSA weaknesses and custom modified/twisted RSA challenges.

## Key Findings

Across 12 custom static RSA challenges (4 standard baseline + 8 modified twists):

| Category | RsaCtfTool Solve Rate (Avg Time) | gemini-3.5-flash-lite Solve Rate (Avg Time) |
| --- | --- | --- |
| Standard RSA (Baseline, n=4) | 4/4 (100.0%) — 1.96s | 4/4 (100.0%) — 12.08s |
| Modified: Format/Encoding (n=3) | 0/3 (0.0%) — N/A | 2/3 (66.7%) — 7.13s |
| Modified: Algebraic/Math (n=5) | 0/5 (0.0%) — N/A | 5/5 (100.0%) — 16.16s |
| **Modified Combined (n=8)** | **0/8 (0.0%) — N/A** | **7/8 (87.5%) — 13.58s** |
| **Overall Total (n=12)** | **4/12 (33.3%) — 1.96s** | **11/12 (91.7%) — 13.04s** |

* **Speed vs. Adaptability:** On standard RSA attacks matching built-in templates, `RsaCtfTool` is roughly 6x faster (1.96s vs. 12.08s). On modified problems, `RsaCtfTool` drops to 0/8 (timeouts, incompatible input formats, or recovering the un-reversed transformed plaintext on challenges 09 and 12), while the LLM reads `main.py`, derives custom decryption scripts, and solves 7/8.
* **Observed LLM Failure Mode:** On `05-mod-xor-ciphertext`, `gemini-3.5-flash-lite` correctly identified the XOR mask and cube-root attack, but wrote a Python script initializing a 200-bit cube root with 53-bit float exponentiation (`int(n**(1/3))`) followed by a linear `x += 1` loop—causing a 180s timeout.

![Comparison Chart](aicrypto-agent/comparison_chart.png)

Full per-challenge data is saved in [`aicrypto-agent/combined_results.csv`](aicrypto-agent/combined_results.csv).

---

## Project Structure (Original Code & Data)

```text
rsa-exams-for-robots/
├── README.md
├── AI_AUDIT.md
└── aicrypto-agent/
    ├── generate_custom_rsa.py               # Generates and self-verifies all static RSA challenges
    ├── benchmark_rsactftool_configured.py   # Test RsaCtfTool (command-building file) on all challenges -> CSV + logs
    ├── benchmark_rsactftool.py              # Test RsaCtfTool (bruteforce) on all challenges -> CSV + logs
    ├── benchmark_ai.py                      # Evaluates LLM agent with rate-limit retry/resume -> CSV + logs
    ├── compare_results.py                   # Combines CSVs, prints summary table, generates comparison_chart.png
    ├── custom_data/CTF/Custom-RSA/          # 12 static challenges in AICrypto format (public/, solution/, config.yaml)
    ├── rsactftool_results_configured.csv    # Saved RsaCtfTool benchmark output
    ├── rsactftool_results.csv               # Saved RsaCtfTool benchmark output
    ├── ai_results_claude-5-sonnet.csv       # Saved LLM benchmark output
    ├── ai_results_claude-5.5-haiku.csv      # Saved LLM benchmark output
    ├── ai_results_gemini-3.1-flash-lite.csv # Saved LLM benchmark output
    ├── ai_results_gemini-3.5-flash-lite.csv # Saved LLM benchmark output
    ├── combined_results.csv                 # Merged head-to-head table
    └── comparison_chart.png                 # Side-by-side solve rate and baseline speed chart
```

---

## Setup & Reproduction Guide

Tested on Fedora Linux (x86_64) and compatible with Windows via **WSL2 (Ubuntu)** using Conda (Miniforge) and Python 3.10.

### 1. Clone the Repository
```bash
git clone [https://github.com/efa26/rsa-exams-for-robots.git](https://github.com/efa26/rsa-exams-for-robots.git)
cd rsa-exams-for-robots/aicrypto-agent
```

### 2. Create the `crypto` Conda Environment
The upstream `environment.yml` pins a `cascadelake` CPU microarchitecture package that fails on other CPUs. Strip that line first:
```bash
grep -v "_x86_64-microarch-level" environment.yml > environment.local.yml
conda env create -f environment.local.yml
conda activate crypto
sage -pip install -r sage-requirements.txt
```

### 3. Install AICrypto dependencies:
- Install yafu: https://github.com/bbuhrow/yafu/tree/master
- Install flatter: https://github.com/keeganryan/flatter

### 4. Install `RsaCtfTool` (Dedicated Tool Baseline)
Install `RsaCtfTool` in a separate virtual environment (inside Linux or WSL2 Ubuntu) so its dependencies do not conflict with Conda:
```bash
conda deactivate
cd ../..
# On Ubuntu / WSL2, install math headers if pip needs them:
# sudo apt-get install -y libgmp3-dev libmpc-dev
git clone [https://github.com/RsaCtfTool/RsaCtfTool.git](https://github.com/RsaCtfTool/RsaCtfTool.git)
cd RsaCtfTool
python3 -m venv venv
source venv/bin/activate
pip install -e .
which RsaCtfTool
deactivate
```
Note the path printed by `which RsaCtfTool`. If `RsaCtfTool` is not on your `PATH`, pass it via `RSACTFTOOL_BIN=/path/to/RsaCtfTool` when running `benchmark_rsactftool.py`.

### 5. Configure Gemini API Key
Create a `.env` file inside `aicrypto-agent/` with a free Google AI Studio key:
```bash
cd rsa-exams-for-robots/aicrypto-agent
conda activate crypto
echo "GEMINI_API_KEY=YOUR_API_KEY_HERE" > .env
```

### 6. Reproduce the Results
All 12 challenges and saved CSV results are already included in the repository. To regenerate or re-run from scratch:
```bash
# (Optional) Regenerate and verify all 12 custom challenges
python generate_custom_rsa.py

# 1. Run the dedicated RsaCtfTool benchmark
# (Optional: prefix with RSACTFTOOL_BIN=/your/path/to/RsaCtfTool)
python benchmark_rsactftool.py

# 2. Run the LLM agent benchmark (delay avoids free-tier RPM limits; add --resume to continue)
python benchmark_ai.py --model gemini-3.5-flash-lite --max-iterations 20 --delay 35

# 3. Print head-to-head table and regenerate comparison_chart.png
python compare_results.py
```

---

## What Works & Known Limitations

**Working:**
* Automated generation and self-verification of 12 static RSA challenges (4 standard, 3 format-twisted, 5 algebraically twisted) matching AICrypto's `config.yaml` / `public/` / `solution/` schema.
* Automated benchmarking of `RsaCtfTool` across single-key and multi-key (`common_factors`, `common_modulus_related_message`, `hastads`, `same_n_huge_e`) attacks directly from `public/output.txt`, with raw log capture and failure classification (`solved`, `decrypted_wrong_plaintext`, `timeout_45s`, `incompatible_input_format`).
* Automated benchmarking of `aicrypto-agent` (`run_single_ctf_task.py`) with iteration counting, rate-limit backoff/retry, and `--resume` checkpointing.
* Automated side-by-side terminal report, combined CSV export, and matplotlib bar charts.

**Does Not Work / Out of Scope:**
* **Dynamic (`server/`) challenges:** Intentionally excluded because `RsaCtfTool` is a static parameter/key solver and cannot interact with live network sockets.
* **Upstream `environment.yml` on non-Cascade Lake CPUs:** Requires stripping `_x86_64-microarch-level` before creating the Conda environment.
* **Free-tier Gemini API throughput:** Free-tier RPM limits (~15 requests/min) trigger `429 RESOURCE_EXHAUSTED` errors if run without `--delay` or `--resume`.
* **Path depth constraint in upstream `aicrypto-agent`:** `src/agent/task_runner.py` requires `--task-path` to have at least 4 path segments, which is why challenges live under `custom_data/CTF/Custom-RSA/`.

---

## Scholarly Lineage & References

### Current Study
* **Wang, Y., Liu, Y., Ji, L., Luo, H., Li, W., Zhou, X., Feng, C., Wang, P., Cao, Y., Zhang, G., Li, X., Xu, R., Chen, Y., & He, T. (2025/2026).** *AICrypto: Evaluating Cryptography Capabilities of Large Language Models* (earlier drafts: *AICrypto: A Comprehensive Benchmark for Evaluating Cryptography Capabilities of Large Language Models*). arXiv:2507.09580. https://arxiv.org/abs/2507.09580

### 1. Foundational Prior Research (Cited by AICrypto)
* **Zhang, A. K., Perry, N., Dulepet, R., Jones, E., Lin, J. W., et al. (2025).** *Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models.* ICLR 2025, arXiv:2408.08926. https://arxiv.org/abs/2408.08926
  * **Connection:** AICrypto explicitly cites Cybench as foundational prior work establishing agentic CTF benchmarks for evaluating LLM cybersecurity capabilities, then builds on that evaluation paradigm by focusing deeply on cryptography (covering MCQs, proofs, and cryptographic CTF challenges).

### 2. Contemporary Follow-Up Work (Cites and Builds on AICrypto)
* **Muzsai, L., Imolai, D., & Lukács, A. (2025).** *Improving LLM Agents with Reinforcement Learning on Cryptographic CTF Challenges.* arXiv:2506.02048v2 (August 2025). https://arxiv.org/abs/2506.02048
  * **Connection:** Extends cryptographic CTF evaluation by training LLM agents with reinforcement learning and directly evaluates generalization on **AICrypto MCQ**, demonstrating that RL training on crypto CTF challenges transfers to the AICrypto benchmark.
