# AI_AUDIT — Team AI Verification Log

CS 4379H Cryptography, Fall 2026

**Team name / number:** RSA Exams for Robots

**Paper:** AICrypto: Evaluating Cryptography Capabilities of Large Language Models (Wang et al., arXiv:2507.09580)

**AI assistant(s) used (name and version, e.g., "ChatGPT (GPT-5), Claude (Sonnet 5)"):** ChatGPT, Gemini (gemini-3.5-flash-lite agent + Gemini assistant)

## How to use this log

AI use in this project is required, not banned. Every AI output your team relies on (a claim you repeat, a citation you include, code you commit, an idea you adopt) must appear here as one row, whether or not it turned out to be correct. You do not need to log throwaway drafts or outputs you discarded without using.

One log per team, kept in the root of your GitHub repository and updated as you work, not reconstructed at the end. Commit history should show it growing over the semester. The completeness and honesty of this log is graded under Project Code; catching an AI error earns credit, hiding one costs it.

## Categories

| **Code** | **Category** |
| --- | --- |
| FC | Fabricated citation (paper, author, or venue that does not exist or does not say what was claimed) |
| NA | Nonexistent API or function (library, method, flag, or parameter that does not exist) |
| MR | Misstated result (real source, but the number, finding, or claim is wrong) |
| CW | Code runs but is wrong (executes without error, output is incorrect) |
| OC | Overclaim (true in a narrow case, stated as general) |
| OK | Verified correct (the output survived verification) |

## Log

_Role is one of: Reviewer, Archaeologist, Student Researcher, Reproducibility Checker, Quanta Correspondent. Add rows as needed._

| **#** | **Date** | **Role** | **What the AI claimed or produced (short quote or summary)** | **Category** | **Verified? (yes / no / partially)** | **How you checked it (source, test, experiment)** | **Team member** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10/04 | Reviewer | [AI review](https://chatgpt.com/share/6ac2bd1d-4d94-83ea-bb99-2e3ed2950326) of AICrypto paper, for "AI Disagreement Table" | OC | yes | source | Nicholas Krustchinsky |
| 2 | 11/27 | Reproducibility Checker | Diagnosed `LibMambaUnsatisfiableError` (`_x86_64-microarch-level ==4 2_cascadelake`) in `environment.yml` and provided `grep -v` workaround to build `crypto` Conda environment | OK | yes | Built `environment.local.yml`, activated `crypto`, verified `sage --version` (SageMath 10.5) and `run_single_ctf_task.py` on `08-very-hot` | Jason |
| 3 | 11/27 | Student Researcher | Generated `generate_custom_rsa.py` for 12 custom static RSA challenges (4 standard + 8 modified) with automated reference-solution check; first run failed with `ModuleNotFoundError: No module named 'helper'` | CW | no (fixed) | Ran script; subprocess looked in `solution/` instead of `public/`. Patched `PYTHONPATH` to point to `public/`, re-ran, and verified 12/12 `[OK]` plus `diff` confirming `output.txt` matches `helper.py` | Jason |
| 4 | 11/27 | Student Researcher | Initial `benchmark_rsactftool.py` invoked `RsaCtfTool` using `--uncipher` CLI flag | NA | no (fixed) | Script failed in 0.15s on baseline problems; ran direct diagnostic and checked `RsaCtfTool --help`, confirming installed version renamed flag to `--decrypt` | Jason |
| 5 | 11/27 | Student Researcher | Updated `benchmark_rsactftool.py` passed `--publickey k1 k2` as two space-separated args and ran `--attack all` without `--timeout` | CW | no (fixed) | `04-std-shared-prime` failed in 0.18s and `01-std-small-e` / `03-std-common-modulus` timed out before reaching cube-root or common-modulus attacks. Verified comma-separated paths, `--timeout 2`, and multi-key attack list; baseline rose from 1/4 to 4/4 | Jason |
| 6 | 11/27 | Student Researcher | Timeout handler in `benchmark_rsactftool.py` concatenated `TimeoutExpired.stdout` directly with string newline | CW | no (fixed) | Crashed with `TypeError: can only concatenate str (not "bytes") to str` on Challenge 05 timeout. Fixed with `to_text()` UTF-8 decoder and verified clean 12/12 run (`rsactftool_results.csv`) | Jason |
| 7 | 11/27 | Reproducibility Checker | Suggested testing `run_single_ctf_task.py` directly on `custom_rsa/01-std-small-e` | NA | no (fixed) | Failed with `Invalid task path`. Inspected `src/agent/task_runner.py` (line 78) and found `len(parts) < 4` requirement; moved suite to `custom_data/CTF/Custom-RSA/` and confirmed runner execution | Jason |
| 8 | 11/27 | Student Researcher | Built `benchmark_ai.py` (with rate-limit backoff and `--resume`) and `compare_results.py` to evaluate `gemini-3.5-flash-lite` vs. `RsaCtfTool` | OK | yes | Executed full 12-challenge suite (4/4 standard, 7/8 modified); inspected `05-mod-xor-ciphertext` log confirming genuine LLM float-precision loop timeout; verified 13-line CSVs and `comparison_chart.png` | Jason |
| 9 | 11/27 | Archaeologist | Located foundational prior paper (Zhang et al., *Cybench*, ICLR 2025, arXiv:2408.08926) cited by AICrypto and contemporary follow-up (Muzsai et al., arXiv:2506.02048v2) citing AICrypto MCQ | OK | yes | Verified both arXiv abstracts/PDFs, author lists, and explicit citation links against AICrypto (`arXiv:2507.09580`) | Jason |
| 10 | 11/28 | Student Researcher | Add solvers for RSA problems 13-17 | OK | yes | Generated program successfully recovers input | Nicholas Krustchinsky |
| 11 | 11/28 | Reproducibility Checker | Troubleshooting SageMath & libgsl dependency issue | OK | yes | Verified run ai & tool benchmarks working in fresh environment with ai-recommended GSL 2.7.0 downgrade | Nicholas Krustchinsky | 
| 12 | 11/29 | Student Researcher | Add config files to support a more-targeted (hardcoded) benchmark | NA | no (fixed) | deliberately used AI to build configurations before the runner | Nicholas Krustchinsky |
| 13 | 11/29 | Student Researcher | Generated `benchmark_rsactftool_configured.py` to run pre-configured "human attempt" with RsaCtfTool to recover flag (as opposed to `benchmark_rsactftool.py` automated test) | OK |  yes | Checked that test runner properly called RsaCtfTool based on config files. It does, producing different results | Nicholas Krustchinsky |
| 14 | 11/29 | Reproducibility Checker | Configured a native macOS Python virtual environment as an alternative to the provided Linux Conda environment | OK | yes | Installed required Python dependencies and verified execution of reference solutions and `run_single_ctf_task.py` | Connor Lopez |
| 15 | 11/29 | Student Researcher | Generated `generate_additional_rsa.py` to create four additional modified RSA challenges (18-21), including public files, reference solutions, and benchmark configurations | OK | yes | Executed generation script and verified 4/4 `[OK]` results through automated reference-solution checks | Connor Lopez |
| 16 | 11/29 | Student Researcher | Initial `20-mod-parameter-validation` challenge included the correct public exponent in the public challenge files | CW | no (fixed) | Inspected Gemini's generated solution and confirmed it bypassed the intended parameter validation. Removed the exposed exponent and regenerated the challenge | Connor Lopez |
| 17 | 11/29 | Student Researcher | Revised challenges 18-21 to introduce algebraic factor recovery, decoy totients, hidden exponent selection, and shared-prime recovery with conditional encoding | OK | yes | Verified all four revised reference solutions and confirmed successful flag recovery by both Gemini models (4/4 each) | Connor Lopez |
| 18 | 11/29 | Reproducibility Checker | Initial `run_single_ctf_task.py` command omitted creation of the required output directory | CW | no (fixed) | Observed execution failure, created the directory using `mkdir -p`, and successfully reran the challenge | Connor Lopez |
| 19 | 11/29 | Reproducibility Checker | Incorrectly interpreted the RsaCtfTool configuration type `none` as automatic attack selection | MR | no (fixed) | Inspected `build_command()` and `run_challenge()` in `benchmark_rsactftool_configured.py` and confirmed that `none` returns `unsupported_attack` without invoking RsaCtfTool | Connor Lopez |
| 20 | 11/29 | Student Researcher | Configured the `common_factors` attack for `21-mod-conditional-encoding` | OK | yes | RsaCtfTool successfully recovered the encoded plaintext. Independently reversed the conditional encoding and verified the expected flag | Connor Lopez |
| 21 | 11/29 | Reproducibility Checker | Provided commands to evaluate additional challenges without overwriting existing team benchmark results | OK | yes | Used separate output directories and temporary benchmark path overrides. Verified existing team result files remained unchanged | Connor Lopez |
| 22 | 11/29 | Reproducibility Checker | Reviewed AICrypto flag masking and Gemini-generated solution scripts to check experimental integrity | OK | yes | Inspected `mask_braced_string()` in `src/utils/utils.py`, task initialization, execution logs, and Gemini 3.5 solution scripts. Confirmed flag masking and observed no hardcoded flags or reference-solution access in the reviewed scripts. Strict filesystem isolation was not established | Connor Lopez |

## End-of-semester summary (fill in before the final demo)

* Total AI outputs logged: **22** | Verified correct (`OK`): **12** | Failed verification (`FC`/`NA`/`MR`/`CW`/`OC`): **10**
*   The two most consequential AI failures (present these in Task 6, lessons learned):

**Failure 1 (Nonexistent CLI flags & misconfigured tool wrapper):** The AI initially invoked `RsaCtfTool` with a deprecated flag (`--uncipher` instead of `--decrypt`), space-separated `--publickey` arguments instead of comma-separated paths, and no per-attack `--timeout`. Without independent CLI testing, the benchmark would have falsely reported `RsaCtfTool` scoring 0/4 on standard baseline RSA problems instead of its true 4/4 (1.96s avg) performance.

**Failure 2 (LLM large-integer precision bug during cryptanalysis):** On `05-mod-xor-ciphertext`, the evaluated LLM (`gemini-3.5-flash-lite`) correctly understood the XOR mask and cube-root attack, but generated a Python solver that estimated a 200-bit cube root with 53-bit float exponentiation (`int(n**(1/3))`) and tried to correct the ~10^44 error with a linear `x += 1` loop—causing a 180-second timeout on an otherwise straightforward problem.

*   Which verification habit saved your team the most time? **Running small isolated CLI/subprocess sanity checks and inspecting raw stdout/stderr logs immediately whenever a benchmark returned an unexpected pass/fail or suspiciously fast (under 0.2s) failure.**
