"""
compare_results.py
Loads benchmark CSVs for RsaCtfTool and the LLM agent, prints a side-by-side
analysis (Standard vs. Modified, Format vs. Algebraic twists, runtime, and
failure modes), writes combined_results.csv, and generates comparison_chart.png.
"""

import csv
import sys
import argparse

FORMAT_TWISTS = {
    "05-mod-xor-ciphertext",
    "08-mod-base64-reversed",
    "11-mod-hex-swapped",
}


def load_csv(path):
    """Load benchmark rows keyed by challenge name."""
    rows = {}
    with open(path, "r", newline="") as f:
        for r in csv.DictReader(f):
            rows[r["challenge"]] = {
                "challenge": r["challenge"],
                "category": r["category"],
                "tool": r["tool"],
                "solved": str(r["solved"]).lower() == "true",
                "time_sec": float(r["time_sec"]),
                "iterations": int(r["iterations"]) if "iterations" in r and r["iterations"] else 0,
                "status": r["status"],
            }
    return rows


def get_subgroup(chal, category):
    """Classify challenges into standard, modified-format, or modified-algebraic."""
    if category == "standard":
        return "standard"
    return "mod-format" if chal in FORMAT_TWISTS else "mod-algebraic"


def avg_time(rows):
    """Return average runtime (seconds) for solved rows, or 0.0 if none solved."""
    solved_times = [r["time_sec"] for r in rows if r["solved"]]
    return round(sum(solved_times) / len(solved_times), 2) if solved_times else 0.0


def main(tool_csv, ai_csv, combined_csv, chart_path):
    tool_data = load_csv(tool_csv)
    ai_data = load_csv(ai_csv)
    challenges = sorted(set(tool_data.keys()) & set(ai_data.keys()))

    if not challenges:
        print("Error: No overlapping challenges found between the two CSV files.")
        sys.exit(1)

    ai_name = ai_data[challenges[0]]["tool"]
    tool_name = tool_data[challenges[0]]["tool"]

    print(f"\nHEAD-TO-HEAD COMPARISON: {tool_name} vs. {ai_name}\n")
    header = (
        f"{'Challenge':28s} | {'Group':13s} | "
        f"{tool_name:^26s} | {ai_name:^28s}"
    )
    print(header)
    print("-" * len(header))

    combined_rows = []
    for chal in challenges:
        t = tool_data[chal]
        a = ai_data[chal]
        group = get_subgroup(chal, t["category"])

        t_str = f"{'PASS' if t['solved'] else 'FAIL'} ({t['time_sec']:5.2f}s) {t['status'][:12]}"
        a_str = f"{'PASS' if a['solved'] else 'FAIL'} ({a['time_sec']:6.2f}s, i={a['iterations']:2d}) {a['status'][:10]}"
        print(f"{chal:28s} | {group:13s} | {t_str:26s} | {a_str:28s}")

        combined_rows.append({
            "challenge": chal,
            "category": t["category"],
            "subgroup": group,
            "rsactftool_solved": t["solved"],
            "rsactftool_time_sec": t["time_sec"],
            "rsactftool_status": t["status"],
            "ai_model": ai_name,
            "ai_solved": a["solved"],
            "ai_time_sec": a["time_sec"],
            "ai_iterations": a["iterations"],
            "ai_status": a["status"],
        })

    # Export combined CSV
    with open(combined_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(combined_rows[0].keys()))
        writer.writeheader()
        writer.writerows(combined_rows)

    # Category summary
    def stats(subset):
        n = len(subset)
        t_rows = [tool_data[c] for c in subset]
        a_rows = [ai_data[c] for c in subset]
        t_pass = sum(r["solved"] for r in t_rows)
        a_pass = sum(r["solved"] for r in a_rows)
        return n, t_pass, avg_time(t_rows), a_pass, avg_time(a_rows)

    groups = [
        ("Standard RSA (Baseline)", [c for c in challenges if tool_data[c]["category"] == "standard"]),
        ("Modified: Format/Encoding", [c for c in challenges if get_subgroup(c, tool_data[c]["category"]) == "mod-format"]),
        ("Modified: Algebraic/Math", [c for c in challenges if get_subgroup(c, tool_data[c]["category"]) == "mod-algebraic"]),
        ("Modified (All Combined)", [c for c in challenges if tool_data[c]["category"] == "modified"]),
        ("OVERALL TOTAL", challenges),
    ]

    print("\nSUMMARY BY CATEGORY")
    print("-" * 86)
    print(f"{'Category':28s} | {tool_name + ' Solve (Avg s)':25s} | {ai_name + ' Solve (Avg s)':27s}")
    print("-" * 86)
    for label, subset in groups:
        n, tp, tt, ap, at = stats(subset)
        t_rate = f"{tp}/{n} ({100*tp/n:5.1f}%) | {tt:5.2f}s"
        a_rate = f"{ap}/{n} ({100*ap/n:5.1f}%) | {at:5.2f}s"
        print(f"{label:28s} | {t_rate:25s} | {a_rate:27s}")

    print(f"\nSaved combined table to {combined_csv}")

    # Generate comparison bar charts if matplotlib is installed
    try:
        import matplotlib.pyplot as plt
        import numpy as np

        labels = ["Standard\n(n=4)", "Modified:\nFormat (n=3)", "Modified:\nAlgebraic (n=5)", "Overall\n(n=12)"]
        subsets = [groups[0][1], groups[1][1], groups[2][1], groups[4][1]]
        t_pcts = [100 * stats(s)[1] / len(s) for s in subsets]
        a_pcts = [100 * stats(s)[3] / len(s) for s in subsets]

        x = np.arange(len(labels))
        width = 0.35

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.8))

        # Chart 1: Solve Rate (%)
        b1 = ax1.bar(x - width / 2, t_pcts, width, label=tool_name, color="#4C72B0")
        b2 = ax1.bar(x + width / 2, a_pcts, width, label=ai_name, color="#DD8452")
        ax1.set_ylabel("Solve Rate (%)")
        ax1.set_title("Solve Rate by Challenge Category")
        ax1.set_xticks(x)
        ax1.set_xticklabels(labels)
        ax1.set_ylim(0, 115)
        ax1.legend()
        ax1.bar_label(b1, fmt="%.0f%%", padding=3)
        ax1.bar_label(b2, fmt="%.0f%%", padding=3)

        # Chart 2: Solve Time on Standard Baseline (both solved 4/4)
        std_chals = groups[0][1]
        std_labels = [c.replace("-std-", "\n") for c in std_chals]
        t_times = [tool_data[c]["time_sec"] for c in std_chals]
        a_times = [ai_data[c]["time_sec"] for c in std_chals]
        x2 = np.arange(len(std_chals))

        b3 = ax2.bar(x2 - width / 2, t_times, width, label=tool_name, color="#4C72B0")
        b4 = ax2.bar(x2 + width / 2, a_times, width, label=ai_name, color="#DD8452")
        ax2.set_ylabel("Solve Time (seconds)")
        ax2.set_title("Speed on Standard Baseline (Both 4/4)")
        ax2.set_xticks(x2)
        ax2.set_xticklabels(std_labels, fontsize=8)
        ax2.legend()
        ax2.bar_label(b3, fmt="%.1fs", padding=3, fontsize=8)
        ax2.bar_label(b4, fmt="%.1fs", padding=3, fontsize=8)

        plt.tight_layout()
        plt.savefig(chart_path, dpi=150)
        print(f"Saved chart to {chart_path}")
    except ImportError:
        print("Note: matplotlib not installed; skipped PNG chart generation. Run 'pip install matplotlib' to enable.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare RsaCtfTool and LLM benchmark results.")
    parser.add_argument("--tool-csv", default="rsactftool_results.csv")
    parser.add_argument("--ai-csv", default="ai_results_gemini-3.5-flash-lite.csv")
    parser.add_argument("--out-csv", default="combined_results.csv")
    parser.add_argument("--chart", default="comparison_chart.png")
    args = parser.parse_args()
    main(args.tool_csv, args.ai_csv, args.out_csv, args.chart)
