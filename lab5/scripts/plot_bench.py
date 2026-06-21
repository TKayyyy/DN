#!/usr/bin/env python3
import csv
import io
import sys
from pathlib import Path

import matplotlib.pyplot as plt


SIZE_ORDER = {"-": 0, "1KiB": 1, "16KiB": 2, "1MiB": 3, "8MiB": 4}


def load_rows(csv_path):
    rows = []
    with open(csv_path, newline="", encoding="utf-8-sig") as f:
        content = "\n".join(line for line in f.read().splitlines() if line.strip())
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            if not row.get("size") or row["size"] == "-":
                continue
            row["mean_ms"] = float(row["mean_ms"])
            row["ops_per_sec"] = float(row["ops_per_sec"])
            rows.append(row)
    return rows


def plot_metric(rows, operation, metric, ylabel, title, out_path):
    filtered = [r for r in rows if r["operation"] == operation]
    algorithms = sorted({r["algorithm"] for r in filtered})
    sizes = sorted({r["size"] for r in filtered}, key=lambda s: SIZE_ORDER.get(s, 99))

    x = range(len(sizes))
    width = 0.35 if len(algorithms) <= 2 else 0.25

    fig, ax = plt.subplots(figsize=(9, 5))
    for idx, algo in enumerate(algorithms):
        values = []
        for size in sizes:
            match = next((r for r in filtered if r["algorithm"] == algo and r["size"] == size), None)
            values.append(match[metric] if match else 0)
        offset = (idx - (len(algorithms) - 1) / 2) * width
        ax.bar([i + offset for i in x], values, width, label=algo)

    ax.set_title(title)
    ax.set_xlabel("Message size")
    ax.set_ylabel(ylabel)
    ax.set_xticks(list(x))
    ax.set_xticklabels(sizes)
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 scripts/plot_bench.py <bench_report.csv> <output_dir>")
        return 1

    csv_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = load_rows(csv_path)
    if not rows:
        print(f"No benchmark rows found in {csv_path}")
        return 1

    plot_metric(
        rows,
        "sign",
        "mean_ms",
        "Mean latency (ms)",
        "Sign latency by message size",
        out_dir / "sign_latency.png",
    )
    plot_metric(
        rows,
        "verify",
        "mean_ms",
        "Mean latency (ms)",
        "Verify latency by message size",
        out_dir / "verify_latency.png",
    )
    plot_metric(
        rows,
        "sign",
        "ops_per_sec",
        "Operations per second",
        "Sign throughput by message size",
        out_dir / "sign_ops.png",
    )
    plot_metric(
        rows,
        "verify",
        "ops_per_sec",
        "Operations per second",
        "Verify throughput by message size",
        out_dir / "verify_ops.png",
    )

    print(f"Charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
