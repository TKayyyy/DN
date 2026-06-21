#!/usr/bin/env python3
import csv
import io
import sys
from pathlib import Path

import matplotlib.pyplot as plt


SIZE_ORDER = {"-": 0, "1KiB": 1, "16KiB": 2, "1MiB": 3, "8MiB": 4}


def load_rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        content = "\n".join(line for line in f.read().splitlines() if line.strip())
    rows = []
    for row in csv.DictReader(io.StringIO(content)):
        row["mean_ms"] = float(row["mean_ms"])
        row["ops_per_sec"] = float(row["ops_per_sec"])
        rows.append(row)
    return rows


def grouped_bar(rows, operations, metric, ylabel, title, out_file):
    filtered = [r for r in rows if r["operation"] in operations and r["size"] != "-"]
    if not filtered:
        return
    labels = sorted({f'{r["algorithm"]} {r["operation"]}' for r in filtered})
    sizes = sorted({r["size"] for r in filtered}, key=lambda s: SIZE_ORDER.get(s, 99))
    x = range(len(sizes))
    width = min(0.8 / max(len(labels), 1), 0.35)

    fig, ax = plt.subplots(figsize=(10, 5.5))
    for idx, label in enumerate(labels):
        algo, op = label.rsplit(" ", 1)
        values = []
        for size in sizes:
            match = next((r for r in filtered if r["algorithm"] == algo and r["operation"] == op and r["size"] == size), None)
            values.append(match[metric] if match else 0)
        offset = (idx - (len(labels) - 1) / 2) * width
        ax.bar([i + offset for i in x], values, width, label=label)

    ax.set_title(title)
    ax.set_xlabel("Message size")
    ax.set_ylabel(ylabel)
    ax.set_xticks(list(x))
    ax.set_xticklabels(sizes)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_file, dpi=180)
    plt.close(fig)


def simple_bar(rows, operations, metric, ylabel, title, out_file):
    filtered = [r for r in rows if r["operation"] in operations]
    labels = [f'{r["algorithm"]} {r["operation"]}' for r in filtered]
    values = [r[metric] for r in filtered]
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(labels, values)
    ax.set_title(title)
    ax.set_ylabel(ylabel)
    ax.tick_params(axis="x", rotation=20)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_file, dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 scripts/plot_bench.py <bench_report.csv> <output_dir>")
        return 1
    rows = load_rows(Path(sys.argv[1]))
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    grouped_bar(rows, ["sign", "verify"], "mean_ms", "Mean latency (ms)",
                "ML-DSA sign/verify latency", out_dir / "mldsa_latency.png")
    grouped_bar(rows, ["sign", "verify"], "ops_per_sec", "Operations per second",
                "ML-DSA sign/verify throughput", out_dir / "mldsa_ops.png")
    simple_bar(rows, ["encaps", "decaps"], "mean_ms", "Mean latency (ms)",
               "ML-KEM encaps/decaps latency", out_dir / "mlkem_latency.png")
    simple_bar(rows, ["encaps", "decaps"], "ops_per_sec", "Operations per second",
               "ML-KEM encaps/decaps throughput", out_dir / "mlkem_ops.png")
    print(f"Charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
