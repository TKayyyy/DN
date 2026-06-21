import csv
import os
import sys
from collections import defaultdict

import matplotlib.pyplot as plt


def load_rows(path):
    for encoding in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            with open(path, newline="", encoding=encoding) as f:
                return list(csv.DictReader(f))
        except UnicodeDecodeError:
            continue
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def plot_metric(rows, metric, out_path, ylabel):
    groups = defaultdict(list)
    for row in rows:
        value = row.get(metric, "N/A")
        if value == "N/A" or value == "":
            continue
        label = f"{row['operation']}-{row['key_bits']}"
        groups[label].append((row["file_size"], float(value)))

    plt.figure(figsize=(10, 5))
    for label, values in groups.items():
        xs = [v[0] for v in values]
        ys = [v[1] for v in values]
        plt.plot(xs, ys, marker="o", label=label)
    plt.xlabel("File size")
    plt.ylabel(ylabel)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(out_path, dpi=160)
    plt.close()


def main():
    if len(sys.argv) != 3:
        print("Usage: python plot_benchmark.py benchmark.csv output_dir")
        return 2
    rows = load_rows(sys.argv[1])
    os.makedirs(sys.argv[2], exist_ok=True)
    plot_metric(rows, "throughput_mbps", os.path.join(sys.argv[2], "hybrid_throughput.png"), "Throughput MB/s")
    plot_metric(rows, "mean_ms", os.path.join(sys.argv[2], "latency_by_operation.png"), "Mean latency ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
