#!/usr/bin/env python3
import csv
import io
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib.pyplot as plt


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        content = "\n".join(line for line in f.read().splitlines() if line.strip())
    rows = []
    for r in csv.DictReader(io.StringIO(content)):
        r["filesize_mb"] = int(float(r["filesize_mb"]))
        r["time_ms"] = float(r["time_ms"])
        r["throughput_MBs"] = float(r["throughput_MBs"])
        rows.append(r)
    return rows


def mean(rows, fields, value):
    d = defaultdict(list)
    for r in rows:
        d[tuple(r[f] for f in fields)].append(r[value])
    return {k: sum(v) / len(v) for k, v in d.items()}


def plot(rows, value, ylabel, title, out):
    means = mean(rows, ["operation", "filesize_mb"], value)
    sizes = sorted({s for _, s in means})
    ops = sorted({op for op, _ in means})
    fig, ax = plt.subplots(figsize=(9, 5))
    for op in ops:
        ax.plot(sizes, [means.get((op, s), 0) for s in sizes], marker="o", label=op)
    ax.set_xscale("log", base=10)
    ax.set_xlabel("File size (MiB)")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out, dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 scripts/plot_benchmark.py <benchmark.csv> <output_dir>")
        return 1
    rows = load(Path(sys.argv[1]))
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)
    plot(rows, "throughput_MBs", "Throughput (MB/s)", "AES-128-CTR throughput", out_dir / "throughput_by_size.png")
    plot(rows, "time_ms", "Latency (ms)", "AES-128-CTR latency", out_dir / "latency_by_size.png")
    print(f"Charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
