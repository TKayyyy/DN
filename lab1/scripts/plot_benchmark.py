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
        r["filesize_kb"] = int(float(r["filesize_kb"]))
        if "encrypt_throughput_MBs" in r:
            r["throughput_MBs"] = float(r["encrypt_throughput_MBs"])
            r["time_ms"] = float(r["encrypt_time_ms"])
        else:
            r["throughput_MBs"] = float(r["throughput_MBs"])
            r["time_ms"] = float(r["time_ms"])
        rows.append(r)
    return rows


def mean_by(rows, key_fields, value):
    data = defaultdict(list)
    for r in rows:
        data[tuple(r[k] for k in key_fields)].append(r[value])
    return {k: sum(v) / len(v) for k, v in data.items()}


def plot_throughput(rows, out_dir):
    means = mean_by(rows, ["mode", "filesize_kb"], "throughput_MBs")
    modes = sorted({m for m, _ in means})
    sizes = sorted({s for _, s in means})
    fig, ax = plt.subplots(figsize=(10, 5.5))
    for mode in modes:
        ax.plot(sizes, [means.get((mode, s), 0) for s in sizes], marker="o", label=mode)
    ax.set_xscale("log", base=2)
    ax.set_xlabel("File size (KiB)")
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("AES mode throughput by file size")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "throughput_by_size.png", dpi=180)
    plt.close(fig)


def plot_latency(rows, out_dir):
    means = mean_by(rows, ["mode", "filesize_kb"], "time_ms")
    modes = sorted({m for m, _ in means})
    sizes = sorted({s for _, s in means})
    fig, ax = plt.subplots(figsize=(10, 5.5))
    for mode in modes:
        ax.plot(sizes, [means.get((mode, s), 0) for s in sizes], marker="o", label=mode)
    ax.set_xscale("log", base=2)
    ax.set_xlabel("File size (KiB)")
    ax.set_ylabel("Latency (ms)")
    ax.set_title("AES mode latency by file size")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "latency_by_size.png", dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 scripts/plot_benchmark.py <benchmark.csv> <output_dir>")
        return 1
    rows = load(Path(sys.argv[1]))
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)
    plot_throughput(rows, out_dir)
    plot_latency(rows, out_dir)
    print(f"Charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
