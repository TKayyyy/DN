#!/usr/bin/env python3
import csv
import io
import sys
from pathlib import Path

import matplotlib.pyplot as plt


SIZE_KIB = {
    "1 KiB": 1,
    "4 KiB": 4,
    "16 KiB": 16,
    "256 KiB": 256,
    "1 MiB": 1024,
    "8 MiB": 8192,
}


def load_rows(path):
    with open(path, encoding="utf-8-sig") as f:
        content = "\n".join(line for line in f.read().splitlines() if line.strip())
    rows = []
    for row in csv.DictReader(io.StringIO(content)):
        if row["thong_luong_ma_hoa_MBs"] == "-":
            continue
        rows.append(
            {
                "platform": row["platform"].strip().lower(),
                "size": row["kich_thuoc"].strip(),
                "size_kib": SIZE_KIB[row["kich_thuoc"].strip()],
                "mode": row["che_do"].strip().upper(),
                "enc_ms": float(row["thoi_gian_ma_hoa_ms"]),
                "dec_ms": float(row["thoi_gian_giai_ma_ms"]),
                "enc_mbs": float(row["thong_luong_ma_hoa_MBs"]),
                "dec_mbs": float(row["thong_luong_giai_ma_MBs"]),
            }
        )
    return rows


def plot_lines(rows, mode, metric, ylabel, title, out_path):
    filtered = [r for r in rows if r["mode"] == mode]
    platforms = ["linux", "windows"]
    fig, ax = plt.subplots(figsize=(10, 5.5))

    for platform in platforms:
        data = sorted((r for r in filtered if r["platform"] == platform), key=lambda r: r["size_kib"])
        ax.plot(
            [r["size_kib"] for r in data],
            [r[metric] for r in data],
            marker="o",
            linewidth=2,
            label=platform.capitalize(),
        )

    ax.set_xscale("log", base=2)
    ax.set_xlabel("File size")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.set_xticks([SIZE_KIB[s] for s in SIZE_KIB])
    ax.set_xticklabels(list(SIZE_KIB))
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) not in (3, 4):
        print("Usage: python3 scripts/plot_platform_compare_by_size.py <benchmark_summary.csv> <output_dir> [mode]")
        print("Example: python3 scripts/plot_platform_compare_by_size.py artifacts/benchmarks/benchmark_summary.csv artifacts/benchmarks/charts_compare_sizes CTR")
        return 1

    csv_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    mode = sys.argv[3].upper() if len(sys.argv) == 4 else "CTR"
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = load_rows(csv_path)
    modes = sorted({r["mode"] for r in rows})
    if mode not in modes:
        print(f"Mode {mode!r} not found. Available: {', '.join(modes)}")
        return 2

    safe_mode = mode.lower()
    plot_lines(
        rows,
        mode,
        "enc_mbs",
        "Throughput (MB/s)",
        f"{mode} encryption throughput: Linux vs Windows by file size",
        out_dir / f"{safe_mode}_encrypt_throughput_by_size.png",
    )
    plot_lines(
        rows,
        mode,
        "dec_mbs",
        "Throughput (MB/s)",
        f"{mode} decryption throughput: Linux vs Windows by file size",
        out_dir / f"{safe_mode}_decrypt_throughput_by_size.png",
    )
    plot_lines(
        rows,
        mode,
        "enc_ms",
        "Latency (ms)",
        f"{mode} encryption latency: Linux vs Windows by file size",
        out_dir / f"{safe_mode}_encrypt_latency_by_size.png",
    )
    plot_lines(
        rows,
        mode,
        "dec_ms",
        "Latency (ms)",
        f"{mode} decryption latency: Linux vs Windows by file size",
        out_dir / f"{safe_mode}_decrypt_latency_by_size.png",
    )
    print(f"Comparison-by-size charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
