#!/usr/bin/env python3
import csv
import io
import sys
from pathlib import Path

import matplotlib.pyplot as plt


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
                "mode": row["che_do"].strip(),
                "enc_ms": float(row["thoi_gian_ma_hoa_ms"]),
                "dec_ms": float(row["thoi_gian_giai_ma_ms"]),
                "enc_mbs": float(row["thong_luong_ma_hoa_MBs"]),
                "dec_mbs": float(row["thong_luong_giai_ma_MBs"]),
            }
        )
    return rows


def grouped_bars(rows, size, metric, ylabel, title, out_path):
    filtered = [r for r in rows if r["size"] == size]
    modes = sorted({r["mode"] for r in filtered})
    platforms = ["linux", "windows"]
    values = {(r["platform"], r["mode"]): r[metric] for r in filtered}

    x = list(range(len(modes)))
    width = 0.36
    fig, ax = plt.subplots(figsize=(10.5, 5.5))
    for idx, platform in enumerate(platforms):
        offset = (idx - 0.5) * width
        ax.bar(
            [i + offset for i in x],
            [values.get((platform, mode), 0) for mode in modes],
            width,
            label=platform.capitalize(),
        )

    ax.set_title(title)
    ax.set_xlabel(f"AES mode ({size})")
    ax.set_ylabel(ylabel)
    ax.set_xticks(x)
    ax.set_xticklabels(modes)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=180)
    plt.close(fig)


def main():
    if len(sys.argv) not in (3, 4):
        print("Usage: python3 scripts/plot_platform_compare.py <benchmark_summary.csv> <output_dir> [size]")
        print("Example: python3 scripts/plot_platform_compare.py artifacts/benchmarks/benchmark_summary.csv artifacts/benchmarks/charts_compare '8 MiB'")
        return 1

    csv_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    size = sys.argv[3] if len(sys.argv) == 4 else "8 MiB"
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = load_rows(csv_path)
    sizes = sorted({r["size"] for r in rows})
    if size not in sizes:
        print(f"Size {size!r} not found. Available: {', '.join(sizes)}")
        return 2

    safe_size = size.replace(" ", "_").replace("/", "_")
    grouped_bars(
        rows,
        size,
        "enc_mbs",
        "Throughput (MB/s)",
        f"AES encryption throughput: Linux vs Windows ({size})",
        out_dir / f"compare_encrypt_throughput_{safe_size}.png",
    )
    grouped_bars(
        rows,
        size,
        "dec_mbs",
        "Throughput (MB/s)",
        f"AES decryption throughput: Linux vs Windows ({size})",
        out_dir / f"compare_decrypt_throughput_{safe_size}.png",
    )
    grouped_bars(
        rows,
        size,
        "enc_ms",
        "Latency (ms)",
        f"AES encryption latency: Linux vs Windows ({size})",
        out_dir / f"compare_encrypt_latency_{safe_size}.png",
    )
    grouped_bars(
        rows,
        size,
        "dec_ms",
        "Latency (ms)",
        f"AES decryption latency: Linux vs Windows ({size})",
        out_dir / f"compare_decrypt_latency_{safe_size}.png",
    )
    print(f"Comparison charts written to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
