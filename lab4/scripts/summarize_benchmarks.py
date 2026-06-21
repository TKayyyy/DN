#!/usr/bin/env python3
import argparse
import csv
import math
import statistics
from pathlib import Path


def summarize(csv_dir: Path):
    rows = []
    for path in sorted(csv_dir.glob("*.csv")):
        name = path.stem
        if "_" not in name:
            continue
        algo, size = name.rsplit("_", 1)

        values = []
        with path.open(newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                value = row.get("throughput_mib_s")
                if value:
                    values.append(float(value))

        if not values:
            continue

        n = len(values)
        mean = statistics.mean(values)
        median = statistics.median(values)
        std = statistics.stdev(values) if n > 1 else 0.0
        ci95 = 1.96 * std / math.sqrt(n) if n > 1 else 0.0

        rows.append({
            "Algorithm": algo,
            "Size": size,
            "Runs": n,
            "Mean MiB/s": mean,
            "Median MiB/s": median,
            "Std dev": std,
            "95% CI": ci95,
        })

    size_order = {"1MiB": 1, "100MiB": 2, "1GiB": 3}
    algo_order = {"sha256": 1, "sha512": 2, "sha3-256": 3, "sha3-512": 4}
    rows.sort(key=lambda r: (
        size_order.get(r["Size"], 99),
        algo_order.get(r["Algorithm"], 99),
        r["Algorithm"],
    ))
    return rows


def write_csv(rows, path: Path):
    fieldnames = [
        "Algorithm", "Size", "Runs", "Mean MiB/s",
        "Median MiB/s", "Std dev", "95% CI",
    ]
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "Algorithm": r["Algorithm"],
                "Size": r["Size"],
                "Runs": r["Runs"],
                "Mean MiB/s": f'{r["Mean MiB/s"]:.3f}',
                "Median MiB/s": f'{r["Median MiB/s"]:.3f}',
                "Std dev": f'{r["Std dev"]:.3f}',
                "95% CI": f'{r["95% CI"]:.3f}',
            })


def markdown_table(rows):
    lines = [
        "| Algorithm | Size | Runs | Mean MiB/s | Median MiB/s | Std dev | 95% CI |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append(
            f'| {r["Algorithm"]} | {r["Size"]} | {r["Runs"]} | '
            f'{r["Mean MiB/s"]:.3f} | {r["Median MiB/s"]:.3f} | '
            f'{r["Std dev"]:.3f} | {r["95% CI"]:.3f} |'
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(
        description="Summarize hashtool benchmark CSV files."
    )
    parser.add_argument(
        "--csv-dir",
        default="artifacts/benchmarks/csv",
        help="Directory containing benchmark CSV files.",
    )
    parser.add_argument(
        "--out-csv",
        default="artifacts/benchmarks/summary.csv",
        help="Output summary CSV path.",
    )
    parser.add_argument(
        "--out-md",
        default="artifacts/benchmarks/summary.md",
        help="Output summary Markdown path.",
    )
    args = parser.parse_args()

    rows = summarize(Path(args.csv_dir))
    if not rows:
        raise SystemExit(f"No benchmark rows found in {args.csv_dir}")

    out_csv = Path(args.out_csv)
    out_md = Path(args.out_md)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)

    write_csv(rows, out_csv)
    table = markdown_table(rows)
    out_md.write_text(table)

    print(f"Wrote {out_csv}")
    print(f"Wrote {out_md}")
    print()
    print(table, end="")


if __name__ == "__main__":
    main()
