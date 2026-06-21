#!/usr/bin/env python3
import csv
import io
import sys
from collections import defaultdict
from pathlib import Path


MODES = ["ecb", "cbc", "ofb", "cfb", "ctr", "xts", "ccm", "gcm"]
SIZES = [1, 4, 16, 256, 1024, 8192]


def load(path):
    rows = []
    if not path or not Path(path).exists():
        return rows
    with open(path, encoding="utf-8-sig") as f:
        content = "\n".join(line for line in f.read().splitlines() if line.strip())
    for row in csv.DictReader(io.StringIO(content)):
        if "kich_thuoc" in row and "che_do" in row:
            if row.get("thoi_gian_ma_hoa_ms") == "-":
                continue
            label = row["kich_thuoc"].strip()
            if label == "1 MiB":
                row["filesize_kb"] = 1024
            elif label == "8 MiB":
                row["filesize_kb"] = 8192
            else:
                row["filesize_kb"] = int(label.split()[0])
            row["mode"] = row["che_do"].lower()
            row["encrypt_time_ms"] = float(row["thoi_gian_ma_hoa_ms"])
            row["decrypt_time_ms"] = float(row["thoi_gian_giai_ma_ms"])
            row["encrypt_throughput_MBs"] = float(row["thong_luong_ma_hoa_MBs"])
            row["decrypt_throughput_MBs"] = float(row["thong_luong_giai_ma_MBs"])
        else:
            row["filesize_kb"] = int(float(row["filesize_kb"]))
        if "encrypt_time_ms" in row:
            row["encrypt_time_ms"] = float(row["encrypt_time_ms"])
            row["decrypt_time_ms"] = float(row["decrypt_time_ms"])
            row["encrypt_throughput_MBs"] = float(row["encrypt_throughput_MBs"])
            row["decrypt_throughput_MBs"] = float(row["decrypt_throughput_MBs"])
        else:
            # Backward compatibility for old encrypt-only CSV files.
            row["encrypt_time_ms"] = float(row["time_ms"])
            row["decrypt_time_ms"] = 0.0
            row["encrypt_throughput_MBs"] = float(row["throughput_MBs"])
            row["decrypt_throughput_MBs"] = 0.0
        rows.append(row)
    return rows


def mean(rows):
    data = defaultdict(lambda: defaultdict(list))
    for row in rows:
        key = (row["platform"], row["filesize_kb"], row["mode"])
        for metric in (
            "encrypt_time_ms",
            "decrypt_time_ms",
            "encrypt_throughput_MBs",
            "decrypt_throughput_MBs",
        ):
            data[key][metric].append(row[metric])
    result = {}
    for key, metrics in data.items():
        result[key] = {metric: sum(values) / len(values) for metric, values in metrics.items()}
    return result


def size_label(kb):
    if kb == 1024:
        return "1 MiB"
    if kb == 8192:
        return "8 MiB"
    return f"{kb} KiB"


def fmt(value):
    if value is None:
        return "-"
    return f"{value:.3f}"


def build_platform_table(platform, means):
    title = "Linux" if platform == "linux" else "Windows"
    lines = [f"## {title}", ""]
    lines.append("| Kich thuoc | Che do | Thoi gian Ma hoa (ms) | Thoi gian Giai ma (ms) | Thong luong Ma hoa (MB/s) | Thong luong Giai ma (MB/s) |")
    lines.append("|---|---|---:|---:|---:|---:|")
    for size in SIZES:
        for mode in MODES:
            row = means.get((platform, size, mode))
            lines.append(
                f"| {size_label(size)} | {mode.upper()} | "
                f"{fmt(None if row is None else row['encrypt_time_ms'])} | "
                f"{fmt(None if row is None else row['decrypt_time_ms'])} | "
                f"{fmt(None if row is None else row['encrypt_throughput_MBs'])} | "
                f"{fmt(None if row is None else row['decrypt_throughput_MBs'])} |"
            )
    lines.append("")
    return lines


def build_markdown(rows):
    means = mean(rows)
    lines = [
        "# Lab 1 Benchmark Summary",
        "",
        "Bang duoi day la gia tri trung binh tu CSV benchmark. Neu o nao la `-`, hay chay benchmark tren he dieu hanh do.",
        "",
    ]
    lines.extend(build_platform_table("linux", means))
    lines.extend(build_platform_table("windows", means))
    return "\n".join(lines) + "\n"


def write_summary_csv(path, rows):
    means = mean(rows)
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow([
            "platform",
            "kich_thuoc",
            "che_do",
            "thoi_gian_ma_hoa_ms",
            "thoi_gian_giai_ma_ms",
            "thong_luong_ma_hoa_MBs",
            "thong_luong_giai_ma_MBs",
        ])
        for platform in ("linux", "windows"):
            for size in SIZES:
                for mode in MODES:
                    row = means.get((platform, size, mode))
                    writer.writerow([
                        platform,
                        size_label(size),
                        mode.upper(),
                        fmt(None if row is None else row["encrypt_time_ms"]),
                        fmt(None if row is None else row["decrypt_time_ms"]),
                        fmt(None if row is None else row["encrypt_throughput_MBs"]),
                        fmt(None if row is None else row["decrypt_throughput_MBs"]),
                    ])


def main():
    if len(sys.argv) < 3:
        print("Usage: python3 scripts/summarize_benchmark.py <output.md> <csv1> [csv2 ...]")
        return 1
    out_path = Path(sys.argv[1])
    rows = []
    for csv_path in sys.argv[2:]:
        rows.extend(load(Path(csv_path)))
    markdown = build_markdown(rows)
    out_path.write_text(markdown, encoding="utf-8")
    csv_out_path = out_path.with_suffix(".csv")
    write_summary_csv(csv_out_path, rows)
    print(markdown)
    print(f"Benchmark table written to {out_path}")
    print(f"Benchmark CSV written to {csv_out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
