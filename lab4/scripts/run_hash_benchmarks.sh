#!/usr/bin/env bash
set -euo pipefail

BUILD_DIR="${1:-lab4/build-release}"
INPUT_DIR="lab4/artifacts/benchmarks/input"
OUT_DIR="lab4/artifacts/benchmarks"
ROUNDS="${ROUNDS:-30}"
WARMUP="${WARMUP:-2}"

mkdir -p "$INPUT_DIR" "$OUT_DIR"

if [ ! -f "$INPUT_DIR/1MiB.bin" ]; then
  dd if=/dev/zero of="$INPUT_DIR/1MiB.bin" bs=1M count=1
fi
if [ ! -f "$INPUT_DIR/100MiB.bin" ]; then
  dd if=/dev/zero of="$INPUT_DIR/100MiB.bin" bs=1M count=100
fi

for algo in sha256 sha512 sha3-256 sha3-512; do
  for input in "$INPUT_DIR/1MiB.bin" "$INPUT_DIR/100MiB.bin"; do
    base="$(basename "$input" .bin)"
    "$BUILD_DIR/hashtool" bench --algo "$algo" --in "$input" --rounds "$ROUNDS" --warmup "$WARMUP" \
      > "$OUT_DIR/${algo}_${base}.csv"
  done
done

echo "Benchmark CSV files written to $OUT_DIR"
