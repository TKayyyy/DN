#!/usr/bin/env bash
set -euo pipefail

echo "~~ Lab 1 Benchmark Ubuntu ~~"
BUILD_DIR="${BUILD_DIR:-build-linux}"
AESTOOL="./${BUILD_DIR}/aestool"
echo "[1/5] Preparing folders"
mkdir -p artifacts/benchmarks/input artifacts/benchmarks/csv artifacts/benchmarks/tmp
csv="artifacts/benchmarks/csv/benchmark_results_linux.csv"
echo "mode,platform,filesize_kb,run_id,encrypt_time_ms,decrypt_time_ms,encrypt_throughput_MBs,decrypt_throughput_MBs" > "$csv"

echo "[2/5] Building"
cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR"

echo "[3/5] Generating keys and input files"
"$AESTOOL" keygen --out artifacts/benchmarks/key.bin
"$AESTOOL" keygen --out artifacts/benchmarks/xts_key.bin --xts

modes=(ecb cbc ofb cfb ctr xts ccm gcm)
sizes=(1 4 16 256 1024 8192)

for kb in "${sizes[@]}"; do
  dd if=/dev/zero of="artifacts/benchmarks/input/${kb}KiB.bin" bs=1024 count="$kb" status=none
done

now_ns() {
  python3 - <<'PY'
import time
print(time.perf_counter_ns())
PY
}

for mode in "${modes[@]}"; do
  echo "Mode: $mode"
  key="artifacts/benchmarks/key.bin"
  if [ "$mode" = "xts" ]; then key="artifacts/benchmarks/xts_key.bin"; fi
  for kb in "${sizes[@]}"; do
    in="artifacts/benchmarks/input/${kb}KiB.bin"
    out="artifacts/benchmarks/tmp/${mode}_${kb}.bin"
    recovered="artifacts/benchmarks/tmp/${mode}_${kb}_recovered.bin"
    extra=()
    if [ "$mode" = "ecb" ]; then extra=(--allow-ecb); fi
    if [ "$mode" = "gcm" ] || [ "$mode" = "ccm" ]; then extra=(--aead); fi

    # Warm-up outside the measured loop.
    rm -f nonce_history.db
    "$AESTOOL" encrypt --mode "$mode" --key "$key" --in "$in" --out "$out" "${extra[@]}" >/dev/null
    "$AESTOOL" decrypt --mode "$mode" --key "$key" --in "$out" --out "$recovered" "${extra[@]}" >/dev/null

    for run in $(seq 1 30); do
      rm -f nonce_history.db
      start=$(now_ns)
      "$AESTOOL" encrypt --mode "$mode" --key "$key" --in "$in" --out "$out" "${extra[@]}" >/dev/null
      mid=$(now_ns)
      "$AESTOOL" decrypt --mode "$mode" --key "$key" --in "$out" --out "$recovered" "${extra[@]}" >/dev/null
      end=$(now_ns)
      enc_ms=$(python3 - <<PY
print(($mid - $start) / 1_000_000)
PY
)
      dec_ms=$(python3 - <<PY
print(($end - $mid) / 1_000_000)
PY
)
      enc_mbps=$(python3 - <<PY
print(($kb / 1024) / (($enc_ms) / 1000))
PY
)
      dec_mbps=$(python3 - <<PY
print(($kb / 1024) / (($dec_ms) / 1000))
PY
)
      echo "$mode,linux,$kb,$run,$enc_ms,$dec_ms,$enc_mbps,$dec_mbps" >> "$csv"
    done
  done
done

echo "[5/5] Summarizing"
python3 scripts/summarize_benchmark.py artifacts/benchmarks/benchmark_summary_linux.md "$csv"
echo "Saved: $csv"
echo "Saved: artifacts/benchmarks/benchmark_summary_linux.md"
echo "Saved: artifacts/benchmarks/benchmark_summary_linux.csv"
