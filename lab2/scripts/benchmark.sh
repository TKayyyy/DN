#!/usr/bin/env bash
set -euo pipefail

runs="${RUNS:-30}"
full="${FULL:-0}"
build_dir="${BUILD_DIR:-build-linux}"
aestool="./${build_dir}/aestool"

echo "~~ Lab 2 Benchmark Ubuntu ~~"
echo "[1/4] Preparing folders"
mkdir -p artifacts/benchmarks/input artifacts/benchmarks/csv
csv="artifacts/benchmarks/csv/benchmark_results_linux.csv"
echo "platform,filesize_mb,run_id,operation,time_ms,throughput_MBs" > "$csv"

echo "[2/4] Building"
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir"
echo "[3/4] Running CTR benchmark"
"$aestool" keygen --key-out artifacts/benchmarks/key.bin --iv-out artifacts/benchmarks/iv.bin

sizes=(1 100)
if [ "$full" = "1" ]; then
  sizes+=(1024)
fi

for mb in "${sizes[@]}"; do
  echo "~~ Size ${mb} MiB ~~"
  dd if=/dev/zero of="artifacts/benchmarks/input/${mb}MiB.bin" bs=1M count="$mb" status=none
  "$aestool" encrypt --mode ctr --key artifacts/benchmarks/key.bin --iv artifacts/benchmarks/iv.bin --in "artifacts/benchmarks/input/${mb}MiB.bin" --out "artifacts/benchmarks/tmp_decrypt_${mb}.bin.seed" >/dev/null
  for op in encrypt decrypt; do
    echo "  $op ($runs runs)"
    for run in $(seq 1 "$runs"); do
      in="artifacts/benchmarks/input/${mb}MiB.bin"
      out="artifacts/benchmarks/tmp_${op}_${mb}.bin"
      if [ "$op" = "decrypt" ]; then
        in="artifacts/benchmarks/tmp_decrypt_${mb}.bin.seed"
      fi
      start=$(python3 - <<'PY'
import time
print(time.perf_counter_ns())
PY
)
      "$aestool" "$op" --mode ctr --key artifacts/benchmarks/key.bin --iv artifacts/benchmarks/iv.bin --in "$in" --out "$out" >/dev/null
      end=$(python3 - <<'PY'
import time
print(time.perf_counter_ns())
PY
)
      ms=$(python3 - <<PY
print(($end - $start) / 1_000_000)
PY
)
      mbps=$(python3 - <<PY
print($mb / (($ms) / 1000))
PY
)
      echo "linux,$mb,$run,$op,$ms,$mbps" >> "$csv"
    done
  done
done

echo "[4/4] Done"
echo "Saved: $csv"
