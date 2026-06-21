#!/usr/bin/env bash
set -euo pipefail

echo "~~ Lab 6 Benchmark Ubuntu ~~"
build_dir="${BUILD_DIR:-build-linux}"
echo "[1/4] Hardware and OS"
echo "CPU: $(lscpu | grep 'Model name' | sed 's/.*: *//' || true)"
echo "RAM: $(free -h | awk '/Mem:/ {print $2}' || true)"
echo "OS: $(uname -a)"
echo "Compiler: $(c++ --version | head -1)"
echo

echo "[2/4] Building"
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir"

echo "[3/4] Running benchmark"
mkdir -p bench
out="${BENCH_OUT:-bench/bench_report_linux.csv}"
"./${build_dir}/bench_runner" | tee "$out"

echo "[4/4] Done"
echo "Saved: $out"
