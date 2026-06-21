#!/usr/bin/env bash
set -euo pipefail
echo "~~ Lab 3 Build and Test Ubuntu ~~"
build_dir="${BUILD_DIR:-build-linux}"
echo "[1/3] Configuring"
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Release
echo "[2/3] Building"
cmake --build "$build_dir"
echo "[3/3] Testing"
ctest --test-dir "$build_dir" --output-on-failure
echo "Done"
