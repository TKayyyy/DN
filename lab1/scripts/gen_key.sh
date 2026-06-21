#!/usr/bin/env bash
set -euo pipefail

out="${1:-key.bin}"
bytes="${2:-32}"
echo "~~ Lab 1 Key Generator Ubuntu ~~"
dd if=/dev/urandom of="$out" bs="$bytes" count=1 status=none
echo "Bytes: $bytes"
echo "Saved: $out"
