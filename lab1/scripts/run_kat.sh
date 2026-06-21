#!/usr/bin/env bash
set -euo pipefail

echo "~~ Lab 1 KAT Ubuntu ~~"
AESTOOL="${AESTOOL:-./build-linux/aestool}"
for f in tests/vectors/*.json; do
  echo
  echo "~~ Vector: $(basename "$f") ~~"
  "$AESTOOL" --kat "$f"
done
