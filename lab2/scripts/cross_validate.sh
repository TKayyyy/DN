#!/usr/bin/env bash
set -euo pipefail

echo "~~ Lab 2 Cross Validation ~~"
AESTOOL="${AESTOOL:-./build-linux/aestool}"

KEY_HEX="2b7e151628aed2a6abf7158809cf4f3c"
IV_HEX="f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
PLAINTEXT="Hello, this is a cross-validation test message!"

printf "%s" "$PLAINTEXT" > /tmp/lab2_msg.txt

"$AESTOOL" encrypt --mode ctr \
  --key-hex "$KEY_HEX" --iv-hex "$IV_HEX" \
  --in /tmp/lab2_msg.txt --out /tmp/lab2_ct_pure.bin

printf "%s" "$PLAINTEXT" | openssl enc -aes-128-ctr \
  -K "$KEY_HEX" -iv "$IV_HEX" -nosalt -nopad 2>/dev/null > /tmp/lab2_ct_openssl.bin

if cmp -s /tmp/lab2_ct_pure.bin /tmp/lab2_ct_openssl.bin; then
  echo "PASS - Cross-validation matched OpenSSL AES-128-CTR"
else
  echo "FAIL - Cross-validation outputs differ"
  echo "Pure C++:"
  xxd /tmp/lab2_ct_pure.bin | head
  echo "OpenSSL:"
  xxd /tmp/lab2_ct_openssl.bin | head
  exit 1
fi
