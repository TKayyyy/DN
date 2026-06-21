#!/usr/bin/env bash
set -euo pipefail

echo "~~ Installing liboqs on Ubuntu/Debian ~~"
echo "[1/4] Installing build dependencies"
sudo apt update
sudo apt install -y build-essential cmake ninja-build git

echo "[2/4] Downloading liboqs"
rm -rf /tmp/liboqs
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs

echo "[3/4] Building liboqs"
cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON
cmake --build /tmp/liboqs/build

echo "[4/4] Installing liboqs"
sudo cmake --install /tmp/liboqs/build
sudo ldconfig

echo "Installed: /usr/local"
