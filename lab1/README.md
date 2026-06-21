# Lab 1 - AES Modes with Crypto++

This lab implements an AES command line tool using Crypto++.

## Features

- AES modes: ECB, CBC, CFB, OFB, CTR, XTS, CCM, and GCM.
- JSON sidecar metadata for IV/nonce, AEAD tag, AAD, and output encoding.
- Misuse checks for ECB and nonce reuse.
- NIST known-answer tests and negative tests.
- Benchmark scripts and plotting helpers.

## Dependencies

- CMake 3.16 or newer
- C++17 compiler
- Crypto++

On MSYS2/MinGW:

```powershell
pacman -S --needed mingw-w64-x86_64-crypto++
```

## Build

```powershell
cmake -S . -B build -G "Unix Makefiles" -DCMAKE_CXX_COMPILER=C:/msys64/mingw64/bin/g++.exe
cmake --build build
```

## Test

```powershell
ctest --test-dir build --output-on-failure
```

Expected result: all 9 tests pass.

## Example

```powershell
build\aestool.exe keygen --out artifacts\keys\key.bin
build\aestool.exe encrypt --mode gcm --text hello --key artifacts\keys\key.bin --out artifacts\cipher\hello.bin --aead
build\aestool.exe decrypt --mode gcm --in artifacts\cipher\hello.bin --key artifacts\keys\key.bin --out artifacts\recovered\hello.txt --aead
```

Generated build directories and benchmark temporary input files are ignored by `.gitignore`.
