# Lab 5 - RSA-PSS and ECDSA Signatures

This lab implements digital signature tools using OpenSSL.

## Features

- RSA-PSS key generation, signing, and verification.
- ECDSA signing and verification.
- Batch verification support.
- Benchmark runner and plotting helpers.
- Tests for RSA-PSS, ECDSA, and batch verification.

## Dependencies

- CMake 3.16 or newer
- C++17 compiler
- OpenSSL development headers and library

On MSYS2/MinGW:

```powershell
pacman -S --needed mingw-w64-x86_64-openssl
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

Expected result: all 3 tests pass.

## Example

```powershell
build\sigtool.exe --help
```

OpenSSL 3.x may print deprecation warnings for low-level EC APIs; the current tests still pass.
Generated build directories and benchmark temporary files are ignored by `.gitignore`.
