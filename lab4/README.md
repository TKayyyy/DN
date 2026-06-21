# Lab 4 - Hashing and PKI Utilities

This lab implements hash utilities, hashing known-answer tests, benchmarks, and X.509 helper code.

## Features

- Hashing suite built with Crypto++.
- OpenSSL-backed X.509 certificate helper.
- Hash known-answer test runner.
- Benchmark scripts and generated benchmark summaries.
- Unit test for the hashing suite.

## Dependencies

- CMake 3.15 or newer
- C++17 compiler
- Crypto++
- OpenSSL development headers and library

On MSYS2/MinGW:

```powershell
pacman -S --needed mingw-w64-x86_64-crypto++ mingw-w64-x86_64-openssl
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

Expected result: the hashing suite test passes.

## Example

```powershell
build\hashtool.exe --help
```

Generated build directories and benchmark temporary files are ignored by `.gitignore`.
