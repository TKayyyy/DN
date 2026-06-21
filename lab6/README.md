# Lab 6 - Post-Quantum KEM, Signatures, and Certificates

This lab implements post-quantum cryptography demos using liboqs.

## Features

- ML-KEM key encapsulation demo.
- ML-DSA signing and verification.
- Simple post-quantum certificate demo.
- Batch operations and benchmark runner.
- Tests for ML-KEM, ML-DSA, certificates, and batch workflows.

## Dependencies

- CMake 3.16 or newer
- C++17 compiler
- liboqs development headers and library

Install liboqs with one of the included scripts:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install_liboqs_windows.ps1
```

```sh
bash scripts/install_liboqs_linux.sh
```

## Build

```powershell
cmake -S . -B build -G "Unix Makefiles" -DCMAKE_CXX_COMPILER=C:/msys64/mingw64/bin/g++.exe -DOQS_ROOT=C:/path/to/liboqs/install
cmake --build build
```

## Test

```powershell
ctest --test-dir build --output-on-failure
```

## Example

```powershell
build\pqtool.exe --help
```

This lab cannot be built until liboqs is installed or `OQS_ROOT` points to an existing liboqs prefix.
Generated build directories and benchmark temporary files are ignored by `.gitignore`.
