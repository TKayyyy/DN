# Lab 3 - RSA-OAEP and Hybrid Encryption

This lab implements RSA-OAEP and hybrid encryption using OpenSSL.

## Features

- RSA key generation and key metadata.
- RSA-OAEP encryption and decryption.
- Hybrid envelope encryption for larger payloads.
- Negative tests for tampered data and wrong keys.
- Benchmark scripts and plotting helpers.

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
build\rsatool.exe --help
```

Generated build directories and benchmark temporary files are ignored by `.gitignore`.
