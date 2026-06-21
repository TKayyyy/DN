# Lab 2 - AES-128 and CTR Mode

This lab contains a pure C++ AES-128 implementation and CTR mode file tool.

## Features

- AES-128 core implementation without external crypto libraries.
- CTR mode encryption and decryption.
- File input/output helpers and encoding helpers.
- XTS demonstration code for the bonus part.
- Unit tests for AES core, CTR mode, and negative cases.

## Dependencies

- CMake 3.16 or newer
- C++17 compiler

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
build\aestool.exe --help
```

Generated build directories and benchmark temporary files are ignored by `.gitignore`.
