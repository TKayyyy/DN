@echo off
setlocal

echo ~~ Lab 5 Benchmark ~~
echo [1/4] Hardware and OS
wmic cpu get Name /value | findstr "Name"
wmic OS get Caption /value | findstr "Caption"
echo.

echo [2/4] Building
cmake -S . -B build -G "MinGW Makefiles" ^
  -DOPENSSL_ROOT_DIR=D:\DOWNLOAD\msys64\mingw64 ^
  -DOPENSSL_INCLUDE_DIR=D:\DOWNLOAD\msys64\mingw64\include ^
  -DOPENSSL_CRYPTO_LIBRARY=D:\DOWNLOAD\msys64\mingw64\lib\libcrypto.dll.a
if errorlevel 1 exit /b 1
cmake --build build
if errorlevel 1 exit /b 1

echo [3/4] Running benchmark
if not exist bench mkdir bench
build\bench_runner.exe > bench\bench_report.csv

type bench\bench_report.csv
echo.
echo [4/4] Done
echo Saved: bench\bench_report.csv
