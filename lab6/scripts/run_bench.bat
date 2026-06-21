@echo off
setlocal

echo ~~ Lab 6 Benchmark Windows ~~
echo [1/4] Hardware and OS
wmic cpu get Name /value | findstr "Name"
echo.

echo [2/4] Building
cmake -S . -B build -DCRYPTOLIB_ROOT=D:\cryptolibrary
if errorlevel 1 exit /b 1
cmake --build build --config Release
if errorlevel 1 exit /b 1

echo [3/4] Running benchmark
if not exist bench mkdir bench
if exist build\Release\bench_runner.exe (
  build\Release\bench_runner.exe > bench\bench_report.csv
) else (
  build\bench_runner.exe > bench\bench_report.csv
)

type bench\bench_report.csv
echo.
echo [4/4] Done
echo Saved: bench\bench_report.csv
