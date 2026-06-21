$ErrorActionPreference = "Stop"

Write-Host "~~ Lab 3 Benchmark Windows ~~"
Write-Host "[1/3] Building"
cmake -S . -B build -G "MinGW Makefiles" `
  -DOPENSSL_ROOT_DIR=D:\DOWNLOAD\msys64\mingw64 `
  -DOPENSSL_INCLUDE_DIR=D:\DOWNLOAD\msys64\mingw64\include `
  -DOPENSSL_CRYPTO_LIBRARY=D:\DOWNLOAD\msys64\mingw64\lib\libcrypto.dll.a `
  -DOPENSSL_SSL_LIBRARY=D:\DOWNLOAD\msys64\mingw64\lib\libssl.dll.a
cmake --build build

$exe = "build\rsatool.exe"
if (-not (Test-Path $exe)) { throw "Missing rsatool executable" }

Write-Host "[2/3] Running benchmark"
New-Item -ItemType Directory -Force artifacts\benchmarks\csv | Out-Null
$out = "artifacts\benchmarks\csv\benchmark_results_windows.csv"
$rows = @()
$rows += & $exe bench --op keygen --bits 3072 --runs 30
$rows += & $exe bench --op keygen --bits 4096 --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op encrypt --bits 3072 --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op decrypt --bits 3072 --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op encrypt --bits 4096 --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op decrypt --bits 4096 --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op hybrid --bits 3072 --size 1KiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op hybrid --bits 3072 --size 1MiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op hybrid --bits 3072 --size 100MiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op aes-gcm --size 1KiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op aes-gcm --size 1MiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op aes-gcm --size 100MiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op ctr-hmac --size 1KiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op ctr-hmac --size 1MiB --runs 30 | Select-Object -Skip 1
$rows += & $exe bench --op ctr-hmac --size 100MiB --runs 30 | Select-Object -Skip 1
$rows | Set-Content -Path $out -Encoding UTF8
Write-Host "[3/3] Done"
Write-Host "Saved: $out"
