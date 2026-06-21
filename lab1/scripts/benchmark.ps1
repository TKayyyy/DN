$ErrorActionPreference = "Stop"

Write-Host "~~ Lab 1 Benchmark Windows ~~"
Write-Host "[1/5] Preparing folders"
New-Item -ItemType Directory -Force artifacts\benchmarks\input | Out-Null
New-Item -ItemType Directory -Force artifacts\benchmarks\csv | Out-Null
New-Item -ItemType Directory -Force artifacts\benchmarks\tmp | Out-Null
$csv = "artifacts\benchmarks\csv\benchmark_results_windows.csv"
"mode,platform,filesize_kb,run_id,encrypt_time_ms,decrypt_time_ms,encrypt_throughput_MBs,decrypt_throughput_MBs" | Set-Content $csv

Write-Host "[2/5] Building"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release

$exe = "build\aestool.exe"
if (Test-Path "build\Release\aestool.exe") { $exe = "build\Release\aestool.exe" }

Write-Host "[3/5] Generating keys and input files"
& $exe keygen --out artifacts\benchmarks\key.bin
& $exe keygen --out artifacts\benchmarks\xts_key.bin --xts
$modes = @("ecb","cbc","ofb","cfb","ctr","xts","ccm","gcm")
$sizes = @(1,4,16,256,1024,8192)

foreach ($kb in $sizes) {
  $bytes = New-Object byte[] ($kb * 1024)
  [System.IO.File]::WriteAllBytes("artifacts\benchmarks\input\${kb}KiB.bin", $bytes)
}

Write-Host "[4/5] Running 8-mode benchmark"
foreach ($mode in $modes) {
  Write-Host "Mode: $mode"
  $key = "artifacts\benchmarks\key.bin"
  if ($mode -eq "xts") {
    $key = "artifacts\benchmarks\xts_key.bin"
  }
  foreach ($kb in $sizes) {
    $in = "artifacts\benchmarks\input\${kb}KiB.bin"
    $out = "artifacts\benchmarks\tmp\${mode}_${kb}.bin"
    $recovered = "artifacts\benchmarks\tmp\${mode}_${kb}_recovered.bin"
    $extra = @()
    if ($mode -eq "ecb") {
      $extra = @("--allow-ecb")
    } elseif ($mode -eq "gcm" -or $mode -eq "ccm") {
      $extra = @("--aead")
    }

    Remove-Item nonce_history.db -ErrorAction SilentlyContinue
    & $exe encrypt --mode $mode --key $key --in $in --out $out @extra | Out-Null
    & $exe decrypt --mode $mode --key $key --in $out --out $recovered @extra | Out-Null

    for ($run = 1; $run -le 30; $run++) {
      Remove-Item nonce_history.db -ErrorAction SilentlyContinue

      $sw = [System.Diagnostics.Stopwatch]::StartNew()
      & $exe encrypt --mode $mode --key $key --in $in --out $out @extra | Out-Null
      $encMs = $sw.Elapsed.TotalMilliseconds

      $sw.Restart()
      & $exe decrypt --mode $mode --key $key --in $out --out $recovered @extra | Out-Null
      $decMs = $sw.Elapsed.TotalMilliseconds
      $sw.Stop()

      $encMbps = ($kb / 1024) / ($encMs / 1000)
      $decMbps = ($kb / 1024) / ($decMs / 1000)
      "$mode,windows,$kb,$run,$encMs,$decMs,$encMbps,$decMbps" | Add-Content $csv
    }
  }
}

Write-Host "[5/5] Summarizing"
python scripts\summarize_benchmark.py artifacts\benchmarks\benchmark_summary_windows.md $csv
Write-Host "Saved: $csv"
Write-Host "Saved: artifacts\benchmarks\benchmark_summary_windows.md"
Write-Host "Saved: artifacts\benchmarks\benchmark_summary_windows.csv"
