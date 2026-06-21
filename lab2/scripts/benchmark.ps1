param(
  [int]$Runs = 30,
  [switch]$Full
)

$ErrorActionPreference = "Stop"

Write-Host "~~ Lab 2 Benchmark Windows ~~"
Write-Host "[1/4] Preparing folders"
New-Item -ItemType Directory -Force artifacts\benchmarks\input | Out-Null
New-Item -ItemType Directory -Force artifacts\benchmarks\csv | Out-Null
$csv = "artifacts\benchmarks\csv\benchmark_results_windows.csv"
"platform,filesize_mb,run_id,operation,time_ms,throughput_MBs" | Set-Content $csv

Write-Host "[2/4] Building"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
$exe = "build\aestool.exe"
if (Test-Path "build\Release\aestool.exe") { $exe = "build\Release\aestool.exe" }

Write-Host "[3/4] Running CTR benchmark"
& $exe keygen --key-out artifacts\benchmarks\key.bin --iv-out artifacts\benchmarks\iv.bin
$sizes = @(1,100)
if ($Full) { $sizes += 1024 }

foreach ($mb in $sizes) {
  Write-Host "~~ Size ${mb} MiB ~~"
  $path = "artifacts\benchmarks\input\${mb}MiB.bin"
  $fs = [System.IO.File]::Create($path)
  $fs.SetLength($mb * 1024 * 1024)
  $fs.Close()

  $decryptSeed = "artifacts\benchmarks\tmp_decrypt_${mb}.bin.seed"
  & $exe encrypt --mode ctr --key artifacts\benchmarks\key.bin --iv artifacts\benchmarks\iv.bin --in $path --out $decryptSeed | Out-Null

  foreach ($op in @("encrypt","decrypt")) {
    Write-Host "  $op ($Runs runs)"
    for ($run = 1; $run -le $Runs; $run++) {
      $in = $path
      $out = "artifacts\benchmarks\tmp_${op}_${mb}.bin"
      if ($op -eq "decrypt") {
        $in = $decryptSeed
      }
      $sw = [Diagnostics.Stopwatch]::StartNew()
      & $exe $op --mode ctr --key artifacts\benchmarks\key.bin --iv artifacts\benchmarks\iv.bin --in $in --out $out | Out-Null
      $sw.Stop()
      $ms = $sw.Elapsed.TotalMilliseconds
      $mbps = $mb / ($ms / 1000)
      "windows,$mb,$run,$op,$ms,$mbps" | Add-Content $csv
    }
  }
}

Write-Host "[4/4] Done"
Write-Host "Saved: $csv"
