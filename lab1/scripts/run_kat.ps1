$ErrorActionPreference = "Stop"

Write-Host "~~ Lab 1 KAT Windows ~~"
$exe = "build\aestool.exe"
if (Test-Path "build\Release\aestool.exe") { $exe = "build\Release\aestool.exe" }
if (-not (Test-Path $exe)) {
  throw "Missing aestool. Build first: cmake -S . -B build; cmake --build build --config Release"
}

Get-ChildItem tests\vectors\*.json | ForEach-Object {
  Write-Host ""
  Write-Host "~~ Vector: $($_.Name) ~~"
  & $exe --kat $_.FullName
}
