$ErrorActionPreference = "Stop"

Write-Host "~~ Installing liboqs on Windows ~~"
Write-Host "Requirements: Git, CMake, Visual Studio Build Tools."

$SourceDir = "D:\DOWNLOAD\liboqs-src"
$InstallDir = "D:\cryptolibrary"

if (Test-Path $SourceDir) {
  Remove-Item -Recurse -Force $SourceDir
}

Write-Host "[1/3] Downloading liboqs"
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git $SourceDir

Write-Host "[2/3] Building liboqs"
cmake -S $SourceDir -B "$SourceDir\build" `
  -DCMAKE_BUILD_TYPE=Release `
  -DBUILD_SHARED_LIBS=ON `
  -DOQS_BUILD_ONLY_LIB=ON `
  -DCMAKE_INSTALL_PREFIX=$InstallDir
cmake --build "$SourceDir\build" --config Release

Write-Host "[3/3] Installing liboqs"
cmake --install "$SourceDir\build" --config Release

Write-Host "Installed: $InstallDir"
Write-Host "Build Lab 6: cmake -S . -B build -DCRYPTOLIB_ROOT=D:\cryptolibrary"
