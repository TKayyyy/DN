@echo off
setlocal
echo ~~ Lab 3 Build and Test Windows ~~
echo [1/3] Configuring
cmake -S . -B build -G "MinGW Makefiles" ^
  -DOPENSSL_ROOT_DIR=D:\DOWNLOAD\msys64\mingw64 ^
  -DOPENSSL_INCLUDE_DIR=D:\DOWNLOAD\msys64\mingw64\include ^
  -DOPENSSL_CRYPTO_LIBRARY=D:\DOWNLOAD\msys64\mingw64\lib\libcrypto.dll.a ^
  -DOPENSSL_SSL_LIBRARY=D:\DOWNLOAD\msys64\mingw64\lib\libssl.dll.a
if errorlevel 1 exit /b %errorlevel%
echo [2/3] Building
cmake --build build
if errorlevel 1 exit /b %errorlevel%
echo [3/3] Testing
ctest --test-dir build --output-on-failure
if errorlevel 1 exit /b %errorlevel%
echo Done
