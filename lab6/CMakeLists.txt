cmake_minimum_required(VERSION 3.16)
project(lab6_pqtool VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CRYPTOLIB_ROOT "D:/cryptolibrary" CACHE PATH "Local cryptography library prefix")
set(OQS_ROOT "${CRYPTOLIB_ROOT}" CACHE PATH "liboqs install prefix")
set(MSYS2_MINGW_ROOT "C:/msys64/mingw64" CACHE PATH "MSYS2 MinGW prefix")

find_path(OQS_INCLUDE_DIR NAMES oqs/oqs.h
    PATHS
        "${OQS_ROOT}/include"
        "${CRYPTOLIB_ROOT}/include"
        "${MSYS2_MINGW_ROOT}/include"
        ${CMAKE_PREFIX_PATH}/include
        /usr/local/include
        /usr/include)
find_library(OQS_LIBRARY NAMES oqs liboqs
    PATHS
        "${OQS_ROOT}/lib"
        "${OQS_ROOT}/lib64"
        "${CRYPTOLIB_ROOT}/lib"
        "${CRYPTOLIB_ROOT}/lib64"
        "${MSYS2_MINGW_ROOT}/lib"
        "${MSYS2_MINGW_ROOT}/lib64"
        ${CMAKE_PREFIX_PATH}/lib
        ${CMAKE_PREFIX_PATH}/lib64
        /usr/local/lib
        /usr/local/lib64
        /usr/lib
        /usr/lib64)

if(NOT OQS_INCLUDE_DIR OR NOT OQS_LIBRARY)
    message(FATAL_ERROR
        "liboqs not found.\n"
        "Ubuntu: bash scripts/install_liboqs_linux.sh\n"
        "Windows: powershell -ExecutionPolicy Bypass -File scripts/install_liboqs_windows.ps1\n"
        "Or pass -DOQS_ROOT=/path/to/liboqs/install")
endif()
message(STATUS "liboqs include: ${OQS_INCLUDE_DIR}")
message(STATUS "liboqs library: ${OQS_LIBRARY}")

add_library(pqtool_core
    src/mldsa.cpp
    src/mlkem.cpp
    src/pqcert.cpp
    src/utils.cpp
    src/cli.cpp
)
target_include_directories(pqtool_core PUBLIC src ${OQS_INCLUDE_DIR})
target_link_libraries(pqtool_core PUBLIC ${OQS_LIBRARY})

if(MSVC)
    target_compile_options(pqtool_core PRIVATE /W4)
else()
    target_compile_options(pqtool_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(pqtool src/main.cpp)
target_link_libraries(pqtool PRIVATE pqtool_core)

add_executable(bench_runner bench/bench_main.cpp)
target_link_libraries(bench_runner PRIVATE pqtool_core)

add_executable(pq_cert_demo cert/pq_cert_demo.cpp)
target_link_libraries(pq_cert_demo PRIVATE pqtool_core)

enable_testing()
add_subdirectory(tests)
