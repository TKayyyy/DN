cmake_minimum_required(VERSION 3.16)
project(lab5_sigtool VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CRYPTOLIB_ROOT "D:/cryptolibrary" CACHE PATH "Local cryptography library prefix")
set(MSYS2_MINGW_ROOT "C:/msys64/mingw64" CACHE PATH "MSYS2 MinGW prefix")

foreach(_prefix "${CRYPTOLIB_ROOT}" "${MSYS2_MINGW_ROOT}")
    if(EXISTS "${_prefix}")
        list(APPEND CMAKE_PREFIX_PATH "${_prefix}")
    endif()
endforeach()

if(WIN32 AND NOT OPENSSL_ROOT_DIR AND EXISTS "${MSYS2_MINGW_ROOT}/include/openssl")
    set(OPENSSL_ROOT_DIR "${MSYS2_MINGW_ROOT}" CACHE PATH "OpenSSL root directory")
elseif(WIN32 AND EXISTS "${CRYPTOLIB_ROOT}/include/openssl")
    set(OPENSSL_ROOT_DIR "${CRYPTOLIB_ROOT}" CACHE PATH "OpenSSL root directory")
endif()

find_package(OpenSSL REQUIRED)
message(STATUS "OpenSSL include: ${OPENSSL_INCLUDE_DIR}")
message(STATUS "OpenSSL crypto: ${OPENSSL_CRYPTO_LIBRARY}")

add_library(sigtool_core
    src/ecdsa.cpp
    src/rsa_pss.cpp
    src/utils.cpp
    src/cli.cpp
)

target_include_directories(sigtool_core PUBLIC src)
target_link_libraries(sigtool_core PUBLIC OpenSSL::Crypto)

if(MSVC)
    target_compile_options(sigtool_core PRIVATE /W4)
else()
    target_compile_options(sigtool_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(sigtool src/main.cpp)
target_link_libraries(sigtool PRIVATE sigtool_core)

add_executable(bench_runner bench/bench_main.cpp)
target_link_libraries(bench_runner PRIVATE sigtool_core)

enable_testing()
add_subdirectory(tests)
