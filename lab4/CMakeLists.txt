cmake_minimum_required(VERSION 3.15)
project(hashtool CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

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

find_package(cryptopp CONFIG QUIET)
if(NOT cryptopp_FOUND OR NOT TARGET cryptopp::cryptopp)
    find_library(CRYPTOPP_LIB NAMES cryptopp crypto++ libcryptopp
        PATHS
            "${CRYPTOLIB_ROOT}/lib/cryptopp/gcc"
            "${CRYPTOLIB_ROOT}/lib/cryptopp/clang"
            "${CRYPTOLIB_ROOT}/lib/cryptopp/msvc"
            "${MSYS2_MINGW_ROOT}/lib"
            /usr/local/lib
            /usr/lib
            /usr/lib/x86_64-linux-gnu)
    find_path(CRYPTOPP_INCLUDE NAMES cryptopp/sha.h
        PATHS
            "${CRYPTOLIB_ROOT}/include"
            "${MSYS2_MINGW_ROOT}/include"
            /usr/local/include
            /usr/include)
    if(NOT CRYPTOPP_LIB OR NOT CRYPTOPP_INCLUDE)
        message(FATAL_ERROR "Crypto++ not found. Set CMAKE_PREFIX_PATH, CRYPTOLIB_ROOT, or MSYS2_MINGW_ROOT.")
    endif()
    add_library(cryptopp::cryptopp UNKNOWN IMPORTED)
    set_target_properties(cryptopp::cryptopp PROPERTIES
        IMPORTED_LOCATION "${CRYPTOPP_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "${CRYPTOPP_INCLUDE}")
endif()

add_library(hashtool_core
    src/bench/hash_benchmark.cpp
    src/hash/hashing_suite.cpp
    src/kat/hashing_kat_runner.cpp
    src/pki/x509_certificate_tool.cpp
)
target_include_directories(hashtool_core PUBLIC include)
target_link_libraries(hashtool_core PUBLIC cryptopp::cryptopp OpenSSL::Crypto)

add_executable(hashtool
    app/hashtool_cli.cpp
)
target_link_libraries(hashtool PRIVATE hashtool_core)

enable_testing()
add_executable(hashing_suite_test
    tests/unit/hashing_suite_test.cpp
)
target_link_libraries(hashing_suite_test PRIVATE hashtool_core)
add_test(NAME HashingSuiteTests COMMAND hashing_suite_test)
