cmake_minimum_required(VERSION 3.16)
project(lab3_rsa_oaep_hybrid LANGUAGES CXX)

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

add_library(rsatool_core
    src/bench.cpp
    src/encoding.cpp
    src/hybrid.cpp
    src/keymgmt.cpp
    src/rsa_oaep.cpp
    src/utils.cpp
)
target_include_directories(rsatool_core PUBLIC src)
target_link_libraries(rsatool_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)

add_executable(rsatool src/main.cpp)
target_link_libraries(rsatool PRIVATE rsatool_core)

enable_testing()
add_subdirectory(tests)
