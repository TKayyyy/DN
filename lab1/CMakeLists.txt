cmake_minimum_required(VERSION 3.16)
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()
project(lab1_aestool VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CRYPTOLIB_ROOT "D:/cryptolibrary" CACHE PATH "Local cryptography library prefix")
set(MSYS2_MINGW_ROOT "C:/msys64/mingw64" CACHE PATH "MSYS2 MinGW prefix")

find_package(cryptopp CONFIG QUIET)
if(cryptopp_FOUND AND TARGET cryptopp::cryptopp)
    set(CRYPTOPP_TARGET cryptopp::cryptopp)
else()
    find_path(CRYPTOPP_INCLUDE_DIR NAMES cryptopp/aes.h
        PATHS
            "${CRYPTOLIB_ROOT}/include"
            "${MSYS2_MINGW_ROOT}/include"
            /usr/local/include
            /usr/include
        NO_DEFAULT_PATH)
    find_library(CRYPTOPP_LIBRARY NAMES cryptlib cryptopp crypto++ libcryptopp
        PATHS
            "${CRYPTOLIB_ROOT}/lib/cryptopp/msvc"
            "${CRYPTOLIB_ROOT}/lib/cryptopp/gcc"
            "${CRYPTOLIB_ROOT}/lib/cryptopp/clang"
            "${MSYS2_MINGW_ROOT}/lib"
            /usr/local/lib
            /usr/lib
            /usr/lib/x86_64-linux-gnu
        NO_DEFAULT_PATH)
    find_file(CRYPTOPP_DLL NAMES cryptopp.dll
        PATHS
            "${CRYPTOLIB_ROOT}/lib/cryptopp/msvc"
            "${CRYPTOLIB_ROOT}/bin"
            "${MSYS2_MINGW_ROOT}/bin"
        NO_DEFAULT_PATH)
    if(NOT CRYPTOPP_INCLUDE_DIR OR NOT CRYPTOPP_LIBRARY)
        message(FATAL_ERROR
            "Crypto++ not found. Set CRYPTOLIB_ROOT or pass "
            "-DCRYPTOPP_INCLUDE_DIR=... -DCRYPTOPP_LIBRARY=...")
    endif()
endif()

if(MSVC AND CRYPTOPP_LIBRARY)
    get_filename_component(CRYPTOPP_LIBRARY_NAME "${CRYPTOPP_LIBRARY}" NAME_WE)
    if(CRYPTOPP_LIBRARY_NAME STREQUAL "cryptlib")
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
endif()

add_library(aestool_core
    src/aes_tool.cpp
    src/iv_manager.cpp
    src/misuse_guard.cpp
    src/sidecar.cpp
    src/encoding.cpp
    src/kat_runner.cpp
)
target_include_directories(aestool_core PUBLIC src)
if(CRYPTOPP_TARGET)
    target_link_libraries(aestool_core PUBLIC cryptopp::cryptopp)
    message(STATUS "Crypto++: using CMake target cryptopp::cryptopp")
else()
    target_include_directories(aestool_core PUBLIC ${CRYPTOPP_INCLUDE_DIR})
    target_link_libraries(aestool_core PUBLIC ${CRYPTOPP_LIBRARY})
    if(WIN32 AND CRYPTOPP_DLL AND CRYPTOPP_LIBRARY_NAME STREQUAL "cryptopp")
        target_compile_definitions(aestool_core PUBLIC CRYPTOPP_IMPORTS)
    endif()
    message(STATUS "Crypto++ include: ${CRYPTOPP_INCLUDE_DIR}")
    message(STATUS "Crypto++ library: ${CRYPTOPP_LIBRARY}")
    if(CRYPTOPP_LIBRARY_NAME STREQUAL "cryptlib")
        message(STATUS "Crypto++ mode: static cryptlib.lib")
    elseif(CRYPTOPP_LIBRARY_NAME STREQUAL "cryptopp")
        message(STATUS "Crypto++ mode: DLL import cryptopp.lib")
    endif()
endif()

if(MSVC)
    target_compile_options(aestool_core PRIVATE /W4)
else()
    target_compile_options(aestool_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(aestool src/main.cpp)
target_link_libraries(aestool PRIVATE aestool_core)
if(WIN32 AND CRYPTOPP_DLL AND CRYPTOPP_LIBRARY_NAME STREQUAL "cryptopp")
    add_custom_command(TARGET aestool POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CRYPTOPP_DLL}"
            "$<TARGET_FILE_DIR:aestool>")
endif()

enable_testing()
add_subdirectory(tests)
