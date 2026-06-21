cmake_minimum_required(VERSION 3.16)
project(lab2_aes128_ctr VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

message(STATUS "Lab 2: pure C++ AES implementation; no external crypto library is linked")

add_library(aes128_ctr_core
    src/aes128.cpp
    src/aes_ctr.cpp
    src/xts_demo.cpp
    src/cli_parser.cpp
    src/file_io.cpp
    src/encoding.cpp
    src/kat_runner.cpp
)
target_include_directories(aes128_ctr_core PUBLIC src)

if(MSVC)
    target_compile_options(aes128_ctr_core PRIVATE /W4)
else()
    target_compile_options(aes128_ctr_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(aestool src/main.cpp)
target_link_libraries(aestool PRIVATE aes128_ctr_core)

enable_testing()
add_subdirectory(tests)
