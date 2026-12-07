cmake_minimum_required(VERSION 3.20)
project(crypto_bench VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(CRYPTO_BENCH_BUILD_TESTS "Build unit and KAT tests" ON)
option(CRYPTO_BENCH_BUILD_BENCHMARKS "Build Google Benchmark targets" ON)
option(CRYPTO_BENCH_BUILD_APPS "Build CLI experiment runner" ON)


include(CheckCXXCompilerFlag)
include(FetchContent)

find_package(Threads REQUIRED)

# --- Основная библиотека ---
add_library(crypto_bench STATIC
    src/types.cpp
    src/aes/aes_ref.cpp
    src/aes/aes_ttable.cpp
    src/aes/aes_arm_crypto.cpp
    src/kuznyechik/kuznyechik_ref.cpp
    src/kuznyechik/kuznyechik_lsx.cpp
    src/kuznyechik/kuznyechik_ct.cpp
    src/modes/padding.cpp
    src/modes/classic_modes.cpp
    src/modes/gcm.cpp
    src/modes/mgm.cpp
    src/analysis/sbox_metrics.cpp
    src/analysis/avalanche.cpp
    src/analysis/error_propagation.cpp
    src/attacks/mode_attacks.cpp
    src/attacks/integral_attack.cpp
)

target_link_libraries(crypto_bench PUBLIC Threads::Threads)

target_include_directories(crypto_bench
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_compile_options(crypto_bench PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    $<$<CONFIG:Release>:-O3>
)

# Поддержка аппаратного AES/PMULL на ARM64 (Apple Silicon)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
    check_cxx_compiler_flag("-march=armv8-a+crypto" HAS_ARMV8_CRYPTO)
    if(HAS_ARMV8_CRYPTO)
        target_compile_options(crypto_bench PUBLIC -march=armv8-a+crypto)
        target_compile_definitions(crypto_bench PUBLIC CRYPTO_BENCH_ARM64_CRYPTO=1)
    endif()
endif()

# --- Тесты (GoogleTest) ---
if(CRYPTO_BENCH_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()
    add_subdirectory(tests)
endif()

# --- Бенчмарки (Google Benchmark) ---
if(CRYPTO_BENCH_BUILD_BENCHMARKS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/CMakeLists.txt")
    FetchContent_Declare(
        googlebenchmark
        URL https://github.com/google/benchmark/archive/refs/tags/v1.9.0.zip
    )
    set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googlebenchmark)

    add_subdirectory(benchmarks)
endif()

# --- CLI-утилита экспорта экспериментов ---
if(CRYPTO_BENCH_BUILD_APPS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/apps/CMakeLists.txt")
    add_subdirectory(apps)
endif()
