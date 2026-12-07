add_executable(crypto_bench_benchmarks
    bench_crypto.cpp
)

target_link_libraries(crypto_bench_benchmarks
    PRIVATE
        crypto_bench
        benchmark::benchmark
)

target_compile_options(crypto_bench_benchmarks PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    $<$<CONFIG:Release>:-O3>
)
