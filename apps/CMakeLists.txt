add_executable(crypto_bench_experiments
    run_experiments.cpp
)

target_link_libraries(crypto_bench_experiments
    PRIVATE
        crypto_bench
)

target_compile_options(crypto_bench_experiments PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    $<$<CONFIG:Release>:-O3>
)
