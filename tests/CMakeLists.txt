include(GoogleTest)

add_executable(crypto_bench_tests
    test_ciphers_kat.cpp
    test_aes_cross.cpp
    test_kuznyechik_cross.cpp
    test_classic_modes.cpp
    test_gcm.cpp
    test_mgm.cpp
    test_analysis_core.cpp
    test_error_propagation.cpp
    test_mode_attacks.cpp
    test_integral_attack.cpp
)

target_link_libraries(crypto_bench_tests
    PRIVATE
        crypto_bench
        GTest::gtest_main
)

target_compile_options(crypto_bench_tests PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

gtest_discover_tests(crypto_bench_tests)
