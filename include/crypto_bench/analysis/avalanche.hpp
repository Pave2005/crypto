#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace crypto_bench::analysis {

inline constexpr std::size_t kBlockBits = kBlockSize * 8;  // 128 бит

struct AvalancheRoundStats {
    std::size_t round = 0;
    std::size_t trials = 0;
    double mean_bits = 0.0;     // среднее расстояние Хэмминга (идеал: 64.0)
    double mean_ratio = 0.0;    // доля измененных бит в [0, 1] (идеал: 0.5)
    double std_dev_bits = 0.0;  // СКО расстояния Хэмминга (идеал биномиального: sqrt(32) ~ 5.657)
    std::size_t min_bits = 0;
    std::size_t max_bits = 0;
};

struct SacResult {
    std::size_t round = 0;
    std::size_t trials_per_bit = 0;
    std::array<std::array<double, kBlockBits>, kBlockBits> matrix{};  // [in_bit][out_bit]
    double mean_prob = 0.0;
    double max_deviation = 0.0;   // max |P_ij - 0.5|
    double rmse_from_half = 0.0;  // sqrt(mean((P_ij - 0.5)^2))
};

struct BicResult {
    std::size_t round = 0;
    std::size_t trials = 0;
    std::size_t active_output_bits = 0;  // число выходных бит с 0 < P(flip) < 1
    std::size_t evaluated_pairs = 0;     // число оцененных пар (j < k) среди активных бит
    double mean_abs_corr = 0.0;          // среднее |rho(dY_j, dY_k)|
    double max_abs_corr = 0.0;           // максимум |rho(dY_j, dY_k)|
    double rms_corr = 0.0;               // sqrt(mean(rho^2))
};

// Пороундовый лавинный эффект по открытому тексту (r = 1 .. cipher.num_rounds()).
// Предполагается, что ключ в `cipher` уже установлен.
[[nodiscard]] std::vector<AvalancheRoundStats> measure_plaintext_avalanche(
    const IBlockCipher& cipher,
    std::size_t num_trials = 10'000,
    bool omit_final_linear = false,
    std::uint64_t seed = 0xA7A1'0001ULL);

// Пороундовый лавинный эффект по ключу (r = 1 .. cipher.num_rounds()).
// В каждом испытании инвертируется 1 случайный бит ключа при фиксированном случайном блоке.
[[nodiscard]] std::vector<AvalancheRoundStats> measure_key_avalanche(
    IBlockCipher& cipher,
    std::size_t num_trials = 2'000,
    bool omit_final_linear = false,
    std::uint64_t seed = 0xA7A1'0002ULL);

// Матрица строгого лавинного критерия SAC (128x128) для заданного числа раундов.
[[nodiscard]] SacResult measure_sac_matrix(
    const IBlockCipher& cipher,
    std::size_t rounds,
    std::size_t trials_per_bit = 512,
    bool omit_final_linear = false,
    std::uint64_t seed = 0x5AC0'0001ULL);

// Критерий независимости бит BIC (Webster-Tavares): корреляция пар выходных бит
// вектора лавины dY = E(P) ^ E(P ^ e_i).
// Если fixed_input_bit == std::nullopt, в каждом испытании выбирается случайный входной бит.
[[nodiscard]] BicResult measure_bic(
    const IBlockCipher& cipher,
    std::size_t rounds,
    std::size_t num_trials = 4'096,
    std::optional<std::size_t> fixed_input_bit = 0,
    bool omit_final_linear = false,
    std::uint64_t seed = 0xB1C0'0001ULL);

}  // namespace crypto_bench::analysis
