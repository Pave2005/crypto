#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace crypto_bench::analysis {

using Sbox256 = std::array<std::uint8_t, 256>;
using DdtTable = std::array<std::array<std::uint16_t, 256>, 256>;
using LatTable = std::array<std::array<std::int16_t, 256>, 256>;
using SboxSacMatrix = std::array<std::array<double, 8>, 8>;

struct SboxMetrics {
    bool is_bijective = false;

    // Неподвижные (S(x) == x) и противоположные неподвижные (S(x) == ~x) точки
    std::size_t fixed_points = 0;
    std::size_t opposite_fixed_points = 0;

    // Дифференциальный криптоанализ (DDT)
    std::uint16_t differential_uniformity = 0;  // max_{dx != 0, dy} DDT[dx][dy]
    double max_diff_prob = 0.0;                 // differential_uniformity / 256.0
    std::size_t ddt_nonzero_entries = 0;        // число ненулевых ячеек при dx != 0

    // Линейный криптоанализ (LAT / спектр Уолша-Адамара)
    std::int32_t max_walsh = 0;                 // max_{a, b != 0} |W_S(a, b)|
    std::int32_t max_lat_abs = 0;               // max_{a, b != 0} |LAT[a][b]| = max_walsh / 2
    double max_linear_bias = 0.0;               // max_lat_abs / 256.0
    std::int32_t nonlinearity = 0;              // 128 - max_lat_abs

    // Алгебраическая степень (ANF всех 255 ненулевых компонентных функций <v, S(x)>)
    std::uint8_t min_algebraic_degree = 0;
    std::uint8_t max_algebraic_degree = 0;
    std::array<std::uint8_t, 8> coord_degrees{};  // степени 8 координатных функций

    // Локальный строгий лавинный критерий (8x8) самого S-блока
    SboxSacMatrix sac_matrix{};
    double sac_mean = 0.0;
    double sac_max_deviation = 0.0;
};

// Таблица распределения разностей: DDT[dx][dy] = #{x : S(x ^ dx) ^ S(x) == dy}
[[nodiscard]] DdtTable compute_ddt(const Sbox256& sbox) noexcept;

// Таблица линейных аппроксимаций: LAT[a][b] = #{x : <a, x> == <b, S(x)>} - 128
[[nodiscard]] LatTable compute_lat(const Sbox256& sbox) noexcept;

// Полный расчет криптографических характеристик 8-битного S-блока
[[nodiscard]] SboxMetrics analyze_sbox(const Sbox256& sbox) noexcept;

}  // namespace crypto_bench::analysis
