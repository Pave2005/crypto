#include "crypto_bench/analysis/sbox_metrics.hpp"

#include <algorithm>
#include <bit>
#include <cmath>

namespace crypto_bench::analysis {

namespace {

inline std::uint8_t parity8(std::uint8_t x) noexcept {
    return static_cast<std::uint8_t>(std::popcount(static_cast<unsigned int>(x)) & 1u);
}

// Алгебраическая степень булевой функции f: GF(2)^8 -> GF(2) через быстрое преобразование Мёбиуса
std::uint8_t boolean_algebraic_degree(std::array<std::uint8_t, 256> anf) noexcept {
    for (std::size_t bit = 0; bit < 8; ++bit) {
        const std::size_t step = std::size_t{1} << bit;
        for (std::size_t mask = 0; mask < 256; ++mask) {
            if ((mask & step) != 0) {
                anf[mask] ^= anf[mask ^ step];
            }
        }
    }

    std::uint8_t max_deg = 0;
    for (std::size_t mask = 0; mask < 256; ++mask) {
        if (anf[mask] != 0) {
            const auto deg = static_cast<std::uint8_t>(
                std::popcount(static_cast<unsigned int>(mask)));
            if (deg > max_deg) {
                max_deg = deg;
            }
        }
    }
    return max_deg;
}

}  // namespace

DdtTable compute_ddt(const Sbox256& sbox) noexcept {
    DdtTable ddt{};
    for (std::size_t dx = 0; dx < 256; ++dx) {
        for (std::size_t x = 0; x < 256; ++x) {
            const std::uint8_t dy = static_cast<std::uint8_t>(sbox[x ^ dx] ^ sbox[x]);
            ++ddt[dx][dy];
        }
    }
    return ddt;
}

LatTable compute_lat(const Sbox256& sbox) noexcept {
    LatTable lat{};
    std::array<std::int32_t, 256> walsh{};

    // Для каждой выходной маски b вычисляем спектр Уолша-Адамара за O(256 * log 256)
    for (std::size_t b = 0; b < 256; ++b) {
        for (std::size_t x = 0; x < 256; ++x) {
            const std::uint8_t bit = parity8(static_cast<std::uint8_t>(sbox[x] & b));
            walsh[x] = (bit == 0) ? 1 : -1;
        }

        for (std::size_t len = 1; len < 256; len <<= 1u) {
            for (std::size_t i = 0; i < 256; i += len * 2) {
                for (std::size_t j = 0; j < len; ++j) {
                    const std::int32_t u = walsh[i + j];
                    const std::int32_t v = walsh[i + j + len];
                    walsh[i + j] = u + v;
                    walsh[i + j + len] = u - v;
                }
            }
        }

        // W_S(a, b) = 2 * (#{x : <a, x> == <b, S(x)>} - 128) = 2 * LAT[a][b]
        for (std::size_t a = 0; a < 256; ++a) {
            lat[a][b] = static_cast<std::int16_t>(walsh[a] / 2);
        }
    }

    return lat;
}

SboxMetrics analyze_sbox(const Sbox256& sbox) noexcept {
    SboxMetrics m{};

    // 1. Биективность, неподвижные и противоположные неподвижные точки
    std::array<std::uint16_t, 256> freq{};
    for (std::size_t x = 0; x < 256; ++x) {
        const std::uint8_t y = sbox[x];
        ++freq[y];
        if (y == static_cast<std::uint8_t>(x)) {
            ++m.fixed_points;
        }
        if (y == static_cast<std::uint8_t>(x ^ 0xffu)) {
            ++m.opposite_fixed_points;
        }
    }
    m.is_bijective = std::all_of(freq.begin(), freq.end(), [](std::uint16_t c) { return c == 1; });

    // 2. DDT: дифференциальная равномерность и заполненность таблицы
    const DdtTable ddt = compute_ddt(sbox);
    std::uint16_t max_ddt = 0;
    std::size_t nonzero = 0;
    for (std::size_t dx = 1; dx < 256; ++dx) {
        for (std::size_t dy = 0; dy < 256; ++dy) {
            const std::uint16_t entry = ddt[dx][dy];
            if (entry > 0) {
                ++nonzero;
                if (entry > max_ddt) {
                    max_ddt = entry;
                }
            }
        }
    }
    m.differential_uniformity = max_ddt;
    m.max_diff_prob = static_cast<double>(max_ddt) / 256.0;
    m.ddt_nonzero_entries = nonzero;

    // 3. LAT: максимальное линейное смещение и нелинейность
    const LatTable lat = compute_lat(sbox);
    std::int32_t max_lat = 0;
    for (std::size_t a = 0; a < 256; ++a) {
        for (std::size_t b = 1; b < 256; ++b) {
            const std::int32_t abs_val = std::abs(static_cast<std::int32_t>(lat[a][b]));
            if (abs_val > max_lat) {
                max_lat = abs_val;
            }
        }
    }
    m.max_lat_abs = max_lat;
    m.max_walsh = max_lat * 2;
    m.max_linear_bias = static_cast<double>(max_lat) / 256.0;
    m.nonlinearity = 128 - max_lat;

    // 4. Алгебраическая степень (ANF) всех 255 ненулевых линейных комбинаций выходов
    std::uint8_t min_deg = 8;
    std::uint8_t max_deg = 0;
    std::array<std::uint8_t, 256> tt{};
    for (std::size_t v = 1; v < 256; ++v) {
        for (std::size_t x = 0; x < 256; ++x) {
            tt[x] = parity8(static_cast<std::uint8_t>(sbox[x] & v));
        }
        const std::uint8_t deg = boolean_algebraic_degree(tt);
        if (deg < min_deg) min_deg = deg;
        if (deg > max_deg) max_deg = deg;

        if ((v & (v - 1)) == 0) {
            const std::size_t bit_idx = static_cast<std::size_t>(
                std::countr_zero(static_cast<unsigned int>(v)));
            m.coord_degrees[bit_idx] = deg;
        }
    }
    m.min_algebraic_degree = min_deg;
    m.max_algebraic_degree = max_deg;

    // 5. Локальный SAC (8x8) самого S-блока
    double sac_sum = 0.0;
    double sac_max_dev = 0.0;
    for (std::size_t in_bit = 0; in_bit < 8; ++in_bit) {
        const std::uint8_t in_mask = static_cast<std::uint8_t>(1u << in_bit);
        for (std::size_t out_bit = 0; out_bit < 8; ++out_bit) {
            std::size_t flips = 0;
            for (std::size_t x = 0; x < 256; ++x) {
                const std::uint8_t diff = static_cast<std::uint8_t>(sbox[x] ^ sbox[x ^ in_mask]);
                flips += static_cast<std::size_t>((diff >> out_bit) & 1u);
            }
            const double p = static_cast<double>(flips) / 256.0;
            m.sac_matrix[in_bit][out_bit] = p;
            sac_sum += p;
            sac_max_dev = std::max(sac_max_dev, std::abs(p - 0.5));
        }
    }
    m.sac_mean = sac_sum / 64.0;
    m.sac_max_deviation = sac_max_dev;

    return m;
}

}  // namespace crypto_bench::analysis
