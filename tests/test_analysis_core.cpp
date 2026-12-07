#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/analysis/avalanche.hpp"
#include "crypto_bench/analysis/sbox_metrics.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>

namespace crypto_bench::tests {

// ============================================================================
// 1. Анализ S-блоков: DDT, LAT, нелинейность, ANF-степень, SAC
// ============================================================================

TEST(SboxAnalysisTest, IdentitySboxSanity) {
    analysis::Sbox256 id{};
    for (std::size_t i = 0; i < 256; ++i) {
        id[i] = static_cast<std::uint8_t>(i);
    }

    const auto m = analysis::analyze_sbox(id);
    EXPECT_TRUE(m.is_bijective);
    EXPECT_EQ(m.fixed_points, 256u);
    EXPECT_EQ(m.opposite_fixed_points, 0u);
    EXPECT_EQ(m.differential_uniformity, 256u);
    EXPECT_DOUBLE_EQ(m.max_diff_prob, 1.0);
    EXPECT_EQ(m.max_walsh, 256);
    EXPECT_EQ(m.max_lat_abs, 128);
    EXPECT_EQ(m.nonlinearity, 0);
    EXPECT_EQ(m.min_algebraic_degree, 1u);
    EXPECT_EQ(m.max_algebraic_degree, 1u);
}

TEST(SboxAnalysisTest, AesVsKuznyechikKnownMetrics) {
    const auto aes_m = analysis::analyze_sbox(aes::kSbox);
    const auto aes_inv_m = analysis::analyze_sbox(aes::kInvSbox);
    const auto kuz_m = analysis::analyze_sbox(kuznyechik::kPi);
    const auto kuz_inv_m = analysis::analyze_sbox(kuznyechik::kInvPi);

    // AES S-box (FIPS 197): оптимальные параметры среди 8-битных подстановок на базе x^-1
    EXPECT_TRUE(aes_m.is_bijective);
    EXPECT_EQ(aes_m.fixed_points, 0u);
    EXPECT_EQ(aes_m.opposite_fixed_points, 0u);
    EXPECT_EQ(aes_m.differential_uniformity, 4u);
    EXPECT_NEAR(aes_m.max_diff_prob, 4.0 / 256.0, 1e-12);
    EXPECT_EQ(aes_m.max_walsh, 32);
    EXPECT_EQ(aes_m.max_lat_abs, 16);
    EXPECT_EQ(aes_m.nonlinearity, 112);
    EXPECT_EQ(aes_m.min_algebraic_degree, 7u);
    EXPECT_EQ(aes_m.max_algebraic_degree, 7u);
    EXPECT_NEAR(aes_m.sac_mean, 0.5, 0.02);

    // Kuznyechik S-box (ГОСТ Р 34.12-2015)
    EXPECT_TRUE(kuz_m.is_bijective);
    EXPECT_EQ(kuz_m.fixed_points, 0u);
    EXPECT_EQ(kuz_m.opposite_fixed_points, 0u);
    EXPECT_EQ(kuz_m.differential_uniformity, 8u);
    EXPECT_NEAR(kuz_m.max_diff_prob, 8.0 / 256.0, 1e-12);
    EXPECT_EQ(kuz_m.max_walsh, 56);
    EXPECT_EQ(kuz_m.max_lat_abs, 28);
    EXPECT_EQ(kuz_m.nonlinearity, 100);
    EXPECT_EQ(kuz_m.max_algebraic_degree, 7u);
    EXPECT_GE(kuz_m.min_algebraic_degree, 6u);
    EXPECT_NEAR(kuz_m.sac_mean, 0.5, 0.02);

    // Инвариантность DDT и LAT относительно обращения биективного S-блока
    EXPECT_EQ(aes_inv_m.differential_uniformity, aes_m.differential_uniformity);
    EXPECT_EQ(aes_inv_m.nonlinearity, aes_m.nonlinearity);
    EXPECT_EQ(kuz_inv_m.differential_uniformity, kuz_m.differential_uniformity);
    EXPECT_EQ(kuz_inv_m.nonlinearity, kuz_m.nonlinearity);
}

// ============================================================================
// 2. Лавинный эффект: пороундовая диффузия, SAC и BIC
// ============================================================================

TEST(AvalancheAnalysisTest, Round1DiffusionContrastAndFullRoundConvergence) {
    const Bytes key32 = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    const auto aes_profile = analysis::measure_plaintext_avalanche(aes256, 2'000, false, 0x101ULL);
    const auto kuz_profile = analysis::measure_plaintext_avalanche(kuz, 2'000, false, 0x102ULL);

    ASSERT_EQ(aes_profile.size(), 14u);
    ASSERT_EQ(kuz_profile.size(), 9u);

    // Раунд 1: в AES 1 бит влияет максимум на 1 столбец (32 бита -> среднее ~16 бит),
    // тогда как в Кузнечике MDS-матрица L перемешивает весь 128-битный блок уже за 1 раунд (~64 бита)
    EXPECT_LE(aes_profile[0].max_bits, 32u);
    EXPECT_NEAR(aes_profile[0].mean_bits, 16.0, 2.0);
    EXPECT_NEAR(kuz_profile[0].mean_bits, 64.0, 2.0);

    // К 2-му полному раунду AES (ShiftRows + MixColumns) также достигает полной диффузии
    EXPECT_NEAR(aes_profile[1].mean_ratio, 0.5, 0.03);

    // На полном числе раундов оба шифра сходятся к идеальным 50% (СКО ~ sqrt(32) = 5.66)
    EXPECT_NEAR(aes_profile.back().mean_ratio, 0.5, 0.01);
    EXPECT_NEAR(aes_profile.back().std_dev_bits, 5.657, 0.5);
    EXPECT_NEAR(kuz_profile.back().mean_ratio, 0.5, 0.01);
    EXPECT_NEAR(kuz_profile.back().std_dev_bits, 5.657, 0.5);
}

TEST(AvalancheAnalysisTest, KeyAvalancheFullRounds) {
    aes::AesTTable aes256(aes::AesKeySize::Bits256);
    kuznyechik::KuznyechikLsx kuz;

    const auto aes_key_av = analysis::measure_key_avalanche(aes256, 500, false, 0x201ULL);
    const auto kuz_key_av = analysis::measure_key_avalanche(kuz, 500, false, 0x202ULL);

    ASSERT_EQ(aes_key_av.size(), 14u);
    ASSERT_EQ(kuz_key_av.size(), 9u);
    EXPECT_NEAR(aes_key_av.back().mean_ratio, 0.5, 0.015);
    EXPECT_NEAR(kuz_key_av.back().mean_ratio, 0.5, 0.015);
}

TEST(AvalancheAnalysisTest, SacMatrixAndBicStructuralChecks) {
    const Bytes key32 = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    // Структурный тест BIC на 1-м раунде при фиксированном входном бите 0:
    // AES затрагивает ровно 32 выходных бита (1 столбец), Кузнечик — все 128 бит.
    const auto aes_bic_r1 = analysis::measure_bic(aes256, 1, 1'024, 0, false, 0x301ULL);
    const auto kuz_bic_r1 = analysis::measure_bic(kuz, 1, 1'024, 0, false, 0x302ULL);
    EXPECT_EQ(aes_bic_r1.active_output_bits, 32u);
    EXPECT_EQ(kuz_bic_r1.active_output_bits, 128u);

    // Полное число раундов: SAC близок к 0.5, BIC показывает независимость пар выходных бит
    const auto aes_sac = analysis::measure_sac_matrix(aes256, 14, 128, true, 0x303ULL);
    const auto kuz_sac = analysis::measure_sac_matrix(kuz, 9, 128, false, 0x304ULL);
    EXPECT_NEAR(aes_sac.mean_prob, 0.5, 0.01);
    EXPECT_LT(aes_sac.rmse_from_half, 0.06);
    EXPECT_NEAR(kuz_sac.mean_prob, 0.5, 0.01);
    EXPECT_LT(kuz_sac.rmse_from_half, 0.06);

    const auto aes_bic_full = analysis::measure_bic(aes256, 14, 2'048, 0, true, 0x305ULL);
    const auto kuz_bic_full = analysis::measure_bic(kuz, 9, 2'048, 0, false, 0x306ULL);
    EXPECT_EQ(aes_bic_full.active_output_bits, 128u);
    EXPECT_EQ(aes_bic_full.evaluated_pairs, 128u * 127u / 2u);
    EXPECT_LT(aes_bic_full.mean_abs_corr, 0.03);
    EXPECT_LT(aes_bic_full.max_abs_corr, 0.15);

    EXPECT_EQ(kuz_bic_full.active_output_bits, 128u);
    EXPECT_LT(kuz_bic_full.mean_abs_corr, 0.03);
    EXPECT_LT(kuz_bic_full.max_abs_corr, 0.15);
}

TEST(AvalancheAnalysisTest, ArgumentValidation) {
    aes::AesTTable aes128(aes::AesKeySize::Bits128, Bytes(16, 0));
    EXPECT_THROW(
        static_cast<void>(analysis::measure_plaintext_avalanche(aes128, 0)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_key_avalanche(aes128, 0)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_sac_matrix(aes128, 0, 16)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_sac_matrix(aes128, 10, 0)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_bic(aes128, 10, 1, 0)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_bic(aes128, 10, 64, 128)),
        std::out_of_range);
}

}  // namespace crypto_bench::tests
