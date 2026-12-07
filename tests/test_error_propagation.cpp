#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/analysis/error_propagation.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <stdexcept>

namespace crypto_bench::tests {

namespace {

void verify_classic_patterns(const IBlockCipher& cipher) {
    const analysis::ErrorPropagationConfig cfg{
        .num_blocks = 6,
        .target_block = 2,
        .num_trials = 250,
        .iv_blocks = 1,
        .seed = 0xE123'4567ULL
    };

    // ECB: разрушается только блок k (~64 бита)
    const auto ecb = analysis::measure_error_propagation(cipher, analysis::CipherMode::Ecb, cfg);
    EXPECT_FALSE(ecb.is_aead);
    EXPECT_DOUBLE_EQ(ecb.mean_affected_blocks, 1.0);
    EXPECT_NEAR(ecb.per_block[2].mean_flipped_bits, 64.0, 2.5);
    for (std::size_t b : {std::size_t{0}, std::size_t{1}, std::size_t{3},
                          std::size_t{4}, std::size_t{5}}) {
        EXPECT_DOUBLE_EQ(ecb.per_block[b].mean_flipped_bits, 0.0);
    }

    // CBC (16 Б IV): разрушается блок k (~64 бита) + ровно 1 бит в блоке k+1
    const auto cbc = analysis::measure_error_propagation(cipher, analysis::CipherMode::Cbc, cfg);
    EXPECT_DOUBLE_EQ(cbc.mean_affected_blocks, 2.0);
    EXPECT_NEAR(cbc.per_block[2].mean_flipped_bits, 64.0, 2.5);
    EXPECT_DOUBLE_EQ(cbc.per_block[3].mean_flipped_bits, 1.0);
    EXPECT_EQ(cbc.per_block[3].min_flipped_bits, 1u);
    EXPECT_EQ(cbc.per_block[3].max_flipped_bits, 1u);
    for (std::size_t b : {std::size_t{0}, std::size_t{1}, std::size_t{4}, std::size_t{5}}) {
        EXPECT_DOUBLE_EQ(cbc.per_block[b].mean_flipped_bits, 0.0);
    }

    // CFB (16 Б IV): зеркальный паттерн к CBC — ровно 1 бит в блоке k + разрушение блока k+1 (~64 бита)
    const auto cfb = analysis::measure_error_propagation(cipher, analysis::CipherMode::Cfb, cfg);
    EXPECT_DOUBLE_EQ(cfb.mean_affected_blocks, 2.0);
    EXPECT_DOUBLE_EQ(cfb.per_block[2].mean_flipped_bits, 1.0);
    EXPECT_EQ(cfb.per_block[2].min_flipped_bits, 1u);
    EXPECT_EQ(cfb.per_block[2].max_flipped_bits, 1u);
    EXPECT_NEAR(cfb.per_block[3].mean_flipped_bits, 64.0, 2.5);
    for (std::size_t b : {std::size_t{0}, std::size_t{1}, std::size_t{4}, std::size_t{5}}) {
        EXPECT_DOUBLE_EQ(cfb.per_block[b].mean_flipped_bits, 0.0);
    }

    // OFB и CTR: точная инверсия ровно 1 бита в блоке k без распространения
    for (auto mode : {analysis::CipherMode::Ofb, analysis::CipherMode::Ctr}) {
        const auto res = analysis::measure_error_propagation(cipher, mode, cfg);
        EXPECT_DOUBLE_EQ(res.mean_affected_blocks, 1.0);
        EXPECT_DOUBLE_EQ(res.mean_total_flipped_bits, 1.0);
        EXPECT_DOUBLE_EQ(res.per_block[2].mean_flipped_bits, 1.0);
        EXPECT_EQ(res.per_block[2].min_flipped_bits, 1u);
        EXPECT_EQ(res.per_block[2].max_flipped_bits, 1u);
        for (std::size_t b : {std::size_t{0}, std::size_t{1}, std::size_t{3},
                              std::size_t{4}, std::size_t{5}}) {
            EXPECT_DOUBLE_EQ(res.per_block[b].mean_flipped_bits, 0.0);
        }
    }
}

}  // namespace

TEST(ErrorPropagationTest, ClassicModesPatternsAesAndKuznyechik) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    verify_classic_patterns(aes256);
    verify_classic_patterns(kuz);
}

TEST(ErrorPropagationTest, Gost32ByteShiftRegisterPropagation) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    kuznyechik::KuznyechikLsx kuz(key);

    const analysis::ErrorPropagationConfig cfg{
        .num_blocks = 7,
        .target_block = 2,
        .num_trials = 200,
        .iv_blocks = 2,  // m = 2n = 256 бит (ГОСТ Р 34.13-2015)
        .seed = 0x3413'2222ULL
    };

    // При сдвиговом регистре m = 2n искажение C_2 затрагивает P_2 и P_4, оставляя P_3 нетронутым
    const auto cbc = analysis::measure_error_propagation(kuz, analysis::CipherMode::Cbc, cfg);
    EXPECT_DOUBLE_EQ(cbc.mean_affected_blocks, 2.0);
    EXPECT_NEAR(cbc.per_block[2].mean_flipped_bits, 64.0, 2.5);
    EXPECT_DOUBLE_EQ(cbc.per_block[3].mean_flipped_bits, 0.0);
    EXPECT_DOUBLE_EQ(cbc.per_block[4].mean_flipped_bits, 1.0);
    EXPECT_DOUBLE_EQ(cbc.per_block[5].mean_flipped_bits, 0.0);

    const auto cfb = analysis::measure_error_propagation(kuz, analysis::CipherMode::Cfb, cfg);
    EXPECT_DOUBLE_EQ(cfb.mean_affected_blocks, 2.0);
    EXPECT_DOUBLE_EQ(cfb.per_block[2].mean_flipped_bits, 1.0);
    EXPECT_DOUBLE_EQ(cfb.per_block[3].mean_flipped_bits, 0.0);
    EXPECT_NEAR(cfb.per_block[4].mean_flipped_bits, 64.0, 2.5);
    EXPECT_DOUBLE_EQ(cfb.per_block[5].mean_flipped_bits, 0.0);
}

TEST(ErrorPropagationTest, AeadModesRejectTamperingCompletely) {
    const Bytes key = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    const analysis::ErrorPropagationConfig cfg{6, 2, 100, 1, 0xAEAD'1111ULL};

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&aes256),
                                       static_cast<const IBlockCipher*>(&kuz)}) {
        for (auto mode : {analysis::CipherMode::Gcm, analysis::CipherMode::Mgm}) {
            const auto ep = analysis::measure_error_propagation(*cipher, mode, cfg);
            EXPECT_TRUE(ep.is_aead);
            EXPECT_EQ(ep.auth_rejections, cfg.num_trials);
            EXPECT_DOUBLE_EQ(ep.mean_total_flipped_bits, 0.0);
            EXPECT_DOUBLE_EQ(ep.mean_affected_blocks, 0.0);

            const auto tamper = analysis::measure_aead_tamper_detection(*cipher, mode, 100, 128, 32);
            EXPECT_EQ(tamper.ct_flip_rejected, 100u);
            EXPECT_EQ(tamper.tag_flip_rejected, 100u);
            EXPECT_EQ(tamper.aad_flip_rejected, 100u);
            EXPECT_EQ(tamper.iv_flip_rejected, 100u);
        }
    }
}

TEST(ErrorPropagationTest, AllModesBatchRunnerReturnsSevenModes) {
    aes::AesTTable aes128(aes::AesKeySize::Bits128, Bytes(16, 0x5a));
    const analysis::ErrorPropagationConfig cfg{5, 1, 32, 1, 0x7777ULL};

    const auto reports = analysis::measure_all_modes_error_propagation(aes128, cfg);
    ASSERT_EQ(reports.size(), 7u);
    EXPECT_EQ(reports[0].mode_name, "ECB");
    EXPECT_EQ(reports[1].mode_name, "CBC");
    EXPECT_EQ(reports[2].mode_name, "CFB");
    EXPECT_EQ(reports[3].mode_name, "OFB");
    EXPECT_EQ(reports[4].mode_name, "CTR");
    EXPECT_EQ(reports[5].mode_name, "GCM");
    EXPECT_EQ(reports[6].mode_name, "MGM");
    EXPECT_EQ(reports[5].auth_rejections, 32u);
    EXPECT_EQ(reports[6].auth_rejections, 32u);
}

TEST(ErrorPropagationTest, ArgumentValidation) {
    aes::AesTTable aes128(aes::AesKeySize::Bits128, Bytes(16, 0));

    EXPECT_THROW(
        static_cast<void>(analysis::measure_error_propagation(
            aes128, analysis::CipherMode::Ecb, {0, 0, 10, 1, 1})),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_error_propagation(
            aes128, analysis::CipherMode::Ecb, {4, 4, 10, 1, 1})),
        std::out_of_range);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_error_propagation(
            aes128, analysis::CipherMode::Ecb, {4, 1, 0, 1, 1})),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_error_propagation(
            aes128, analysis::CipherMode::Cbc, {4, 1, 10, 0, 1})),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_aead_tamper_detection(
            aes128, analysis::CipherMode::Ctr, 10, 64, 16)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(analysis::measure_aead_tamper_detection(
            aes128, analysis::CipherMode::Gcm, 0, 64, 16)),
        std::invalid_argument);
}

}  // namespace crypto_bench::tests
