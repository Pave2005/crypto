#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/attacks/integral_attack.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ct.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <stdexcept>
#include <vector>

namespace crypto_bench::tests {

namespace {

Bytes make_random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

}  // namespace

// ============================================================================
// 1. Интегральный отличитель: 3 раунда у AES против 2 раундов у «Кузнечика»
// ============================================================================

TEST(IntegralAttackTest, DistinguisherDepthContrastAesVsKuznyechik) {
    const Bytes key16 = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes key32 = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    aes::AesTTable aes128(aes::AesKeySize::Bits128, key16);
    kuznyechik::KuznyechikLsx kuz(key32);

    // AES: полная сбалансированность сохраняется через 1, 2 и 3 полных раунда,
    // но разрушается на 4-м раунде (из-за 4-го S-слоя)
    for (std::size_t r : {std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
        const auto chk = attacks::check_integral_balance(aes128, r, false, 0, 0x100ULL + r);
        EXPECT_TRUE(chk.all_balanced) << "AES should remain balanced at round " << r;
        EXPECT_EQ(chk.balanced_bytes, kBlockSize);
    }
    const auto aes_r4 = attacks::check_integral_balance(aes128, 4, true, 0, 0x104ULL);
    EXPECT_FALSE(aes_r4.all_balanced);

    // «Кузнечик»: из-за полной диффузии L за 1 раунд баланс держится на 1-м и 2-м раундах,
    // но разрушается уже на 3-м раунде — глубина отличителя ровно на 1 раунд меньше
    for (std::size_t r : {std::size_t{1}, std::size_t{2}}) {
        const auto chk = attacks::check_integral_balance(kuz, r, false, 0, 0x200ULL + r);
        EXPECT_TRUE(chk.all_balanced) << "Kuznyechik should remain balanced at round " << r;
        EXPECT_EQ(chk.balanced_bytes, kBlockSize);
    }
    const auto kuz_r3 = attacks::check_integral_balance(kuz, 3, false, 0, 0x203ULL);
    EXPECT_FALSE(kuz_r3.all_balanced);
}

// ============================================================================
// 2. Обращение расписания ключей AES-128 для всех раундов r = 0..10
// ============================================================================

TEST(IntegralAttackTest, Aes128KeyScheduleInversionAllRounds) {
    const Bytes key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    aes::AesRef ref(aes::AesKeySize::Bits128, key);
    const auto rkeys = ref.round_keys();
    ASSERT_EQ(rkeys.size(), 11u);

    for (std::size_t r = 0; r <= 10; ++r) {
        EXPECT_EQ(attacks::invert_aes128_round_key(rkeys[r], r), key)
            << "Failed to invert AES-128 round key at r=" << r;
    }

    EXPECT_THROW(
        static_cast<void>(attacks::invert_aes128_round_key(rkeys[0], 11)),
        std::invalid_argument);
}

// ============================================================================
// 3. Square-атака на 4-раундовый AES-128 (все 3 реализации и случайные ключи)
// ============================================================================

TEST(IntegralAttackTest, Aes128FourRoundFullKeyRecovery) {
    std::mt19937_64 rng(0x5041'A128ULL);

    // 5 случайных ключей на AesRef + проверка на AesTTable и AesArmCrypto
    for (std::size_t trial = 0; trial < 5; ++trial) {
        const Bytes key = make_random_bytes(rng, 16);
        aes::AesRef ref(aes::AesKeySize::Bits128, key);

        const auto res = attacks::square_attack_aes128_4r(ref, 8, 0xAA00ULL + trial);
        ASSERT_TRUE(res.success) << "AES-128 4r Square attack failed on trial " << trial;
        EXPECT_EQ(res.recovered_k4, ref.round_keys()[4]);
        EXPECT_EQ(res.recovered_master_key, key);
        EXPECT_GE(res.lambda_sets_used, 1u);
        EXPECT_LE(res.lambda_sets_used, 5u);
        EXPECT_EQ(res.chosen_plaintexts, res.lambda_sets_used * 256u);
    }

    // Проверка на оптимизированных бэкендах (черный ящик)
    const Bytes kat_key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    aes::AesTTable ttable(aes::AesKeySize::Bits128, kat_key);
    const auto res_tt = attacks::square_attack_aes128_4r(ttable, 8, 0xAA99ULL);
    ASSERT_TRUE(res_tt.success);
    EXPECT_EQ(res_tt.recovered_master_key, kat_key);

    if (aes::AesArmCrypto::is_supported()) {
        aes::AesArmCrypto hw(aes::AesKeySize::Bits128, kat_key);
        const auto res_hw = attacks::square_attack_aes128_4r(hw, 8, 0xAA99ULL);
        ASSERT_TRUE(res_hw.success);
        EXPECT_EQ(res_hw.recovered_master_key, kat_key);
    }
}

// ============================================================================
// 4. Square-атака на 3-раундовый «Кузнечик» (все 3 реализации и случайные ключи)
// ============================================================================

TEST(IntegralAttackTest, KuznyechikThreeRoundKeyK4Recovery) {
    // Контрольный ключ ГОСТ Р 34.12-2015: ожидаемый K_4 = 3d4553d8e9cfec6815ebadc40a9ffd04
    const Bytes gost_key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Block128 expected_gost_k4 = hex_to_block("3d4553d8e9cfec6815ebadc40a9ffd04");

    kuznyechik::KuznyechikRef ref_gost(gost_key);
    kuznyechik::KuznyechikLsx lsx_gost(gost_key);
    kuznyechik::KuznyechikCt ct_gost(gost_key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&ref_gost),
                                       static_cast<const IBlockCipher*>(&lsx_gost),
                                       static_cast<const IBlockCipher*>(&ct_gost)}) {
        const auto res = attacks::square_attack_kuznyechik_3r(*cipher, 8, 0x3412ULL);
        ASSERT_TRUE(res.success) << cipher->name() << " 3r Square attack failed";
        EXPECT_EQ(res.recovered_k4, expected_gost_k4) << cipher->name();

        Block128 check_k4 = res.recovered_k4_equiv;
        kuznyechik::apply_l(check_k4);
        EXPECT_EQ(check_k4, expected_gost_k4);
    }

    // 5 случайных 256-битных ключей
    std::mt19937_64 rng(0x5041'3412ULL);
    for (std::size_t trial = 0; trial < 5; ++trial) {
        const Bytes key = make_random_bytes(rng, 32);
        kuznyechik::KuznyechikRef ref(key);
        kuznyechik::KuznyechikLsx lsx(key);

        const auto res = attacks::square_attack_kuznyechik_3r(lsx, 8, 0xBB00ULL + trial);
        ASSERT_TRUE(res.success) << "Kuznyechik 3r Square attack failed on trial " << trial;
        EXPECT_EQ(res.recovered_k4, ref.round_keys()[3]);
        EXPECT_GE(res.lambda_sets_used, 1u);
        EXPECT_LE(res.lambda_sets_used, 5u);
        EXPECT_EQ(res.chosen_plaintexts, res.lambda_sets_used * 256u);
    }
}

TEST(IntegralAttackTest, ArgumentValidation) {
    aes::AesTTable aes128(aes::AesKeySize::Bits128, Bytes(16, 0));
    aes::AesTTable aes256(aes::AesKeySize::Bits256, Bytes(32, 0));
    kuznyechik::KuznyechikLsx kuz(Bytes(32, 0));

    EXPECT_THROW(
        static_cast<void>(attacks::check_integral_balance(aes128, 0)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::check_integral_balance(aes128, 3, false, 16)),
        std::out_of_range);

    EXPECT_THROW(
        static_cast<void>(attacks::square_attack_aes128_4r(aes256)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::square_attack_aes128_4r(aes128, 0)),
        std::invalid_argument);

    EXPECT_THROW(
        static_cast<void>(attacks::square_attack_kuznyechik_3r(aes128)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::square_attack_kuznyechik_3r(kuz, 0)),
        std::invalid_argument);
}

}  // namespace crypto_bench::tests
