#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <stdexcept>
#include <vector>

namespace crypto_bench::tests {

namespace {

Block128 make_random_block(std::mt19937_64& rng) {
    Block128 b{};
    const std::uint64_t hi = rng();
    const std::uint64_t lo = rng();
    for (std::size_t i = 0; i < 8; ++i) {
        b[i] = static_cast<std::uint8_t>((hi >> (56 - 8 * i)) & 0xffu);
        b[8 + i] = static_cast<std::uint8_t>((lo >> (56 - 8 * i)) & 0xffu);
    }
    return b;
}

Bytes make_random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

void cross_validate_against_ref(
    aes::AesRef& ref,
    IBlockCipher& candidate,
    std::uint64_t seed) {
    ASSERT_EQ(ref.key_size(), candidate.key_size());
    ASSERT_EQ(ref.num_rounds(), candidate.num_rounds());

    std::mt19937_64 rng(seed);
    const Bytes key = make_random_bytes(rng, ref.key_size());
    ref.set_key(key);
    candidate.set_key(key);

    // 1. 10 000 случайных блоков: одиночные и пакетные вызовы (включая 4-блочный конвейер)
    constexpr std::size_t kNumBlocks = 10'000;
    std::vector<Block128> plain(kNumBlocks);
    std::vector<Block128> ref_ct(kNumBlocks);
    std::vector<Block128> cand_ct(kNumBlocks);
    std::vector<Block128> cand_pt(kNumBlocks);

    for (std::size_t i = 0; i < kNumBlocks; ++i) {
        plain[i] = make_random_block(rng);
        ref_ct[i] = ref.encrypt_block(plain[i]);
    }

    // Проверка одиночных вызовов на первых 256 блоках
    for (std::size_t i = 0; i < 256; ++i) {
        ASSERT_EQ(candidate.encrypt_block(plain[i]), ref_ct[i])
            << candidate.name() << " encrypt_block mismatch at i=" << i;
        ASSERT_EQ(candidate.decrypt_block(ref_ct[i]), plain[i])
            << candidate.name() << " decrypt_block mismatch at i=" << i;
    }

    // Проверка пакетного API на размерах с разными остатками от деления на 4
    for (std::size_t count : {std::size_t{0}, std::size_t{1}, std::size_t{3},
                              std::size_t{4}, std::size_t{5}, std::size_t{7}, kNumBlocks}) {
        auto in_span = std::span<const Block128>{plain.data(), count};
        auto ct_span = std::span<Block128>{cand_ct.data(), count};
        auto pt_span = std::span<Block128>{cand_pt.data(), count};

        candidate.encrypt_blocks(in_span, ct_span);
        for (std::size_t i = 0; i < count; ++i) {
            ASSERT_EQ(cand_ct[i], ref_ct[i])
                << candidate.name() << " encrypt_blocks mismatch (count=" << count << ", i=" << i << ")";
        }

        candidate.decrypt_blocks(ct_span, pt_span);
        for (std::size_t i = 0; i < count; ++i) {
            ASSERT_EQ(cand_pt[i], plain[i])
                << candidate.name() << " decrypt_blocks mismatch (count=" << count << ", i=" << i << ")";
        }
    }

    // 2. Все усеченные раунды r = 1..Nr для обоих значений omit_final_linear
    for (std::size_t r = 1; r <= ref.num_rounds(); ++r) {
        for (bool omit_linear : {false, true}) {
            for (std::size_t i = 0; i < 16; ++i) {
                const Block128 p = make_random_block(rng);
                const Block128 expected_c = ref.encrypt_rounds(p, r, omit_linear);
                const Block128 got_c = candidate.encrypt_rounds(p, r, omit_linear);
                ASSERT_EQ(got_c, expected_c)
                    << candidate.name() << " encrypt_rounds mismatch at r=" << r
                    << ", omit_final_linear=" << omit_linear;

                const Block128 got_p = candidate.decrypt_rounds(expected_c, r, omit_linear);
                ASSERT_EQ(got_p, p)
                    << candidate.name() << " decrypt_rounds mismatch at r=" << r
                    << ", omit_final_linear=" << omit_linear;
            }
        }
    }
}

void verify_fips_kat(IBlockCipher& aes128, IBlockCipher& aes256) {
    // FIPS 197 Appendix B (AES-128)
    aes128.set_key(hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c"));
    const Block128 pt128 = hex_to_block("3243f6a8885a308d313198a2e0370734");
    const Block128 ct128 = hex_to_block("3925841d02dc09fbdc118597196a0b32");
    EXPECT_EQ(aes128.encrypt_block(pt128), ct128);
    EXPECT_EQ(aes128.decrypt_block(ct128), pt128);

    // FIPS 197 Appendix C.3 (AES-256)
    aes256.set_key(hex_to_bytes(
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"));
    const Block128 pt256 = hex_to_block("00112233445566778899aabbccddeeff");
    const Block128 ct256 = hex_to_block("8ea2b7ca516745bfeafc49904b496089");
    EXPECT_EQ(aes256.encrypt_block(pt256), ct256);
    EXPECT_EQ(aes256.decrypt_block(ct256), pt256);
}

}  // namespace

TEST(AesCrossTest, TTableKatAndEquivalence) {
    aes::AesTTable t128(aes::AesKeySize::Bits128);
    aes::AesTTable t256(aes::AesKeySize::Bits256);
    verify_fips_kat(t128, t256);

    aes::AesRef ref128(aes::AesKeySize::Bits128);
    aes::AesRef ref256(aes::AesKeySize::Bits256);
    cross_validate_against_ref(ref128, t128, 0x77128ULL);
    cross_validate_against_ref(ref256, t256, 0x77256ULL);
}

TEST(AesCrossTest, ArmCryptoKatAndEquivalence) {
    if (!aes::AesArmCrypto::is_supported()) {
        GTEST_SKIP() << "ARMv8 AES Crypto extensions not enabled on this target";
    }

    aes::AesArmCrypto hw128(aes::AesKeySize::Bits128);
    aes::AesArmCrypto hw256(aes::AesKeySize::Bits256);
    verify_fips_kat(hw128, hw256);

    aes::AesRef ref128(aes::AesKeySize::Bits128);
    aes::AesRef ref256(aes::AesKeySize::Bits256);
    cross_validate_against_ref(ref128, hw128, 0xA8128ULL);
    cross_validate_against_ref(ref256, hw256, 0xA8256ULL);
}

TEST(AesCrossTest, ArmCryptoSpanMismatchThrows) {
    if (!aes::AesArmCrypto::is_supported()) {
        GTEST_SKIP() << "ARMv8 AES Crypto extensions not enabled on this target";
    }

    aes::AesArmCrypto hw(aes::AesKeySize::Bits128, Bytes(16, 0));
    std::vector<Block128> in(4);
    std::vector<Block128> out(3);
    EXPECT_THROW(hw.encrypt_blocks(in, out), std::invalid_argument);
    EXPECT_THROW(hw.decrypt_blocks(in, out), std::invalid_argument);
}

}  // namespace crypto_bench::tests
