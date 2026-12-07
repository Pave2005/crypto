#include "crypto_bench/kuznyechik/kuznyechik_ct.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <span>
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

void verify_gost_kat(IBlockCipher& cipher) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Block128 pt = hex_to_block("1122334455667700ffeeddccbbaa9988");
    const Block128 expected_ct = hex_to_block("7f679d90bebc24305a468d42b9d4edcd");

    cipher.set_key(key);
    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct) << cipher.name() << " KAT encrypt failed";
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt) << cipher.name() << " KAT decrypt failed";
}

void cross_validate_against_ref(
    kuznyechik::KuznyechikRef& ref,
    IBlockCipher& candidate,
    std::uint64_t seed) {
    ASSERT_EQ(ref.key_size(), candidate.key_size());
    ASSERT_EQ(ref.num_rounds(), candidate.num_rounds());

    std::mt19937_64 rng(seed);
    const Bytes key = make_random_bytes(rng, ref.key_size());
    ref.set_key(key);
    candidate.set_key(key);

    // 1. 10 000 случайных блоков: одиночные и пакетные вызовы (четные/нечетные хвосты)
    constexpr std::size_t kNumBlocks = 10'000;
    std::vector<Block128> plain(kNumBlocks);
    std::vector<Block128> ref_ct(kNumBlocks);
    std::vector<Block128> cand_ct(kNumBlocks);
    std::vector<Block128> cand_pt(kNumBlocks);

    for (std::size_t i = 0; i < kNumBlocks; ++i) {
        plain[i] = make_random_block(rng);
        ref_ct[i] = ref.encrypt_block(plain[i]);
    }

    for (std::size_t i = 0; i < 256; ++i) {
        ASSERT_EQ(candidate.encrypt_block(plain[i]), ref_ct[i])
            << candidate.name() << " encrypt_block mismatch at i=" << i;
        ASSERT_EQ(candidate.decrypt_block(ref_ct[i]), plain[i])
            << candidate.name() << " decrypt_block mismatch at i=" << i;
    }

    for (std::size_t count : {std::size_t{0}, std::size_t{1}, std::size_t{2},
                              std::size_t{3}, std::size_t{4}, std::size_t{5},
                              std::size_t{7}, kNumBlocks}) {
        const auto in_span = std::span<const Block128>{plain.data(), count};
        const auto ct_span = std::span<Block128>{cand_ct.data(), count};
        const auto pt_span = std::span<Block128>{cand_pt.data(), count};

        candidate.encrypt_blocks(in_span, ct_span);
        for (std::size_t i = 0; i < count; ++i) {
            ASSERT_EQ(cand_ct[i], ref_ct[i])
                << candidate.name() << " encrypt_blocks mismatch (count=" << count
                << ", i=" << i << ")";
        }

        candidate.decrypt_blocks(ct_span, pt_span);
        for (std::size_t i = 0; i < count; ++i) {
            ASSERT_EQ(cand_pt[i], plain[i])
                << candidate.name() << " decrypt_blocks mismatch (count=" << count
                << ", i=" << i << ")";
        }
    }

    // 2. Все усеченные раунды r = 1..9 для обоих значений omit_final_linear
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

void verify_error_handling_and_rekey(IBlockCipher& cipher, std::uint64_t seed) {
    const Block128 zero{};
    EXPECT_THROW(static_cast<void>(cipher.encrypt_block(zero)), std::logic_error);
    EXPECT_THROW(static_cast<void>(cipher.decrypt_block(zero)), std::logic_error);
    EXPECT_THROW(cipher.set_key(Bytes(16, 0)), std::invalid_argument);

    std::mt19937_64 rng(seed);
    const Bytes key1 = make_random_bytes(rng, 32);
    const Bytes key2 = make_random_bytes(rng, 32);
    const Block128 pt = make_random_block(rng);

    cipher.set_key(key1);
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(pt, 0)), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(pt, 10)), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(cipher.decrypt_rounds(pt, 0)), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(cipher.decrypt_rounds(pt, 10)), std::invalid_argument);

    std::vector<Block128> in(4, pt);
    std::vector<Block128> out(3);
    EXPECT_THROW(cipher.encrypt_blocks(in, out), std::invalid_argument);
    EXPECT_THROW(cipher.decrypt_blocks(in, out), std::invalid_argument);

    // Повторная установка другого ключа должна полностью обновлять enc и dec ключи
    kuznyechik::KuznyechikRef ref(key2);
    cipher.set_key(key2);
    const Block128 expected_ct = ref.encrypt_block(pt);
    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct);
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt);
}

}  // namespace

TEST(KuznyechikCrossTest, LsxKatAndEquivalence) {
    kuznyechik::KuznyechikLsx lsx;
    verify_gost_kat(lsx);

    kuznyechik::KuznyechikRef ref;
    cross_validate_against_ref(ref, lsx, 0x15A1'3412ULL);
}

TEST(KuznyechikCrossTest, CtKatAndEquivalence) {
    kuznyechik::KuznyechikCt ct;
    verify_gost_kat(ct);

    kuznyechik::KuznyechikRef ref;
    cross_validate_against_ref(ref, ct, 0xC700'3412ULL);
}

TEST(KuznyechikCrossTest, ErrorHandlingAndReKeying) {
    kuznyechik::KuznyechikLsx lsx;
    kuznyechik::KuznyechikCt ct;

    verify_error_handling_and_rekey(lsx, 0xE110'0001ULL);
    verify_error_handling_and_rekey(ct, 0xE110'0002ULL);
}

TEST(KuznyechikCrossTest, NeonBackendEnabledOnArm64) {
#if defined(__aarch64__)
    EXPECT_EQ(CRYPTO_BENCH_HAS_NEON, 1) << "KuznyechikLsx should use NEON on ARM64";
    EXPECT_TRUE(kuznyechik::KuznyechikCt::uses_neon_simd())
        << "KuznyechikCt should use NEON vqtbl4q_u8/vmull_p8 on ARM64";
#else
    GTEST_SKIP() << "Not an ARM64 target; scalar fallback is expected";
#endif
}

}  // namespace crypto_bench::tests
