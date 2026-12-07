#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace crypto_bench::tests {

namespace {

struct GcmKatVector {
    const char* name;
    std::string_view key;
    std::string_view iv;
    std::string_view pt;
    std::string_view aad;
    std::string_view ct;
    std::string_view tag;
};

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

void run_gcm_kat(IBlockCipher& cipher, const GcmKatVector& tc) {
    const Bytes key = hex_to_bytes(tc.key);
    const Bytes iv = hex_to_bytes(tc.iv);
    const Bytes pt = hex_to_bytes(tc.pt);
    const Bytes aad = hex_to_bytes(tc.aad);
    const Bytes expected_ct = hex_to_bytes(tc.ct);
    const Bytes expected_tag = hex_to_bytes(tc.tag);

    cipher.set_key(key);
    const auto res = modes::gcm_encrypt(cipher, pt, iv, aad);
    EXPECT_EQ(res.ciphertext, expected_ct) << cipher.name() << " / " << tc.name << " CT mismatch";
    EXPECT_EQ(res.tag, expected_tag) << cipher.name() << " / " << tc.name << " Tag mismatch";

    const Bytes dec = modes::gcm_decrypt(cipher, res.ciphertext, iv, aad, res.tag);
    EXPECT_EQ(dec, pt) << cipher.name() << " / " << tc.name << " Decrypt mismatch";
}

}  // namespace

// ============================================================================
// 1. Кросс-валидация GF(2^128) умножения: ARMv8 PMULL vs скалярный эталон
// ============================================================================

TEST(GcmFieldTest, EdgeCasesAndPmullEquivalence) {
    const Block128 zero{};
    const Block128 one = hex_to_block("80000000000000000000000000000000");     // x^0 = 1
    const Block128 x1 = hex_to_block("40000000000000000000000000000000");      // x^1
    const Block128 x127 = hex_to_block("00000000000000000000000000000001");    // x^127
    const Block128 r_poly = hex_to_block("e1000000000000000000000000000000");  // 1+x+x^2+x^7

    // Проверка тождеств поля и редукции x^128 = 1 + x + x^2 + x^7
    EXPECT_EQ(modes::gcm_gf128_mul_scalar(x127, x1), r_poly);
    EXPECT_EQ(modes::gcm_gf128_mul(x127, x1), r_poly);
    EXPECT_EQ(modes::gcm_gf128_mul(x127, zero), zero);
    EXPECT_EQ(modes::gcm_gf128_mul(x127, one), x127);
    EXPECT_EQ(modes::gcm_gf128_mul(x127, x127), modes::gcm_gf128_mul_scalar(x127, x127));

    // 10 000 случайных пар: побитовое совпадение PMULL и скалярной реализации
    std::mt19937_64 rng(0x6C00'1280ULL);
    for (std::size_t i = 0; i < 10'000; ++i) {
        const Block128 a = make_random_block(rng);
        const Block128 b = make_random_block(rng);
        const Block128 ref = modes::gcm_gf128_mul_scalar(a, b);
        const Block128 fast = modes::gcm_gf128_mul(a, b);
        ASSERT_EQ(fast, ref) << "GF(2^128) mismatch at i=" << i;
    }

#if defined(__aarch64__)
    EXPECT_TRUE(modes::gcm_pmull_supported())
        << "Expected ARMv8 PMULL (vmull_p64) to be enabled on ARM64";
#endif
}

// ============================================================================
// 2. Официальные KAT-векторы NIST SP 800-38D / McGrew-Viega (AES-128 и AES-256)
// ============================================================================

TEST(GcmKatTest, Aes128OfficialVectors) {
    const std::vector<GcmKatVector> vectors = {
        {
            "TC1_Empty",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a"
        },
        {
            "TC2_ZeroBlock",
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf"
        },
        {
            "TC3_64B_NoAad",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b391aafd255",
            "",
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091473f5985",
            "4d5c2af327cd64a62cf35abd2ba6fab4"
        },
        {
            "TC4_60B_WithAad",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47"
        },
        {
            "TC5_60B_WithAad_64bitIV",
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbad",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "61353b4c2806934a777ff51fa22a4755"
            "699b2a714fcdc6f83766e5f97b6c7423"
            "73806900e49f24b22b097544d4896b42"
            "4989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb"
        }
    };

    aes::AesRef ref(aes::AesKeySize::Bits128);
    aes::AesTTable ttable(aes::AesKeySize::Bits128);
    for (const auto& tc : vectors) {
        run_gcm_kat(ref, tc);
        run_gcm_kat(ttable, tc);
    }

    if (aes::AesArmCrypto::is_supported()) {
        aes::AesArmCrypto hw(aes::AesKeySize::Bits128);
        for (const auto& tc : vectors) {
            run_gcm_kat(hw, tc);
        }
    }
}

TEST(GcmKatTest, Aes256OfficialVectors) {
    const std::vector<GcmKatVector> vectors = {
        {
            "TC13_Empty",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b"
        },
        {
            "TC14_ZeroBlock",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "00000000000000000000000000000000",
            "",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919"
        },
        {
            "TC15_64B_NoAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b391aafd255",
            "",
            "522dc1f099567d07f47f37a32a84427d"
            "643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838"
            "c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c"
        },
        {
            "TC16_60B_WithAad",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d"
            "643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838"
            "c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b"
        },
        {
            "TC17_60B_WithAad_64bitIV",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbad",
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "c3762df1ca787d32ae47c13bf19844cb"
            "af1ae14d0b976afac52ff7d79bba9de0"
            "feb582d33934a4f0954cc2363bc73f78"
            "62ac430e64abe499f47c9b1f",
            "3a337dbf46a792c45e454913fe2ea8f2"
        }
    };

    aes::AesRef ref(aes::AesKeySize::Bits256);
    aes::AesTTable ttable(aes::AesKeySize::Bits256);
    for (const auto& tc : vectors) {
        run_gcm_kat(ref, tc);
        run_gcm_kat(ttable, tc);
    }

    if (aes::AesArmCrypto::is_supported()) {
        aes::AesArmCrypto hw(aes::AesKeySize::Bits256);
        for (const auto& tc : vectors) {
            run_gcm_kat(hw, tc);
        }
    }
}

// ============================================================================
// 3. Проверка целостности (подделка CT/AAD/IV/Tag), усеченные теги и Кузнечик
// ============================================================================

TEST(GcmSecurityTest, TamperingDetectionAndValidation) {
    const Bytes key = hex_to_bytes("feffe9928665731c6d6a8f9467308308");
    const Bytes iv = hex_to_bytes("cafebabefacedbaddecaf888");
    const Bytes aad = hex_to_bytes("feedfacedeadbeef");
    const Bytes pt = hex_to_bytes("00112233445566778899aabbccddeeff010203");

    aes::AesTTable cipher(aes::AesKeySize::Bits128, key);
    const auto res = modes::gcm_encrypt(cipher, pt, iv, aad);

    // Искажение 1 бита в шифртексте
    Bytes bad_ct = res.ciphertext;
    bad_ct[7] ^= 0x01u;
    EXPECT_THROW(
        static_cast<void>(modes::gcm_decrypt(cipher, bad_ct, iv, aad, res.tag)),
        modes::AuthenticationError);

    // Искажение 1 бита в AAD
    Bytes bad_aad = aad;
    bad_aad[0] ^= 0x80u;
    EXPECT_THROW(
        static_cast<void>(modes::gcm_decrypt(cipher, res.ciphertext, iv, bad_aad, res.tag)),
        modes::AuthenticationError);

    // Искажение 1 бита в IV
    Bytes bad_iv = iv;
    bad_iv.back() ^= 0x01u;
    EXPECT_THROW(
        static_cast<void>(modes::gcm_decrypt(cipher, res.ciphertext, bad_iv, aad, res.tag)),
        modes::AuthenticationError);

    // Искажение 1 бита в теге
    Bytes bad_tag = res.tag;
    bad_tag.back() ^= 0x01u;
    EXPECT_THROW(
        static_cast<void>(modes::gcm_decrypt(cipher, res.ciphertext, iv, aad, bad_tag)),
        modes::AuthenticationError);

    // Усеченные теги (12, 8 и 4 байта) совпадают с префиксом полного тега
    for (std::size_t tlen : {std::size_t{12}, std::size_t{8}, std::size_t{4}}) {
        const auto trunc = modes::gcm_encrypt(cipher, pt, iv, aad, modes::GcmConfig{tlen});
        ASSERT_EQ(trunc.tag.size(), tlen);
        EXPECT_EQ(trunc.tag, Bytes(res.tag.begin(), res.tag.begin() + static_cast<std::ptrdiff_t>(tlen)));
        EXPECT_EQ(modes::gcm_decrypt(cipher, trunc.ciphertext, iv, aad, trunc.tag), pt);
    }

    // Невалидные аргументы
    EXPECT_THROW(static_cast<void>(modes::gcm_encrypt(cipher, pt, Bytes{}, aad)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::gcm_encrypt(cipher, pt, iv, aad, modes::GcmConfig{3})),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::gcm_encrypt(cipher, pt, iv, aad, modes::GcmConfig{17})),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::gcm_decrypt(cipher, res.ciphertext, iv, aad, Bytes(3, 0))),
                 std::invalid_argument);
}

TEST(GcmPropertyTest, GenericCipherKuznyechikAndLargeBuffers) {
    std::mt19937_64 rng(0x6C34'1200ULL);
    const Bytes key = make_random_bytes(rng, 32);

    kuznyechik::KuznyechikLsx kuz(key);
    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&kuz),
                                       static_cast<const IBlockCipher*>(&aes256)}) {
        for (std::size_t iv_len : {std::size_t{12}, std::size_t{16}, std::size_t{23}}) {
            const Bytes iv = make_random_bytes(rng, iv_len);
            for (std::size_t pt_len : {std::size_t{0}, std::size_t{1}, std::size_t{15},
                                       std::size_t{16}, std::size_t{17}, std::size_t{1000},
                                       std::size_t{70'003}}) {
                const Bytes pt = make_random_bytes(rng, pt_len);
                const Bytes aad = make_random_bytes(rng, (pt_len % 37) + 1);

                const auto res = modes::gcm_encrypt(*cipher, pt, iv, aad);
                ASSERT_EQ(res.ciphertext.size(), pt.size());
                ASSERT_EQ(res.tag.size(), kBlockSize);

                const Bytes dec = modes::gcm_decrypt(*cipher, res.ciphertext, iv, aad, res.tag);
                EXPECT_EQ(dec, pt) << cipher->name() << " pt_len=" << pt_len << " iv_len=" << iv_len;
            }
        }
    }
}

}  // namespace crypto_bench::tests
