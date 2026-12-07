#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ct.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/modes/mgm.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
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

Bytes make_valid_mgm_nonce(std::mt19937_64& rng) {
    Bytes nonce = make_random_bytes(rng, kBlockSize);
    nonce[0] &= 0x7fu;  // старший бит обязан быть 0 (0^1 || ICN)
    return nonce;
}

void store_be64_test(std::uint8_t* p, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<std::uint8_t>((v >> (56 - 8 * i)) & 0xffu);
    }
}

// Независимая пошаговая эталонная формула тега строго по RFC 9058 Section 4.1
Block128 reference_mgm_tag(
    const IBlockCipher& cipher,
    ByteSpan nonce,
    ByteSpan aad,
    ByteSpan ct) {
    Block128 z0{};
    std::memcpy(z0.data(), nonce.data(), kBlockSize);
    z0[0] |= 0x80u;
    Block128 z = cipher.encrypt_block(z0);

    Block128 acc{};
    auto process = [&](ByteSpan data) {
        for (std::size_t off = 0; off < data.size(); off += kBlockSize) {
            Block128 blk{};
            const std::size_t len = std::min(kBlockSize, data.size() - off);
            std::memcpy(blk.data(), data.data() + off, len);

            const Block128 h = cipher.encrypt_block(z);
            z = modes::mgm_incr_l(z);
            xor_block_inplace(acc, modes::mgm_gf128_mul_scalar(h, blk));
        }
    };

    process(aad);
    process(ct);

    Block128 len_blk{};
    store_be64_test(len_blk.data(), static_cast<std::uint64_t>(aad.size()) * 8ULL);
    store_be64_test(len_blk.data() + 8, static_cast<std::uint64_t>(ct.size()) * 8ULL);

    const Block128 h_len = cipher.encrypt_block(z);
    xor_block_inplace(acc, modes::mgm_gf128_mul_scalar(h_len, len_blk));
    return cipher.encrypt_block(acc);
}

}  // namespace

// ============================================================================
// 1. Поле GF(2^128) (ARMv8 PMULL vs скалярный эталон) и счетчики incr_l / incr_r
// ============================================================================

TEST(MgmFieldTest, FieldIdentitiesAndPmullEquivalence) {
    const Block128 zero{};
    const Block128 one = hex_to_block("00000000000000000000000000000001");     // w^0 = 1
    const Block128 w1 = hex_to_block("00000000000000000000000000000002");      // w^1
    const Block128 w127 = hex_to_block("80000000000000000000000000000000");    // w^127
    const Block128 g_poly = hex_to_block("00000000000000000000000000000087");  // w^7+w^2+w+1

    // w^127 * w = w^128 === w^7 + w^2 + w + 1 (mod f(w))
    EXPECT_EQ(modes::mgm_gf128_mul_scalar(w127, w1), g_poly);
    EXPECT_EQ(modes::mgm_gf128_mul(w127, w1), g_poly);
    EXPECT_EQ(modes::mgm_gf128_mul(w127, zero), zero);
    EXPECT_EQ(modes::mgm_gf128_mul(w127, one), w127);
    EXPECT_EQ(modes::mgm_gf128_mul(w127, w127), modes::mgm_gf128_mul_scalar(w127, w127));

    std::mt19937_64 rng(0x9058'1280ULL);
    for (std::size_t i = 0; i < 10'000; ++i) {
        const Block128 a = make_random_block(rng);
        const Block128 b = make_random_block(rng);
        const Block128 ref = modes::mgm_gf128_mul_scalar(a, b);
        const Block128 fast = modes::mgm_gf128_mul(a, b);
        ASSERT_EQ(fast, ref) << "MGM GF(2^128) mismatch at i=" << i;
    }

#if defined(__aarch64__)
    EXPECT_TRUE(modes::mgm_pmull_supported())
        << "Expected ARMv8 PMULL (vmull_p64) to be enabled on ARM64";
#endif
}

TEST(MgmFieldTest, HalfBlockCountersNoCrossCarry) {
    // Переполнение правой 64-битной половины не затрагивает левую (incr_r)
    const Block128 r_edge = hex_to_block("0123456789abcdefffffffffffffffff");
    EXPECT_EQ(block_to_hex(modes::mgm_incr_r(r_edge)), "0123456789abcdef0000000000000000");

    // Переполнение левой 64-битной половины не затрагивает правую (incr_l)
    const Block128 l_edge = hex_to_block("ffffffffffffffff0123456789abcdef");
    EXPECT_EQ(block_to_hex(modes::mgm_incr_l(l_edge)), "00000000000000000123456789abcdef");

    // Контрольный шаг Y_1 -> Y_2 из RFC 9058 Appendix A.1.1
    const Block128 y1 = hex_to_block("7f679d90bebc24305a468d42b9d4edcd");
    EXPECT_EQ(block_to_hex(modes::mgm_incr_r(y1)), "7f679d90bebc24305a468d42b9d4edce");
}

// ============================================================================
// 2. Вектор шифрования RFC 9058 Appendix A.1.1 (Кузнечик) и сверка тега
// ============================================================================

TEST(MgmKatTest, KuznyechikRfc9058AppendixA1AndTagFormula) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Bytes nonce = hex_to_bytes("1122334455667700ffeeddccbbaa9988");
    const Bytes pt = hex_to_bytes(
        "1122334455667700ffeeddccbbaa9988"
        "00112233445566778899aabbcceeff0a"
        "112233445566778899aabbcceeff0a00"
        "2233445566778899aabbcceeff0a0011");
    const Bytes aad = hex_to_bytes(
        "02020202020202020101010101010101"
        "04040404040404040303030303030303"
        "ea0505050505050505");

    // Контрольные 4 блока шифртекста C_1..C_4 из RFC 9058 A.1.1 / ГОСТ 34.13-2018
    const Bytes expected_ct = hex_to_bytes(
        "a9757b8147956e9055b8a33de89f42fc"
        "8075d2212bf9fd5bd3f7069aadc16b39"
        "497ab15915a6ba85936b5d0ea9f6851c"
        "c60c14d4d3f883d0ab94420695c76deb");

    kuznyechik::KuznyechikRef ref(key);
    kuznyechik::KuznyechikLsx lsx(key);
    kuznyechik::KuznyechikCt ct_impl(key);

    // Проверка промежуточных блоков гаммы E_K(Y_1) и E_K(Y_2) из RFC 9058 A.1.1
    const Block128 y1 = ref.encrypt_block(hex_to_block("1122334455667700ffeeddccbbaa9988"));
    EXPECT_EQ(block_to_hex(y1), "7f679d90bebc24305a468d42b9d4edcd");
    EXPECT_EQ(block_to_hex(ref.encrypt_block(y1)), "b85748c512f31990aa567ef15335db74");
    EXPECT_EQ(block_to_hex(ref.encrypt_block(modes::mgm_incr_r(y1))),
              "8064f0126fac9b2c5b6eac21612f9433");

    // Независимое вычисление эталонного тега по формуле RFC 9058 Section 4.1
    const Block128 expected_tag_block = reference_mgm_tag(ref, nonce, aad, expected_ct);
    const Bytes expected_tag(expected_tag_block.begin(), expected_tag_block.end());

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&ref),
                                       static_cast<const IBlockCipher*>(&lsx),
                                       static_cast<const IBlockCipher*>(&ct_impl)}) {
        const auto res = modes::mgm_encrypt(*cipher, pt, nonce, aad);
        EXPECT_EQ(res.ciphertext, expected_ct) << cipher->name() << " CT mismatch";
        EXPECT_EQ(res.tag, expected_tag) << cipher->name() << " Tag mismatch";

        const Bytes dec = modes::mgm_decrypt(*cipher, res.ciphertext, nonce, aad, res.tag);
        EXPECT_EQ(dec, pt) << cipher->name() << " Decrypt mismatch";
    }
}

// ============================================================================
// 3. Проверка целостности, граничные режимы (только AAD / только P) и валидация
// ============================================================================

TEST(MgmSecurityTest, TamperingTruncatedTagsAndValidation) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Bytes nonce = hex_to_bytes("1122334455667700ffeeddccbbaa9988");
    const Bytes aad = hex_to_bytes("feedfacedeadbeef010203");
    const Bytes pt = hex_to_bytes("00112233445566778899aabbccddeeffdeadbeef");

    kuznyechik::KuznyechikLsx cipher(key);
    const auto res = modes::mgm_encrypt(cipher, pt, nonce, aad);

    // Искажение 1 бита в CT / AAD / Nonce / Tag
    Bytes bad_ct = res.ciphertext;
    bad_ct[5] ^= 0x01u;
    EXPECT_THROW(
        static_cast<void>(modes::mgm_decrypt(cipher, bad_ct, nonce, aad, res.tag)),
        modes::AuthenticationError);

    Bytes bad_aad = aad;
    bad_aad.back() ^= 0x04u;
    EXPECT_THROW(
        static_cast<void>(modes::mgm_decrypt(cipher, res.ciphertext, nonce, bad_aad, res.tag)),
        modes::AuthenticationError);

    Bytes bad_nonce = nonce;
    bad_nonce[15] ^= 0x01u;
    EXPECT_THROW(
        static_cast<void>(modes::mgm_decrypt(cipher, res.ciphertext, bad_nonce, aad, res.tag)),
        modes::AuthenticationError);

    Bytes bad_tag = res.tag;
    bad_tag[0] ^= 0x80u;
    EXPECT_THROW(
        static_cast<void>(modes::mgm_decrypt(cipher, res.ciphertext, nonce, aad, bad_tag)),
        modes::AuthenticationError);

    // Усеченные теги (12, 8 и 4 байта) совпадают с префиксом полного тега
    for (std::size_t tlen : {std::size_t{12}, std::size_t{8}, std::size_t{4}}) {
        const auto trunc = modes::mgm_encrypt(cipher, pt, nonce, aad, modes::MgmConfig{tlen});
        ASSERT_EQ(trunc.tag.size(), tlen);
        EXPECT_EQ(trunc.tag, Bytes(res.tag.begin(), res.tag.begin() + static_cast<std::ptrdiff_t>(tlen)));
        EXPECT_EQ(modes::mgm_decrypt(cipher, trunc.ciphertext, nonce, aad, trunc.tag), pt);
    }

    // Только AAD (|P| == 0, режим MAC) и только открытый текст (|A| == 0)
    const auto mac_only = modes::mgm_encrypt(cipher, Bytes{}, nonce, aad);
    EXPECT_TRUE(mac_only.ciphertext.empty());
    EXPECT_EQ(modes::mgm_decrypt(cipher, mac_only.ciphertext, nonce, aad, mac_only.tag), Bytes{});

    const auto enc_only = modes::mgm_encrypt(cipher, pt, nonce, Bytes{});
    EXPECT_EQ(modes::mgm_decrypt(cipher, enc_only.ciphertext, nonce, Bytes{}, enc_only.tag), pt);

    // Нарушения предусловий RFC 9058
    Bytes bad_msb_nonce = nonce;
    bad_msb_nonce[0] |= 0x80u;
    EXPECT_THROW(static_cast<void>(modes::mgm_encrypt(cipher, pt, bad_msb_nonce, aad)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::mgm_encrypt(cipher, pt, Bytes(12, 0), aad)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::mgm_encrypt(cipher, Bytes{}, nonce, Bytes{})),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::mgm_encrypt(cipher, pt, nonce, aad, modes::MgmConfig{3})),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::mgm_encrypt(cipher, pt, nonce, aad, modes::MgmConfig{17})),
                 std::invalid_argument);
}

// ============================================================================
// 4. Property-based тесты на произвольных и больших буферах (Кузнечик + AES-256)
// ============================================================================

TEST(MgmPropertyTest, KuznyechikAndAes256LargeBuffers) {
    std::mt19937_64 rng(0x9058'BEEFULL);
    const Bytes key = make_random_bytes(rng, 32);

    kuznyechik::KuznyechikLsx kuz(key);
    aes::AesTTable aes_sw(aes::AesKeySize::Bits256, key);

    std::vector<const IBlockCipher*> ciphers = {&kuz, &aes_sw};
    aes::AesArmCrypto aes_hw(aes::AesKeySize::Bits256);
    if (aes::AesArmCrypto::is_supported()) {
        aes_hw.set_key(key);
        ciphers.push_back(&aes_hw);
    }

    for (const IBlockCipher* cipher : ciphers) {
        for (std::size_t pt_len : {std::size_t{1}, std::size_t{15}, std::size_t{16},
                                   std::size_t{17}, std::size_t{67}, std::size_t{1000},
                                   std::size_t{70'003}}) {
            const Bytes nonce = make_valid_mgm_nonce(rng);
            const Bytes pt = make_random_bytes(rng, pt_len);
            const Bytes aad = make_random_bytes(rng, (pt_len % 53));

            const auto res = modes::mgm_encrypt(*cipher, pt, nonce, aad);
            ASSERT_EQ(res.ciphertext.size(), pt.size());
            ASSERT_EQ(res.tag.size(), kBlockSize);

            // На умеренных буферах дополнительно сверяем тег с пошаговым эталоном
            if (pt_len <= 1000) {
                const Block128 ref_tag = reference_mgm_tag(*cipher, nonce, aad, res.ciphertext);
                EXPECT_EQ(res.tag, Bytes(ref_tag.begin(), ref_tag.end()));
            }

            const Bytes dec = modes::mgm_decrypt(*cipher, res.ciphertext, nonce, aad, res.tag);
            EXPECT_EQ(dec, pt) << cipher->name() << " pt_len=" << pt_len;
        }
    }
}

}  // namespace crypto_bench::tests
