#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <random>
#include <stdexcept>
#include <vector>

namespace crypto_bench::tests {

namespace {

Block128 random_block(std::mt19937_64& rng) {
    Block128 b{};
    const std::uint64_t hi = rng();
    const std::uint64_t lo = rng();
    for (std::size_t i = 0; i < 8; ++i) {
        b[i] = static_cast<std::uint8_t>((hi >> (56 - 8 * i)) & 0xffu);
        b[8 + i] = static_cast<std::uint8_t>((lo >> (56 - 8 * i)) & 0xffu);
    }
    return b;
}

Bytes random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

void verify_cipher_properties(IBlockCipher& cipher, std::uint64_t seed) {
    std::mt19937_64 rng(seed);
    constexpr std::size_t kKeyTrials = 5;
    constexpr std::size_t kBlockTrials = 64;

    for (std::size_t k = 0; k < kKeyTrials; ++k) {
        const Bytes key = random_bytes(rng, cipher.key_size());
        cipher.set_key(key);

        // 1. Полный цикл шифрования/расшифрования и пакетный API
        std::vector<Block128> plain_batch(kBlockTrials);
        std::vector<Block128> cipher_batch(kBlockTrials);
        std::vector<Block128> decrypted_batch(kBlockTrials);

        for (std::size_t i = 0; i < kBlockTrials; ++i) {
            plain_batch[i] = random_block(rng);
            const Block128 ct = cipher.encrypt_block(plain_batch[i]);
            const Block128 pt = cipher.decrypt_block(ct);
            EXPECT_EQ(pt, plain_batch[i]) << cipher.name() << " full roundtrip failed";
        }

        cipher.encrypt_blocks(plain_batch, cipher_batch);
        cipher.decrypt_blocks(cipher_batch, decrypted_batch);
        EXPECT_EQ(decrypted_batch, plain_batch) << cipher.name() << " batch roundtrip failed";

        // 2. Усеченные раунды (r = 1 .. num_rounds) для обоих значений omit_final_linear
        for (std::size_t r = 1; r <= cipher.num_rounds(); ++r) {
            for (bool omit_linear : {false, true}) {
                for (std::size_t i = 0; i < 8; ++i) {
                    const Block128 p = random_block(rng);
                    const Block128 c = cipher.encrypt_rounds(p, r, omit_linear);
                    const Block128 recovered = cipher.decrypt_rounds(c, r, omit_linear);
                    EXPECT_EQ(recovered, p)
                        << cipher.name() << " truncated roundtrip failed at r=" << r
                        << ", omit_final_linear=" << omit_linear;
                }
            }
        }
    }
}

}  // namespace

// ============================================================================
// 1. Базовые утилиты (types.hpp)
// ============================================================================

TEST(TypesTest, HexRoundtripAndFormatting) {
    const auto bytes = hex_to_bytes("00 11 22_33 aa bb cc dd");
    ASSERT_EQ(bytes.size(), 8u);
    EXPECT_EQ(bytes_to_hex(bytes), "00112233aabbccdd");

    EXPECT_THROW(static_cast<void>(hex_to_bytes("abc")), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(hex_to_bytes("zz")), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(hex_to_block("0011")), std::invalid_argument);
}

TEST(TypesTest, BitFlipAndHammingDistance) {
    const Block128 zero{};
    Block128 flipped = zero;

    flip_bit(flipped, 0);    // MSB байта 0 -> 0x80
    flip_bit(flipped, 127);  // LSB байта 15 -> 0x01
    EXPECT_EQ(flipped[0], 0x80u);
    EXPECT_EQ(flipped[15], 0x01u);
    EXPECT_EQ(hamming_distance(zero, flipped), 2u);

    EXPECT_THROW(flip_bit(flipped, 128), std::out_of_range);
}

// ============================================================================
// 2. KAT-векторы AES (FIPS 197)
// ============================================================================

TEST(AesRefKatTest, Aes128Fips197AppendixB) {
    const Bytes key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    const Block128 pt = hex_to_block("3243f6a8885a308d313198a2e0370734");
    const Block128 expected_ct = hex_to_block("3925841d02dc09fbdc118597196a0b32");

    aes::AesRef cipher(aes::AesKeySize::Bits128, key);
    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct);
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt);
}

TEST(AesRefKatTest, Aes128Fips197AppendixC1) {
    const Bytes key = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Block128 pt = hex_to_block("00112233445566778899aabbccddeeff");
    const Block128 expected_ct = hex_to_block("69c4e0d86a7b0430d8cdb78070b4c55a");

    aes::AesRef cipher(aes::AesKeySize::Bits128, key);
    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct);
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt);
}

TEST(AesRefKatTest, Aes256Fips197AppendixC3) {
    const Bytes key = hex_to_bytes(
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f");
    const Block128 pt = hex_to_block("00112233445566778899aabbccddeeff");
    const Block128 expected_ct = hex_to_block("8ea2b7ca516745bfeafc49904b496089");

    aes::AesRef cipher(aes::AesKeySize::Bits256, key);
    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct);
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt);
}

TEST(AesRefKatTest, ErrorHandling) {
    aes::AesRef cipher(aes::AesKeySize::Bits128);
    const Block128 block{};
    EXPECT_THROW(static_cast<void>(cipher.encrypt_block(block)), std::logic_error);
    EXPECT_THROW(cipher.set_key(Bytes(32, 0)), std::invalid_argument);

    cipher.set_key(Bytes(16, 0));
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(block, 0)), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(block, 11)), std::invalid_argument);
}

// ============================================================================
// 3. KAT-векторы «Кузнечика» (ГОСТ Р 34.12-2015 / RFC 7801)
// ============================================================================

TEST(KuznyechikRefKatTest, PrimitiveTransformsSRL) {
    // Преобразование S и S^-1
    Block128 s_block = hex_to_block("ffeeddccbbaa99881122334455667700");
    kuznyechik::apply_s(s_block);
    EXPECT_EQ(block_to_hex(s_block), "b66cd8887d38e8d77765aeea0c9a7efc");
    kuznyechik::apply_s(s_block);
    EXPECT_EQ(block_to_hex(s_block), "559d8dd7bd06cbfe7e7b262523280d39");
    kuznyechik::apply_s_inv(s_block);
    kuznyechik::apply_s_inv(s_block);
    EXPECT_EQ(block_to_hex(s_block), "ffeeddccbbaa99881122334455667700");

    // Преобразование R и R^-1
    Block128 r_block = hex_to_block("00000000000000000000000000000100");
    kuznyechik::apply_r(r_block);
    EXPECT_EQ(block_to_hex(r_block), "94000000000000000000000000000001");
    kuznyechik::apply_r(r_block);
    EXPECT_EQ(block_to_hex(r_block), "a5940000000000000000000000000000");
    kuznyechik::apply_r(r_block);
    EXPECT_EQ(block_to_hex(r_block), "64a59400000000000000000000000000");
    kuznyechik::apply_r(r_block);
    EXPECT_EQ(block_to_hex(r_block), "0d64a594000000000000000000000000");
    for (int i = 0; i < 4; ++i) {
        kuznyechik::apply_r_inv(r_block);
    }
    EXPECT_EQ(block_to_hex(r_block), "00000000000000000000000000000100");

    // Преобразование L и L^-1
    Block128 l_block = hex_to_block("64a59400000000000000000000000000");
    kuznyechik::apply_l(l_block);
    EXPECT_EQ(block_to_hex(l_block), "d456584dd0e3e84cc3166e4b7fa2890d");
    kuznyechik::apply_l_inv(l_block);
    EXPECT_EQ(block_to_hex(l_block), "64a59400000000000000000000000000");
}

TEST(KuznyechikRefKatTest, GostR3412KeyScheduleAndEncryption) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    const std::array<std::string_view, 10> expected_round_keys = {
        "8899aabbccddeeff0011223344556677",  // K1
        "fedcba98765432100123456789abcdef",  // K2
        "db31485315694343228d6aef8cc78c44",  // K3
        "3d4553d8e9cfec6815ebadc40a9ffd04",  // K4
        "57646468c44a5e28d3e59246f429f1ac",  // K5
        "bd079435165c6432b532e82834da581b",  // K6
        "51e640757e8745de705727265a0098b1",  // K7
        "5a7925017b9fdd3ed72a91a22286f984",  // K8
        "bb44e25378c73123a5f32f73cdb6e517",  // K9
        "72e9dd7416bcf45b755dbaa88e4a4043"   // K10
    };

    kuznyechik::KuznyechikRef cipher(key);
    const auto rkeys = cipher.round_keys();
    ASSERT_EQ(rkeys.size(), expected_round_keys.size());
    for (std::size_t i = 0; i < expected_round_keys.size(); ++i) {
        EXPECT_EQ(block_to_hex(rkeys[i]), expected_round_keys[i])
            << "Mismatch at round key K" << (i + 1);
    }

    const Block128 pt = hex_to_block("1122334455667700ffeeddccbbaa9988");
    const Block128 expected_ct = hex_to_block("7f679d90bebc24305a468d42b9d4edcd");

    EXPECT_EQ(cipher.encrypt_block(pt), expected_ct);
    EXPECT_EQ(cipher.decrypt_block(expected_ct), pt);
}

TEST(KuznyechikRefKatTest, ErrorHandling) {
    kuznyechik::KuznyechikRef cipher;
    const Block128 block{};
    EXPECT_THROW(static_cast<void>(cipher.encrypt_block(block)), std::logic_error);
    EXPECT_THROW(cipher.set_key(Bytes(16, 0)), std::invalid_argument);

    cipher.set_key(Bytes(32, 0));
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(block, 0)), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(cipher.encrypt_rounds(block, 10)), std::invalid_argument);
}

// ============================================================================
// 4. Property-based тесты (полные и усеченные раунды)
// ============================================================================

TEST(CipherPropertyTest, Aes128FullAndTruncatedRoundtrip) {
    aes::AesRef cipher(aes::AesKeySize::Bits128);
    verify_cipher_properties(cipher, 0xA128'2026ULL);
}

TEST(CipherPropertyTest, Aes256FullAndTruncatedRoundtrip) {
    aes::AesRef cipher(aes::AesKeySize::Bits256);
    verify_cipher_properties(cipher, 0xA256'2026ULL);
}

TEST(CipherPropertyTest, KuznyechikFullAndTruncatedRoundtrip) {
    kuznyechik::KuznyechikRef cipher;
    verify_cipher_properties(cipher, 0x3412'2026ULL);
}

}  // namespace crypto_bench::tests
