#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/attacks/mode_attacks.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/modes/mgm.hpp"
#include "crypto_bench/modes/padding.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace crypto_bench::tests {

namespace {

Bytes str_to_bytes(std::string_view s) {
    return Bytes(s.begin(), s.end());
}

std::string bytes_to_str(ByteSpan b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

Bytes make_random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

}  // namespace

// ============================================================================
// 1. CTR Nonce Reuse: восстановление секретного текста и подделка шифртекста
// ============================================================================

TEST(ModeAttacksTest, CtrNonceReuseRecoveryAndForgeryBothCiphers) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Block128 reused_counter = hex_to_block("1234567890abcdef0000000000000001");

    const Bytes p1 = str_to_bytes("PUBLIC_HEADER: transfer_limit=1000; currency=RUB; status=OK");
    const Bytes p2 = str_to_bytes("SECRET_TOKEN: api_key=9f8e7d6c5b4a3210; role=administrator");
    const Bytes forged = str_to_bytes("FORGED_ADMIN: transfer_limit=9999999; approve=true; ok=1");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&aes256),
                                       static_cast<const IBlockCipher*>(&kuz)}) {
        const Bytes c1 = modes::ctr_crypt(*cipher, p1, reused_counter);
        const Bytes c2 = modes::ctr_crypt(*cipher, p2, reused_counter);

        const auto attack = attacks::ctr_nonce_reuse_attack(p1, c1, c2);
        EXPECT_EQ(attack.recovered_plaintext, p2) << cipher->name() << " CTR recovery failed";

        // Проверяем тождество C_1 ^ C_2 == P_1 ^ P_2
        ASSERT_EQ(attack.plaintext_xor.size(), p2.size());
        for (std::size_t i = 0; i < p2.size(); ++i) {
            EXPECT_EQ(attack.plaintext_xor[i], static_cast<std::uint8_t>(p1[i] ^ p2[i]));
        }

        // Подделка шифртекста без знания ключа
        const Bytes forged_ct = attacks::ctr_forge_ciphertext(p1, c1, forged);
        EXPECT_EQ(modes::ctr_crypt(*cipher, forged_ct, reused_counter), forged);
    }
}

// ============================================================================
// 2. CBC Bit-Flipping: изменение прав доступа без знания ключа
// ============================================================================

TEST(ModeAttacksTest, CbcBitFlippingBlockAndIvBothCiphers) {
    const Bytes key = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    const Bytes iv = hex_to_bytes("000102030405060708090a0b0c0d0e0f");

    // 3 полных блока по 16 байт:
    // Блок 0: "user=pavel_0001;" (0..15)
    // Блок 1: "comment=padding;" (16..31)  <-- жертва при атаке на блок 2
    // Блок 2: "role=guest;ok=1;" (32..47)  <-- целевой фрагмент "guest" -> "admin"
    const std::string original_msg =
        "user=pavel_0001;"
        "comment=padding;"
        "role=guest;ok=1;";
    ASSERT_EQ(original_msg.size(), 48u);

    const Bytes pt = str_to_bytes(original_msg);
    const modes::ModeConfig cfg{modes::PaddingScheme::Pkcs7, 1, kBlockSize};

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&aes256),
                                       static_cast<const IBlockCipher*>(&kuz)}) {
        const Bytes ct = modes::cbc_encrypt(*cipher, pt, iv, cfg);

        // Вариант A: атака на блок 2 ("guest" -> "admin", смещение 37)
        const auto res_blk2 = attacks::cbc_bit_flip_attack(
            iv, ct, 37, str_to_bytes("guest"), str_to_bytes("admin"));
        EXPECT_EQ(res_blk2.target_block, 2u);
        ASSERT_TRUE(res_blk2.corrupted_block.has_value());
        EXPECT_EQ(*res_blk2.corrupted_block, 1u);

        const Bytes dec_blk2 = modes::cbc_decrypt(
            *cipher, res_blk2.modified_ciphertext, res_blk2.modified_iv, cfg);
        const std::string dec_str2 = bytes_to_str(dec_blk2);
        EXPECT_EQ(dec_str2.substr(0, 16), "user=pavel_0001;");
        EXPECT_NE(dec_str2.substr(16, 16), "comment=padding;");  // блок 1 ожидаемо разрушен
        EXPECT_EQ(dec_str2.substr(32, 16), "role=admin;ok=1;");  // блок 2 подменен точно

        // Вариант B: атака на блок 0 через IV ("pavel" -> "root_") — без разрушения блоков
        const auto res_blk0 = attacks::cbc_bit_flip_attack(
            iv, ct, 5, str_to_bytes("pavel"), str_to_bytes("root_"));
        EXPECT_EQ(res_blk0.target_block, 0u);
        EXPECT_FALSE(res_blk0.corrupted_block.has_value());

        const Bytes dec_blk0 = modes::cbc_decrypt(
            *cipher, res_blk0.modified_ciphertext, res_blk0.modified_iv, cfg);
        EXPECT_EQ(bytes_to_str(dec_blk0),
                  "user=root__0001;comment=padding;role=guest;ok=1;");
    }
}

// ============================================================================
// 3. CBC Padding Oracle: полное восстановление текста и граничные случаи PKCS#7
// ============================================================================

TEST(ModeAttacksTest, CbcPaddingOracleRecoversPlaintextBothCiphers) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Bytes iv = hex_to_bytes("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    const modes::ModeConfig cfg{modes::PaddingScheme::Pkcs7, 1, kBlockSize};

    const Bytes secret = str_to_bytes("Confidential payload for CBC Padding Oracle PoC!");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&aes256),
                                       static_cast<const IBlockCipher*>(&kuz)}) {
        const Bytes ct = modes::cbc_encrypt(*cipher, secret, iv, cfg);
        const auto oracle = attacks::make_cbc_padding_oracle(*cipher);

        const auto res = attacks::cbc_padding_oracle_attack(iv, ct, oracle);
        EXPECT_EQ(res.recovered_plaintext, secret) << cipher->name() << " padding oracle failed";
        EXPECT_EQ(res.block_queries.size(), ct.size() / kBlockSize);

        // Верхняя теоретическая граница: <= 256 запросов на байт (+ 1 проверочный для последнего байта)
        for (std::size_t q : res.block_queries) {
            EXPECT_GT(q, 0u);
            EXPECT_LE(q, kBlockSize * 256u + 256u);
        }
    }
}

TEST(ModeAttacksTest, CbcPaddingOracleEdgeCasesAndFalsePositiveSuffixes) {
    std::mt19937_64 rng(0x07AC'1E01ULL);
    const Bytes key = make_random_bytes(rng, 16);
    const Bytes iv = make_random_bytes(rng, 16);
    const modes::ModeConfig cfg{modes::PaddingScheme::Pkcs7, 1, kBlockSize};

    aes::AesTTable cipher(aes::AesKeySize::Bits128, key);
    const auto oracle = attacks::make_cbc_padding_oracle(cipher);

    // Сложные случаи: пустое сообщение (полный блок 0x10), длина кратна 16,
    // сообщение с суффиксом 0x02 0x02 и 0x01 (провоцирует ложные срабатывания pad_val == 1)
    const std::vector<Bytes> edge_plaintexts = {
        Bytes{},
        Bytes{0x01},
        Bytes{0x02, 0x02},
        Bytes(14, 0x02),
        Bytes(15, 0x01),
        Bytes(16, 0x10),
        hex_to_bytes("00112233445566778899aabbccdd0202"),
        hex_to_bytes("00112233445566778899aabbcc03030301")
    };

    for (std::size_t idx = 0; idx < edge_plaintexts.size(); ++idx) {
        const Bytes& pt = edge_plaintexts[idx];
        const Bytes ct = modes::cbc_encrypt(cipher, pt, iv, cfg);
        const auto res = attacks::cbc_padding_oracle_attack(iv, ct, oracle);
        EXPECT_EQ(res.recovered_plaintext, pt) << "Edge case #" << idx << " failed";
    }
}

// ============================================================================
// 4. Контраст: AEAD-режимы (GCM и MGM) полностью блокируют bit-flipping
// ============================================================================

TEST(ModeAttacksTest, AeadModesPreventBitFlipping) {
    const Bytes key = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    const Bytes pt = str_to_bytes("role=guest;amount=100");
    const Bytes aad = str_to_bytes("session=42");

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    // AES-256-GCM: попытка подмены "guest" -> "admin" отклоняется тегом
    const Bytes gcm_iv = hex_to_bytes("cafebabefacedbaddecaf888");
    auto gcm = modes::gcm_encrypt(aes256, pt, gcm_iv, aad);
    const Bytes orig = str_to_bytes("guest");
    const Bytes want = str_to_bytes("admin");
    for (std::size_t i = 0; i < orig.size(); ++i) {
        gcm.ciphertext[5 + i] ^= static_cast<std::uint8_t>(orig[i] ^ want[i]);
    }
    EXPECT_THROW(
        static_cast<void>(modes::gcm_decrypt(aes256, gcm.ciphertext, gcm_iv, aad, gcm.tag)),
        modes::AuthenticationError);

    // Кузнечик-MGM: аналогичная подмена отклоняется имитовставкой
    const Bytes mgm_nonce = hex_to_bytes("1122334455667700ffeeddccbbaa9988");
    auto mgm = modes::mgm_encrypt(kuz, pt, mgm_nonce, aad);
    for (std::size_t i = 0; i < orig.size(); ++i) {
        mgm.ciphertext[5 + i] ^= static_cast<std::uint8_t>(orig[i] ^ want[i]);
    }
    EXPECT_THROW(
        static_cast<void>(modes::mgm_decrypt(kuz, mgm.ciphertext, mgm_nonce, aad, mgm.tag)),
        modes::AuthenticationError);
}

TEST(ModeAttacksTest, ArgumentValidation) {
    const Bytes iv16(16, 0);
    const Bytes ct32(32, 0);

    EXPECT_THROW(
        static_cast<void>(attacks::ctr_nonce_reuse_attack(Bytes(5, 0), Bytes(4, 0), Bytes(5, 0))),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::ctr_forge_ciphertext(Bytes(4, 0), Bytes(4, 0), Bytes(5, 0))),
        std::invalid_argument);

    // Срез пересекает границу 16-байтного блока (14..17)
    EXPECT_THROW(
        static_cast<void>(attacks::cbc_bit_flip_attack(
            iv16, ct32, 14, str_to_bytes("abcd"), str_to_bytes("wxyz"))),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::cbc_bit_flip_attack(
            Bytes(15, 0), ct32, 0, str_to_bytes("a"), str_to_bytes("b"))),
        std::invalid_argument);

    EXPECT_THROW(
        static_cast<void>(attacks::cbc_padding_oracle_attack(iv16, ct32, {})),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(attacks::cbc_padding_oracle_attack(
            Bytes(12, 0), ct32, [](ByteSpan, ByteSpan) { return false; })),
        std::invalid_argument);
}

}  // namespace crypto_bench::tests
