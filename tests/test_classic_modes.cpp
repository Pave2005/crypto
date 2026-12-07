#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/padding.hpp"
#include "crypto_bench/types.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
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

Block128 slice_block(ByteSpan data, std::size_t block_idx) {
    Block128 b{};
    std::memcpy(b.data(), data.data() + block_idx * kBlockSize, kBlockSize);
    return b;
}

void verify_nist_modes_for_cipher(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    const Block128& ctr_iv,
    ByteSpan expected_ecb,
    ByteSpan expected_cbc,
    ByteSpan expected_cfb128,
    ByteSpan expected_ofb,
    ByteSpan expected_ctr) {
    const modes::ModeConfig no_pad{modes::PaddingScheme::None, 1, kBlockSize};

    // ECB
    const Bytes ct_ecb = modes::ecb_encrypt(cipher, plaintext, no_pad);
    EXPECT_EQ(ct_ecb, Bytes(expected_ecb.begin(), expected_ecb.end())) << cipher.name() << " ECB";
    EXPECT_EQ(modes::ecb_decrypt(cipher, ct_ecb, no_pad),
              Bytes(plaintext.begin(), plaintext.end()));

    // CBC
    const Bytes ct_cbc = modes::cbc_encrypt(cipher, plaintext, iv, no_pad);
    EXPECT_EQ(ct_cbc, Bytes(expected_cbc.begin(), expected_cbc.end())) << cipher.name() << " CBC";
    EXPECT_EQ(modes::cbc_decrypt(cipher, ct_cbc, iv, no_pad),
              Bytes(plaintext.begin(), plaintext.end()));

    // CFB-128
    const Bytes ct_cfb = modes::cfb_encrypt(cipher, plaintext, iv, no_pad);
    EXPECT_EQ(ct_cfb, Bytes(expected_cfb128.begin(), expected_cfb128.end()))
        << cipher.name() << " CFB128";
    EXPECT_EQ(modes::cfb_decrypt(cipher, ct_cfb, iv, no_pad),
              Bytes(plaintext.begin(), plaintext.end()));

    // OFB
    const Bytes ct_ofb = modes::ofb_crypt(cipher, plaintext, iv, no_pad);
    EXPECT_EQ(ct_ofb, Bytes(expected_ofb.begin(), expected_ofb.end())) << cipher.name() << " OFB";
    EXPECT_EQ(modes::ofb_crypt(cipher, ct_ofb, iv, no_pad),
              Bytes(plaintext.begin(), plaintext.end()));

    // CTR
    const Bytes ct_ctr = modes::ctr_crypt(cipher, plaintext, ctr_iv, no_pad);
    EXPECT_EQ(ct_ctr, Bytes(expected_ctr.begin(), expected_ctr.end())) << cipher.name() << " CTR";
    EXPECT_EQ(modes::ctr_crypt(cipher, ct_ctr, ctr_iv, no_pad),
              Bytes(plaintext.begin(), plaintext.end()));
}

}  // namespace

// ============================================================================
// 1. Паддинг (None, PKCS#7, ГОСТ Р 34.13-2015 Proc 2)
// ============================================================================

TEST(PaddingTest, Pkcs7AndGostProc2Roundtrip) {
    std::mt19937_64 rng(0x50414401ULL);

    for (auto scheme : {modes::PaddingScheme::Pkcs7, modes::PaddingScheme::GostProc2}) {
        for (std::size_t len : {std::size_t{0}, std::size_t{1}, std::size_t{15},
                                std::size_t{16}, std::size_t{17}, std::size_t{31},
                                std::size_t{32}, std::size_t{63}}) {
            const Bytes msg = make_random_bytes(rng, len);
            const Bytes padded = modes::apply_padding(msg, scheme);

            EXPECT_EQ(padded.size() % kBlockSize, 0u);
            EXPECT_GT(padded.size(), msg.size());
            EXPECT_LE(padded.size() - msg.size(), kBlockSize);

            const Bytes unpadded = modes::remove_padding(padded, scheme);
            EXPECT_EQ(unpadded, msg) << "len=" << len;
        }
    }

    // Явная проверка формата последнего блока при кратной длине (16 байт)
    const Bytes full_block(16, 0xaa);
    const Bytes pkcs7_full = modes::apply_padding(full_block, modes::PaddingScheme::Pkcs7);
    ASSERT_EQ(pkcs7_full.size(), 32u);
    for (std::size_t i = 16; i < 32; ++i) {
        EXPECT_EQ(pkcs7_full[i], 16u);
    }

    const Bytes gost_full = modes::apply_padding(full_block, modes::PaddingScheme::GostProc2);
    ASSERT_EQ(gost_full.size(), 32u);
    EXPECT_EQ(gost_full[16], 0x80u);
    for (std::size_t i = 17; i < 32; ++i) {
        EXPECT_EQ(gost_full[i], 0x00u);
    }
}

TEST(PaddingTest, ErrorCases) {
    // PaddingScheme::None требует кратности 16
    EXPECT_THROW(
        static_cast<void>(modes::apply_padding(Bytes(15, 0), modes::PaddingScheme::None)),
        std::invalid_argument);
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(Bytes(15, 0), modes::PaddingScheme::None)),
        std::invalid_argument);
    EXPECT_EQ(modes::apply_padding(Bytes(32, 0x11), modes::PaddingScheme::None), Bytes(32, 0x11));

    // Ошибочный PKCS#7
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(Bytes{}, modes::PaddingScheme::Pkcs7)),
        modes::PaddingError);
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(Bytes(16, 0x00), modes::PaddingScheme::Pkcs7)),
        modes::PaddingError);
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(Bytes(16, 0x11), modes::PaddingScheme::Pkcs7)),
        modes::PaddingError);

    Bytes bad_pkcs7 = modes::apply_padding(Bytes(12, 0x42), modes::PaddingScheme::Pkcs7);
    bad_pkcs7[13] ^= 0x01u;  // портим один из байтов дополнения (должны быть 04 04 04 04)
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(bad_pkcs7, modes::PaddingScheme::Pkcs7)),
        modes::PaddingError);

    // Ошибочный ГОСТ Proc 2 (отсутствует маркер 0x80)
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(Bytes(16, 0x00), modes::PaddingScheme::GostProc2)),
        modes::PaddingError);
    Bytes bad_gost(16, 0x00);
    bad_gost[14] = 0x81u;
    EXPECT_THROW(
        static_cast<void>(modes::remove_padding(bad_gost, modes::PaddingScheme::GostProc2)),
        modes::PaddingError);
}

// ============================================================================
// 2. Вспомогательные функции счетчика и валидация параметров
// ============================================================================

TEST(ClassicModesHelperTest, CounterArithmeticAndGostCtrBlock) {
    // Перенос младшего байта (как в NIST SP 800-38A CTR: ...ff -> ...00)
    const Block128 nist_ctr = hex_to_block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    EXPECT_EQ(block_to_hex(modes::add_be128(nist_ctr, 1)), "f0f1f2f3f4f5f6f7f8f9fafbfcfdff00");

    // Перенос из младших 64 бит в старшие 64 бита
    const Block128 carry64 = hex_to_block("0000000000000000ffffffffffffffff");
    EXPECT_EQ(block_to_hex(modes::add_be128(carry64, 1)), "00000000000000010000000000000000");

    // Переполнение по модулю 2^128
    const Block128 max128 = hex_to_block("ffffffffffffffffffffffffffffffff");
    EXPECT_EQ(block_to_hex(modes::add_be128(max128, 1)), "00000000000000000000000000000000");
    EXPECT_EQ(block_to_hex(modes::add_be128(max128, 5)), "00000000000000000000000000000004");

    // ГОСТ Р 34.13-2015: IV_8 || 0^64
    const Block128 gost_ctr = modes::make_gost_ctr_block(hex_to_bytes("1234567890abcef0"));
    EXPECT_EQ(block_to_hex(gost_ctr), "1234567890abcef00000000000000000");
    EXPECT_THROW(
        static_cast<void>(modes::make_gost_ctr_block(Bytes(16, 0))),
        std::invalid_argument);
}

TEST(ClassicModesHelperTest, InvalidModeArguments) {
    aes::AesRef cipher(aes::AesKeySize::Bits128, Bytes(16, 0));
    const Bytes data(16, 0);
    const Bytes iv16(16, 0);
    const Block128 ctr{};

    EXPECT_THROW(static_cast<void>(modes::ecb_decrypt(cipher, Bytes(15, 0))), std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::cbc_encrypt(cipher, data, Bytes(15, 0))),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::cbc_decrypt(cipher, Bytes(15, 0), iv16)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::cfb_encrypt(cipher, data, Bytes(15, 0))),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::ofb_crypt(cipher, data, Bytes(15, 0))),
                 std::invalid_argument);

    const modes::ModeConfig bad_seg0{modes::PaddingScheme::None, 1, 0};
    const modes::ModeConfig bad_seg17{modes::PaddingScheme::None, 1, 17};
    EXPECT_THROW(static_cast<void>(modes::cfb_encrypt(cipher, data, iv16, bad_seg0)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::ofb_crypt(cipher, data, iv16, bad_seg17)),
                 std::invalid_argument);
    EXPECT_THROW(static_cast<void>(modes::ctr_crypt(cipher, data, ctr, bad_seg0)),
                 std::invalid_argument);
}

// ============================================================================
// 3. Официальные KAT-векторы NIST SP 800-38A (AES-128 и AES-256)
// ============================================================================

TEST(NistSp80038AKatTest, Aes128AllModesAndCfb8) {
    const Bytes key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes pt = hex_to_bytes(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710");
    const Bytes iv = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Block128 ctr_iv = hex_to_block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    // F.1.1 ECB-AES128
    const Bytes ecb = hex_to_bytes(
        "3ad77bb40d7a3660a89ecaf32466ef97"
        "f5d3d58503b9699de785895a96fdbaaf"
        "43b1cd7f598ece23881b00e3ed030688"
        "7b0c785e27e8ad3f8223207104725dd4");
    // F.2.1 CBC-AES128
    const Bytes cbc = hex_to_bytes(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7");
    // F.3.13 CFB128-AES128
    const Bytes cfb128 = hex_to_bytes(
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "c8a64537a0b3a93fcde3cdad9f1ce58b"
        "26751f67a3cbb140b1808cf187a4f4df"
        "c04b05357c5d1c0eeac4c66f9ff7f2e6");
    // F.4.1 OFB-AES128
    const Bytes ofb = hex_to_bytes(
        "3b3fd92eb72dad20333449f8e83cfb4a"
        "7789508d16918f03f53c52dac54ed825"
        "9740051e9c5fecf64344f7a82260edcc"
        "304c6528f659c77866a510d9c1d6ae5e");
    // F.5.1 CTR-AES128
    const Bytes ctr = hex_to_bytes(
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee");

    aes::AesRef ref(aes::AesKeySize::Bits128, key);
    aes::AesTTable ttable(aes::AesKeySize::Bits128, key);
    verify_nist_modes_for_cipher(ref, pt, iv, ctr_iv, ecb, cbc, cfb128, ofb, ctr);
    verify_nist_modes_for_cipher(ttable, pt, iv, ctr_iv, ecb, cbc, cfb128, ofb, ctr);

    if (aes::AesArmCrypto::is_supported()) {
        aes::AesArmCrypto hw(aes::AesKeySize::Bits128, key);
        verify_nist_modes_for_cipher(hw, pt, iv, ctr_iv, ecb, cbc, cfb128, ofb, ctr);
    }

    // F.3.7 CFB8-AES128 (сегмент s = 1 байт, длина сообщения 18 байт)
    const Bytes pt_cfb8(pt.begin(), pt.begin() + 18);
    const Bytes expected_cfb8 = hex_to_bytes("3b79424c9c0dd436bace9e0ed4586a4f32b9");
    const modes::ModeConfig cfb8_cfg{modes::PaddingScheme::None, 1, 1};
    const Bytes got_cfb8 = modes::cfb_encrypt(ref, pt_cfb8, iv, cfb8_cfg);
    EXPECT_EQ(got_cfb8, expected_cfb8);
    EXPECT_EQ(modes::cfb_decrypt(ref, got_cfb8, iv, cfb8_cfg), pt_cfb8);
}

TEST(NistSp80038AKatTest, Aes256AllModes) {
    const Bytes key = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    const Bytes pt = hex_to_bytes(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710");
    const Bytes iv = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Block128 ctr_iv = hex_to_block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    // F.1.5 ECB-AES256
    const Bytes ecb = hex_to_bytes(
        "f3eed1bdb5d2a03c064b5a7e3db181f8"
        "591ccb10d410ed26dc5ba74a31362870"
        "b6ed21b99ca6f4f9f153e7b1beafed1d"
        "23304b7a39f9f3ff067d8d8f9e24ecc7");
    // F.2.5 CBC-AES256
    const Bytes cbc = hex_to_bytes(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
        "9cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461"
        "b2eb05e2c39be9fcda6c19078c6a9d1b");
    // F.3.17 CFB128-AES256
    const Bytes cfb128 = hex_to_bytes(
        "dc7e84bfda79164b7ecd8486985d3860"
        "39ffed143b28b1c832113c6331e5407b"
        "df10132415e54b92a13ed0a8267ae2f9"
        "75a385741ab9cef82031623d55b1e471");
    // F.4.5 OFB-AES256
    const Bytes ofb = hex_to_bytes(
        "dc7e84bfda79164b7ecd8486985d3860"
        "4febdc6740d20b3ac88f6ad82a4fb08d"
        "71ab47a086e86eedf39d1c5bba97c408"
        "0126141d67f37be8538f5a8be740e484");
    // F.5.5 CTR-AES256
    const Bytes ctr = hex_to_bytes(
        "601ec313775789a5b7a7f504bbf3d228"
        "f443e3ca4d62b59aca84e990cacaf5c5"
        "2b0930daa23de94ce87017ba2d84988d"
        "dfc9c58db67aada613c2dd08457941a6");

    aes::AesRef ref(aes::AesKeySize::Bits256, key);
    verify_nist_modes_for_cipher(ref, pt, iv, ctr_iv, ecb, cbc, cfb128, ofb, ctr);

    if (aes::AesArmCrypto::is_supported()) {
        aes::AesArmCrypto hw(aes::AesKeySize::Bits256, key);
        verify_nist_modes_for_cipher(hw, pt, iv, ctr_iv, ecb, cbc, cfb128, ofb, ctr);
    }
}

// ============================================================================
// 4. Контрольные примеры ГОСТ Р 34.13-2015 Приложение А.1 («Кузнечик»)
// ============================================================================

TEST(GostR3413KatTest, KuznyechikEcbCtrAndShiftRegisterModes) {
    const Bytes key = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Bytes pt = hex_to_bytes(
        "1122334455667700ffeeddccbbaa9988"
        "00112233445566778899aabbcceeff0a"
        "112233445566778899aabbcceeff0a00"
        "2233445566778899aabbcceeff0a0011");

    const modes::ModeConfig no_pad{modes::PaddingScheme::None, 1, kBlockSize};
    kuznyechik::KuznyechikRef ref(key);
    kuznyechik::KuznyechikLsx lsx(key);

    // А.1.1 Режим простой замены (ECB)
    const Bytes expected_ecb = hex_to_bytes(
        "7f679d90bebc24305a468d42b9d4edcd"
        "b429912c6e0032f9285452d76718d08b"
        "f0ca33549d247ceef3f5a5313bd4b157"
        "d0b09ccde830b9eb3a02c4c5aa8ada98");
    EXPECT_EQ(modes::ecb_encrypt(ref, pt, no_pad), expected_ecb);
    EXPECT_EQ(modes::ecb_encrypt(lsx, pt, no_pad), expected_ecb);
    EXPECT_EQ(modes::ecb_decrypt(lsx, expected_ecb, no_pad), pt);

    // А.1.2 Режим гаммирования (CTR, s = n = 128, IV = 1234567890abcef0)
    const Block128 gost_ctr_iv = modes::make_gost_ctr_block(hex_to_bytes("1234567890abcef0"));
    const Bytes expected_ctr = hex_to_bytes(
        "f195d8bec10ed1dbd57b5fa240bda1b8"
        "85eee733f6a13e5df33ce4b33c45dee4"
        "a5eae88be6356ed3d5e877f13564a3a5"
        "cb91fab1f20cbab6d1c6d15820bdba73");
    EXPECT_EQ(modes::ctr_crypt(ref, pt, gost_ctr_iv, no_pad), expected_ctr);
    EXPECT_EQ(modes::ctr_crypt(lsx, pt, gost_ctr_iv, no_pad), expected_ctr);
    EXPECT_EQ(modes::ctr_crypt(lsx, expected_ctr, gost_ctr_iv, no_pad), pt);

    // Сдвиговый регистр m = 2n = 256 бит (IV = R1 || R2) из А.1.3 / А.1.4 / А.1.5
    const Bytes iv32 = hex_to_bytes(
        "1234567890abcef0a1b2c3d4e5f00112"
        "23344556677889901213141516171819");
    const Block128 r1 = slice_block(iv32, 0);
    const Block128 r2 = slice_block(iv32, 1);
    const Block128 p1 = slice_block(pt, 0);
    const Block128 p2 = slice_block(pt, 1);
    const Block128 p3 = slice_block(pt, 2);
    const Block128 p4 = slice_block(pt, 3);

    // А.1.4 CBC (m = 256): проверяем контрольные блоки C1, C2 из Таблицы А.4 и рекуррентность C3, C4
    const Bytes cbc_ct = modes::cbc_encrypt(lsx, pt, iv32, no_pad);
    EXPECT_EQ(block_to_hex(slice_block(cbc_ct, 0)), "689972d4a085fa4d90e52e3d6d7dcc27");
    EXPECT_EQ(block_to_hex(slice_block(cbc_ct, 1)), "2826e661b478eca6af1e8e448d5ea5ac");
    EXPECT_EQ(slice_block(cbc_ct, 2), ref.encrypt_block(xor_block(p3, slice_block(cbc_ct, 0))));
    EXPECT_EQ(slice_block(cbc_ct, 3), ref.encrypt_block(xor_block(p4, slice_block(cbc_ct, 1))));
    EXPECT_EQ(modes::cbc_decrypt(lsx, cbc_ct, iv32, no_pad), pt);

    // А.1.3 OFB (m = 256, s = 128): проверка работы 2-блочного сдвигового регистра
    const Bytes ofb_ct = modes::ofb_crypt(lsx, pt, iv32, no_pad);
    const Block128 y1 = ref.encrypt_block(r1);
    const Block128 y2 = ref.encrypt_block(r2);
    const Block128 y3 = ref.encrypt_block(y1);
    const Block128 y4 = ref.encrypt_block(y2);
    EXPECT_EQ(slice_block(ofb_ct, 0), xor_block(p1, y1));
    EXPECT_EQ(slice_block(ofb_ct, 1), xor_block(p2, y2));
    EXPECT_EQ(slice_block(ofb_ct, 2), xor_block(p3, y3));
    EXPECT_EQ(slice_block(ofb_ct, 3), xor_block(p4, y4));
    EXPECT_EQ(modes::ofb_crypt(lsx, ofb_ct, iv32, no_pad), pt);

    // А.1.5 CFB (m = 256, s = 128): проверка сдвига шифртекста через регистр длины 2n
    const Bytes cfb_ct = modes::cfb_encrypt(lsx, pt, iv32, no_pad);
    const Block128 cfb_c1 = xor_block(p1, ref.encrypt_block(r1));
    const Block128 cfb_c2 = xor_block(p2, ref.encrypt_block(r2));
    const Block128 cfb_c3 = xor_block(p3, ref.encrypt_block(cfb_c1));
    const Block128 cfb_c4 = xor_block(p4, ref.encrypt_block(cfb_c2));
    EXPECT_EQ(slice_block(cfb_ct, 0), cfb_c1);
    EXPECT_EQ(slice_block(cfb_ct, 1), cfb_c2);
    EXPECT_EQ(slice_block(cfb_ct, 2), cfb_c3);
    EXPECT_EQ(slice_block(cfb_ct, 3), cfb_c4);
    EXPECT_EQ(modes::cfb_decrypt(lsx, cfb_ct, iv32, no_pad), pt);
}

// ============================================================================
// 5. Property-based тесты на произвольных длинах и многопоточная эквивалентность
// ============================================================================

TEST(ClassicModesPropertyTest, ArbitraryLengthsAllModesAndSegments) {
    std::mt19937_64 rng(0x3413'9999ULL);

    const Bytes key = make_random_bytes(rng, 32);
    const Bytes iv16 = make_random_bytes(rng, 16);
    const Bytes iv32 = make_random_bytes(rng, 32);
    const Block128 ctr_iv = slice_block(iv16, 0);

    aes::AesTTable aes256(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);

    for (const IBlockCipher* cipher : {static_cast<const IBlockCipher*>(&aes256),
                                       static_cast<const IBlockCipher*>(&kuz)}) {
        for (std::size_t len : {std::size_t{0}, std::size_t{1}, std::size_t{7},
                                std::size_t{15}, std::size_t{16}, std::size_t{17},
                                std::size_t{31}, std::size_t{32}, std::size_t{33},
                                std::size_t{255}, std::size_t{1000}}) {
            const Bytes msg = make_random_bytes(rng, len);

            // ECB и CBC с PKCS#7 и ГОСТ Proc 2
            for (auto pad : {modes::PaddingScheme::Pkcs7, modes::PaddingScheme::GostProc2}) {
                const modes::ModeConfig cfg{pad, 1, kBlockSize};

                const Bytes ct_ecb = modes::ecb_encrypt(*cipher, msg, cfg);
                EXPECT_EQ(modes::ecb_decrypt(*cipher, ct_ecb, cfg), msg);

                const Bytes ct_cbc16 = modes::cbc_encrypt(*cipher, msg, iv16, cfg);
                EXPECT_EQ(modes::cbc_decrypt(*cipher, ct_cbc16, iv16, cfg), msg);

                const Bytes ct_cbc32 = modes::cbc_encrypt(*cipher, msg, iv32, cfg);
                EXPECT_EQ(modes::cbc_decrypt(*cipher, ct_cbc32, iv32, cfg), msg);
            }

            // Потоковые режимы CFB, OFB, CTR для разных размеров сегмента s in {1, 8, 16}
            for (std::size_t seg : {std::size_t{1}, std::size_t{8}, std::size_t{16}}) {
                const modes::ModeConfig cfg{modes::PaddingScheme::None, 1, seg};

                const Bytes ct_cfb = modes::cfb_encrypt(*cipher, msg, iv16, cfg);
                EXPECT_EQ(modes::cfb_decrypt(*cipher, ct_cfb, iv16, cfg), msg);

                const Bytes ct_ofb = modes::ofb_crypt(*cipher, msg, iv16, cfg);
                EXPECT_EQ(modes::ofb_crypt(*cipher, ct_ofb, iv16, cfg), msg);

                const Bytes ct_ctr = modes::ctr_crypt(*cipher, msg, ctr_iv, cfg);
                EXPECT_EQ(modes::ctr_crypt(*cipher, ct_ctr, ctr_iv, cfg), msg);
            }
        }
    }
}

TEST(ClassicModesPropertyTest, MultithreadedEquivalenceLargeBuffers) {
    std::mt19937_64 rng(0x7472'4444ULL);

    const Bytes key = make_random_bytes(rng, 32);
    const Bytes iv16 = make_random_bytes(rng, 16);
    const Bytes iv32 = make_random_bytes(rng, 32);
    const Block128 ctr_iv = slice_block(iv16, 0);

    // 70 003 байта: не кратно 16, > 4096 блоков, пересекает границы батчей (256 блоков) и потоков
    const Bytes payload = make_random_bytes(rng, 70'003);

    std::vector<const IBlockCipher*> ciphers;
    aes::AesTTable aes_sw(aes::AesKeySize::Bits256, key);
    kuznyechik::KuznyechikLsx kuz(key);
    ciphers.push_back(&aes_sw);
    ciphers.push_back(&kuz);

    aes::AesArmCrypto aes_hw(aes::AesKeySize::Bits256);
    if (aes::AesArmCrypto::is_supported()) {
        aes_hw.set_key(key);
        ciphers.push_back(&aes_hw);
    }

    for (const IBlockCipher* cipher : ciphers) {
        const modes::ModeConfig cfg_1t{modes::PaddingScheme::Pkcs7, 1, kBlockSize};
        const modes::ModeConfig cfg_4t{modes::PaddingScheme::Pkcs7, 4, kBlockSize};
        const modes::ModeConfig cfg_auto{modes::PaddingScheme::Pkcs7, 0, kBlockSize};

        // ECB encrypt/decrypt: 1 поток == 4 потока == auto
        const Bytes ecb_1t = modes::ecb_encrypt(*cipher, payload, cfg_1t);
        const Bytes ecb_4t = modes::ecb_encrypt(*cipher, payload, cfg_4t);
        const Bytes ecb_auto = modes::ecb_encrypt(*cipher, payload, cfg_auto);
        EXPECT_EQ(ecb_4t, ecb_1t) << cipher->name() << " ECB 4t encrypt mismatch";
        EXPECT_EQ(ecb_auto, ecb_1t) << cipher->name() << " ECB auto encrypt mismatch";
        EXPECT_EQ(modes::ecb_decrypt(*cipher, ecb_4t, cfg_4t), payload);

        // CBC decrypt (16-байтный и 32-байтный IV): параллельное расшифрование
        const Bytes cbc16_ct = modes::cbc_encrypt(*cipher, payload, iv16, cfg_1t);
        EXPECT_EQ(modes::cbc_decrypt(*cipher, cbc16_ct, iv16, cfg_4t), payload);
        EXPECT_EQ(modes::cbc_decrypt(*cipher, cbc16_ct, iv16, cfg_auto), payload);

        const Bytes cbc32_ct = modes::cbc_encrypt(*cipher, payload, iv32, cfg_1t);
        EXPECT_EQ(modes::cbc_decrypt(*cipher, cbc32_ct, iv32, cfg_4t), payload);

        // CTR (для s = 16 и s = 8): 1 поток == 4 потока == auto
        for (std::size_t seg : {std::size_t{16}, std::size_t{8}}) {
            const modes::ModeConfig c1{modes::PaddingScheme::None, 1, seg};
            const modes::ModeConfig c4{modes::PaddingScheme::None, 4, seg};
            const modes::ModeConfig ca{modes::PaddingScheme::None, 0, seg};

            const Bytes ctr_1t = modes::ctr_crypt(*cipher, payload, ctr_iv, c1);
            const Bytes ctr_4t = modes::ctr_crypt(*cipher, payload, ctr_iv, c4);
            const Bytes ctr_auto = modes::ctr_crypt(*cipher, payload, ctr_iv, ca);
            EXPECT_EQ(ctr_4t, ctr_1t) << cipher->name() << " CTR 4t mismatch (s=" << seg << ")";
            EXPECT_EQ(ctr_auto, ctr_1t) << cipher->name() << " CTR auto mismatch (s=" << seg << ")";
            EXPECT_EQ(modes::ctr_crypt(*cipher, ctr_4t, ctr_iv, c4), payload);
        }
    }
}

}  // namespace crypto_bench::tests
