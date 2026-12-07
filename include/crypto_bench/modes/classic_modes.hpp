#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/modes/padding.hpp"
#include "crypto_bench/types.hpp"

#include <cstddef>
#include <cstdint>

namespace crypto_bench::modes {

struct ModeConfig {
    PaddingScheme padding = PaddingScheme::Pkcs7;  // применяется в ECB и CBC
    std::size_t num_threads = 1;                   // 0 = hardware_concurrency; >1 ускоряет ECB, CBC-dec, CTR
    std::size_t segment_bytes = kBlockSize;        // размер сегмента s для CFB, OFB, CTR (1..16)
};

// Формирование начального 128-битного счетчика по ГОСТ Р 34.13-2015 (п. 5.2): IV_8 || 0^64
[[nodiscard]] Block128 make_gost_ctr_block(ByteSpan iv8);

// Увеличение 128-битного счетчика (big-endian) на delta по модулю 2^128
[[nodiscard]] Block128 add_be128(const Block128& counter, std::uint64_t delta) noexcept;

// --- ECB (Electronic Codebook) ---
[[nodiscard]] Bytes ecb_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    const ModeConfig& cfg = {});

[[nodiscard]] Bytes ecb_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    const ModeConfig& cfg = {});

// --- CBC (Cipher Block Chaining) ---
// Поддерживает стандартный IV = 16 байт (NIST SP 800-38A) и сдвиговый регистр m = k * 16 байт (ГОСТ Р 34.13-2015)
[[nodiscard]] Bytes cbc_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    const ModeConfig& cfg = {});

[[nodiscard]] Bytes cbc_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    const ModeConfig& cfg = {});

// --- CFB (Cipher Feedback) ---
// Поддерживает IV длиной m >= 16 байт и размер сегмента s in [1..16] байт
[[nodiscard]] Bytes cfb_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    const ModeConfig& cfg = {});

[[nodiscard]] Bytes cfb_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    const ModeConfig& cfg = {});

// --- OFB (Output Feedback) ---
// Поддерживает IV длиной m = k * 16 байт и размер сегмента s in [1..16] байт (encrypt == decrypt)
[[nodiscard]] Bytes ofb_crypt(
    const IBlockCipher& cipher,
    ByteSpan input,
    ByteSpan iv,
    const ModeConfig& cfg = {});

// --- CTR (Counter) ---
// Счетчик увеличивается по модулю 2^128 (big-endian), поддерживается многопоточность и s in [1..16]
[[nodiscard]] Bytes ctr_crypt(
    const IBlockCipher& cipher,
    ByteSpan input,
    const Block128& initial_counter,
    const ModeConfig& cfg = {});

}  // namespace crypto_bench::modes
