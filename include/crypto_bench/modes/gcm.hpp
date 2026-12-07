#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/types.hpp"

#include <cstddef>
#include <stdexcept>

#if defined(CRYPTO_BENCH_ARM64_CRYPTO) && defined(__ARM_FEATURE_CRYPTO)
#define CRYPTO_BENCH_HAS_ARMV8_PMULL 1
#else
#define CRYPTO_BENCH_HAS_ARMV8_PMULL 0
#endif

namespace crypto_bench::modes {

class AuthenticationError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct AeadResult {
    Bytes ciphertext;
    Bytes tag;
};

struct GcmConfig {
    std::size_t tag_len = kBlockSize;  // длина тега в байтах: [4, 16] (по умолчанию 16)
};

[[nodiscard]] constexpr bool gcm_pmull_supported() noexcept {
    return CRYPTO_BENCH_HAS_ARMV8_PMULL != 0;
}

// Сравнение буферов за постоянное время (для верификации имитовставки / тега)
[[nodiscard]] bool constant_time_equal(ByteSpan a, ByteSpan b) noexcept;

// Умножение в GF(2^128) по стандарту NIST SP 800-38D (f(x) = x^128 + x^7 + x^2 + x + 1)
// Скалярная эталонная версия вынесена в API для кросс-валидации PMULL.
[[nodiscard]] Block128 gcm_gf128_mul_scalar(const Block128& x, const Block128& y) noexcept;
[[nodiscard]] Block128 gcm_gf128_mul(const Block128& x, const Block128& y) noexcept;

// Аутентифицированное шифрование GCM (NIST SP 800-38D) поверх любого 128-битного шифра
[[nodiscard]] AeadResult gcm_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    ByteSpan aad = {},
    const GcmConfig& cfg = {});

// Аутентифицированное расшифрование GCM.
// При несовпадении тега бросает AuthenticationError и не возвращает открытый текст.
[[nodiscard]] Bytes gcm_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    ByteSpan aad,
    ByteSpan tag);

}  // namespace crypto_bench::modes
