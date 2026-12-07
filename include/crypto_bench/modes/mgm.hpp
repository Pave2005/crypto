#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/types.hpp"

#include <cstddef>

namespace crypto_bench::modes {

struct MgmConfig {
    std::size_t tag_len = kBlockSize;  // длина имитовставки S в байтах: [4, 16] (32..128 бит)
};

[[nodiscard]] constexpr bool mgm_pmull_supported() noexcept {
    return CRYPTO_BENCH_HAS_ARMV8_PMULL != 0;
}

// Инкремент левой (incr_l) и правой (incr_r) 64-битных половин 128-битного блока (RFC 9058, Section 3)
[[nodiscard]] Block128 mgm_incr_l(const Block128& block) noexcept;
[[nodiscard]] Block128 mgm_incr_r(const Block128& block) noexcept;

// Умножение в GF(2^128) по RFC 9058 (стандартный big-endian порядок битов, f(w) = w^128 + w^7 + w^2 + w + 1)
// Скалярная эталонная функция вынесена для кросс-валидации ARMv8 PMULL.
[[nodiscard]] Block128 mgm_gf128_mul_scalar(const Block128& x, const Block128& y) noexcept;
[[nodiscard]] Block128 mgm_gf128_mul(const Block128& x, const Block128& y) noexcept;

// Аутентифицированное шифрование MGM (RFC 9058 / Р 1323565.1.026-2019).
// Требования стандарта:
//   - nonce имеет длину ровно 16 байт и старший бит nonce[0] == 0 (формат 0^1 || ICN);
//   - |aad| + |plaintext| > 0;
//   - tag_len в диапазоне [4, 16].
[[nodiscard]] AeadResult mgm_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan nonce,
    ByteSpan aad = {},
    const MgmConfig& cfg = {});

// Аутентифицированное расшифрование MGM (Encrypt-then-MAC: проверка тега до расшифрования).
// При несовпадении имитовставки бросает AuthenticationError.
[[nodiscard]] Bytes mgm_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan nonce,
    ByteSpan aad,
    ByteSpan tag);

}  // namespace crypto_bench::modes
