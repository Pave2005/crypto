#pragma once

#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/cipher.hpp"

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#if defined(CRYPTO_BENCH_ARM64_CRYPTO) && defined(__ARM_FEATURE_CRYPTO)
#include <arm_neon.h>
#define CRYPTO_BENCH_HAS_ARMV8_AES 1
#else
#define CRYPTO_BENCH_HAS_ARMV8_AES 0
#endif

namespace crypto_bench::aes {

// Аппаратная реализация AES-128 / AES-256 на инструкциях ARMv8 Crypto
// (vaeseq_u8 / vaesmcq_u8 / vaesdq_u8 / vaesimcq_u8) с 4-блочным конвейером
// в encrypt_blocks / decrypt_blocks и constant-time развертыванием ключей.
class AesArmCrypto final : public IBlockCipher {
public:
    static constexpr bool is_supported() noexcept {
        return CRYPTO_BENCH_HAS_ARMV8_AES != 0;
    }

    explicit AesArmCrypto(AesKeySize key_size);
    AesArmCrypto(AesKeySize key_size, ByteSpan key);

    [[nodiscard]] std::string_view name() const noexcept override;
    [[nodiscard]] std::size_t key_size() const noexcept override;
    [[nodiscard]] std::size_t num_rounds() const noexcept override;

    void set_key(ByteSpan key) override;

    [[nodiscard]] Block128 encrypt_block(const Block128& plaintext) const override;
    [[nodiscard]] Block128 decrypt_block(const Block128& ciphertext) const override;

    [[nodiscard]] Block128 encrypt_rounds(
        const Block128& plaintext,
        std::size_t rounds,
        bool omit_final_linear = false) const override;

    [[nodiscard]] Block128 decrypt_rounds(
        const Block128& ciphertext,
        std::size_t rounds,
        bool omit_final_linear = false) const override;

    // 4-блочная конвейерная обработка для насыщения исполнительных блоков AES на Apple Silicon
    void encrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const override;

    void decrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const override;

private:
    static constexpr std::size_t kMaxRoundKeys = 15;

    AesKeySize key_size_;
    std::size_t num_rounds_;
#if CRYPTO_BENCH_HAS_ARMV8_AES
    std::array<uint8x16_t, kMaxRoundKeys> enc_rk_{};
    std::array<uint8x16_t, kMaxRoundKeys> dec_rk_{};  // InvMixColumns(enc_rk) для r = 1..Nr-1
#endif
    bool key_initialized_ = false;
};

}  // namespace crypto_bench::aes
