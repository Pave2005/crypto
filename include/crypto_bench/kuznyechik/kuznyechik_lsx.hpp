#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#define CRYPTO_BENCH_HAS_NEON 1
#else
#define CRYPTO_BENCH_HAS_NEON 0
#endif

namespace crypto_bench::kuznyechik {

// Табличная оптимизация «Кузнечика» (ГОСТ Р 34.12-2015):
// - предвычисленные 64 КБ таблицы LS (для шифрования) и L^-1 S^-1 (для расшифрования);
// - аккумулирование XOR 16 векторов через 4-путевое дерево в 128-битных регистрах NEON;
// - ускоренное развертывание ключей через ту же LS-таблицу и предвычисленные L^-1(K_r);
// - 2-блочная конвейеризация в encrypt_blocks / decrypt_blocks для скрытия задержек кэша.
class KuznyechikLsx final : public IBlockCipher {
public:
    static constexpr std::size_t kKeySize = KuznyechikRef::kKeySize;
    static constexpr std::size_t kNumRounds = KuznyechikRef::kNumRounds;
    static constexpr std::size_t kNumRoundKeys = KuznyechikRef::kNumRoundKeys;

    KuznyechikLsx();
    explicit KuznyechikLsx(ByteSpan key);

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

    void encrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const override;

    void decrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const override;

private:
#if CRYPTO_BENCH_HAS_NEON
    std::array<uint8x16_t, kNumRoundKeys> enc_rk_{};
    std::array<uint8x16_t, kNumRoundKeys> dec_rk_{};  // L^-1(K_r) для r = 1..8
#else
    std::array<Block128, kNumRoundKeys> enc_rk_{};
    std::array<Block128, kNumRoundKeys> dec_rk_{};
#endif
    bool key_initialized_ = false;
};

}  // namespace crypto_bench::kuznyechik
