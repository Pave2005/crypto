#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#define CRYPTO_BENCH_HAS_NEON_CT 1
#else
#define CRYPTO_BENCH_HAS_NEON_CT 0
#endif

namespace crypto_bench::kuznyechik {

// Constant-time реализация «Кузнечика» (ГОСТ Р 34.12-2015), устойчивая к
// кэш-тайминговым атакам:
// - S-блок: регистровый поиск через ARM64 NEON vqtbl4q_u8 (без обращений в кэш по секрету);
// - L / L^-1: матричное полиномиальное умножение vmull_p8 / vmull_high_p8 + единая
//   редукция по модулю 0x1c3 через vqtbl1q_u8;
// - 2-блочная пакетная обработка в encrypt_blocks / decrypt_blocks с переиспользованием
//   загруженных таблиц S и столбцов матриц L / L^-1.
class KuznyechikCt final : public IBlockCipher {
public:
    static constexpr std::size_t kKeySize = KuznyechikRef::kKeySize;
    static constexpr std::size_t kNumRounds = KuznyechikRef::kNumRounds;
    static constexpr std::size_t kNumRoundKeys = KuznyechikRef::kNumRoundKeys;

    static constexpr bool uses_neon_simd() noexcept {
        return CRYPTO_BENCH_HAS_NEON_CT != 0;
    }

    KuznyechikCt();
    explicit KuznyechikCt(ByteSpan key);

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
#if CRYPTO_BENCH_HAS_NEON_CT
    std::array<uint8x16_t, kNumRoundKeys> rk_{};
#else
    std::array<Block128, kNumRoundKeys> rk_{};
#endif
    bool key_initialized_ = false;
};

}  // namespace crypto_bench::kuznyechik
