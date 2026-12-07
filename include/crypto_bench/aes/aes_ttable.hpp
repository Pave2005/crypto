#pragma once

#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/cipher.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace crypto_bench::aes {

// Оптимизированная программная реализация AES-128 / AES-256 на 32-битных T-таблицах.
// Объединяет SubBytes + ShiftRows + MixColumns в 4 обращения к таблицам (по 1 КБ каждая).
// Для расшифрования используется Equivalent Inverse Cipher (FIPS 197, Section 5.3.5).
class AesTTable final : public IBlockCipher {
public:
    explicit AesTTable(AesKeySize key_size);
    AesTTable(AesKeySize key_size, ByteSpan key);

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

private:
    static constexpr std::size_t kMaxRoundKeys = 15;
    using RoundKeyWords = std::array<std::uint32_t, 4>;

    AesKeySize key_size_;
    std::size_t num_rounds_;
    std::array<RoundKeyWords, kMaxRoundKeys> enc_rk_{};
    std::array<RoundKeyWords, kMaxRoundKeys> dec_rk_{};  // InvMixColumns(enc_rk) для r = 1..Nr-1
    bool key_initialized_ = false;
};

}  // namespace crypto_bench::aes
