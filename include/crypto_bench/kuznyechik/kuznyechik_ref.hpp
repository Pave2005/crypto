#pragma once

#include "crypto_bench/cipher.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace crypto_bench::kuznyechik {

namespace detail {

constexpr std::uint8_t parse_hex_char(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    return static_cast<std::uint8_t>(c - 'A' + 10);
}

constexpr std::array<std::uint8_t, 256> decode_pi_table() noexcept {
    constexpr std::array<std::string_view, 16> kRows = {
        "fceedd11cf6e3116fbc4fada23c5044d",
        "e977f0db932e99ba1736f1bb14cd5fc1",
        "f918655ae25cef21811c3c428b018e4f",
        "058402aee36a8fa0060bed987fd4d31f",
        "eb342c51eac848abf22a68a2fd3acecc",
        "b5700e56080c7612bf7213479cb75d87",
        "15a19629107b9ac7f391786f9d9eb2b1",
        "3275193dff358a7e6d54c680c3bd0d57",
        "dff524a93ea843c9d779d6f67c22b903",
        "e00fecde7a94b0bcdce828504e330a4a",
        "a79760731e0062441ab83882649f2641",
        "ad454692275e552f8ca3a57d69d5953b",
        "0758b34086ac1df730376be488d9e789",
        "e11b83494c3ff8fe8d53aa90cad88561",
        "207167a42d2b095bcb9b25d0bee56c52",
        "59a674d2e6f4b4c0d166afc2394b63b6"
    };

    std::array<std::uint8_t, 256> table{};
    for (std::size_t row = 0; row < 16; ++row) {
        for (std::size_t col = 0; col < 16; ++col) {
            const auto hi = parse_hex_char(kRows[row][2 * col]);
            const auto lo = parse_hex_char(kRows[row][2 * col + 1]);
            table[row * 16 + col] = static_cast<std::uint8_t>((hi << 4u) | lo);
        }
    }
    return table;
}

}  // namespace detail

// Прямой S-блок (подстановка pi по ГОСТ Р 34.12-2015 / RFC 7801)
inline constexpr std::array<std::uint8_t, 256> kPi = detail::decode_pi_table();

// Обратный S-блок (pi^-1), формируемый на этапе компиляции
inline constexpr std::array<std::uint8_t, 256> kInvPi = [] {
    std::array<std::uint8_t, 256> inv{};
    for (std::size_t i = 0; i < 256; ++i) {
        inv[kPi[i]] = static_cast<std::uint8_t>(i);
    }
    return inv;
}();

// Проверка корректности и биективности таблицы на этапе компиляции
static_assert([] {
    for (std::size_t i = 0; i < 256; ++i) {
        if (kInvPi[kPi[i]] != static_cast<std::uint8_t>(i)) {
            return false;
        }
    }
    return true;
}(), "Kuznyechik S-box must be a bijection");

// Коэффициенты линейной функции l(a_15, ..., a_0) в порядке байтов блока [0..15]
inline constexpr std::array<std::uint8_t, kBlockSize> kLinearVec = {
    148, 32, 133, 16, 194, 192, 1, 251,
    1, 192, 194, 16, 133, 32, 148, 1
};

// Неприводимый полином поля GF(2^8): x^8 + x^7 + x^6 + x + 1 (0x1c3)
inline constexpr std::uint8_t kFieldPoly = 0xc3;

[[nodiscard]] constexpr std::uint8_t xtime(std::uint8_t a) noexcept {
    const std::uint8_t mask = static_cast<std::uint8_t>((a & 0x80u) ? kFieldPoly : 0x00u);
    return static_cast<std::uint8_t>((a << 1u) ^ mask);
}

[[nodiscard]] constexpr std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t acc = 0;
    for (int bit = 0; bit < 8; ++bit) {
        if ((b & 1u) != 0) {
            acc ^= a;
        }
        a = xtime(a);
        b >>= 1u;
    }
    return acc;
}

// Базовые преобразования раунда (вынесены в API для переиспользования в атаках и тестах)
void apply_s(Block128& state) noexcept;
void apply_s_inv(Block128& state) noexcept;
void apply_r(Block128& state) noexcept;
void apply_r_inv(Block128& state) noexcept;
void apply_l(Block128& state) noexcept;
void apply_l_inv(Block128& state) noexcept;

// Эталонная реализация блочного шифра «Кузнечик» (ГОСТ Р 34.12-2015)
class KuznyechikRef final : public IBlockCipher {
public:
    static constexpr std::size_t kKeySize = 32;     // 256 бит
    static constexpr std::size_t kNumRounds = 9;    // 9 раундов LSX + финальный XOR K_10
    static constexpr std::size_t kNumRoundKeys = 10;

    KuznyechikRef() = default;
    explicit KuznyechikRef(ByteSpan key);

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

    [[nodiscard]] std::span<const Block128> round_keys() const noexcept;

private:
    std::array<Block128, kNumRoundKeys> round_keys_{};
    bool key_initialized_ = false;
};

}  // namespace crypto_bench::kuznyechik
