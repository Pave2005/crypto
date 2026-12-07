#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace crypto_bench {

inline constexpr std::size_t kBlockSize = 16;  // 128 бит (AES и Кузнечик)

using Block128 = std::array<std::uint8_t, kBlockSize>;
using Bytes = std::vector<std::uint8_t>;
using ByteSpan = std::span<const std::uint8_t>;
using MutByteSpan = std::span<std::uint8_t>;

// Побитовый XOR двух 128-битных блоков
[[nodiscard]] constexpr Block128 xor_block(const Block128& a, const Block128& b) noexcept {
    Block128 out{};
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        out[i] = static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return out;
}

constexpr void xor_block_inplace(Block128& dst, const Block128& src) noexcept {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        dst[i] ^= src[i];
    }
}

// Утилиты для KAT-векторов и логов (пробелы и разделители игнорируются)
[[nodiscard]] Bytes hex_to_bytes(std::string_view hex);
[[nodiscard]] Block128 hex_to_block(std::string_view hex);
[[nodiscard]] std::string bytes_to_hex(ByteSpan data);
[[nodiscard]] std::string block_to_hex(const Block128& block);

// Базовые метрики для анализа лавинного эффекта
[[nodiscard]] std::size_t hamming_distance(const Block128& a, const Block128& b) noexcept;
void flip_bit(Block128& block, std::size_t bit_index);
void flip_bit(MutByteSpan data, std::size_t bit_index);

}  // namespace crypto_bench
