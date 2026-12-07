#include "crypto_bench/types.hpp"

#include <bit>
#include <cctype>
#include <stdexcept>

namespace crypto_bench {

namespace {

std::uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
    throw std::invalid_argument("Invalid hex character");
}

}  // namespace

Bytes hex_to_bytes(std::string_view hex) {
    std::string cleaned;
    cleaned.reserve(hex.size());
    for (char c : hex) {
        if (!std::isspace(static_cast<unsigned char>(c)) && c != '_') {
            cleaned.push_back(c);
        }
    }

    if (cleaned.size() % 2 != 0) {
        throw std::invalid_argument("Hex string must have even length");
    }

    Bytes out;
    out.reserve(cleaned.size() / 2);
    for (std::size_t i = 0; i < cleaned.size(); i += 2) {
        const auto hi = hex_nibble(cleaned[i]);
        const auto lo = hex_nibble(cleaned[i + 1]);
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

Block128 hex_to_block(std::string_view hex) {
    const Bytes bytes = hex_to_bytes(hex);
    if (bytes.size() != kBlockSize) {
        throw std::invalid_argument("Hex block must be exactly 16 bytes (32 hex chars)");
    }
    Block128 block{};
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        block[i] = bytes[i];
    }
    return block;
}

std::string bytes_to_hex(ByteSpan data) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (std::uint8_t byte : data) {
        out.push_back(kHexDigits[byte >> 4]);
        out.push_back(kHexDigits[byte & 0x0Fu]);
    }
    return out;
}

std::string block_to_hex(const Block128& block) {
    return bytes_to_hex(ByteSpan{block.data(), block.size()});
}

std::size_t hamming_distance(const Block128& a, const Block128& b) noexcept {
    std::size_t dist = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        dist += static_cast<std::size_t>(std::popcount(static_cast<unsigned int>(a[i] ^ b[i])));
    }
    return dist;
}

void flip_bit(Block128& block, std::size_t bit_index) {
    flip_bit(MutByteSpan{block.data(), block.size()}, bit_index);
}

void flip_bit(MutByteSpan data, std::size_t bit_index) {
    const std::size_t total_bits = data.size() * 8;
    if (bit_index >= total_bits) {
        throw std::out_of_range("Bit index out of range");
    }
    const std::size_t byte_idx = bit_index / 8;
    const std::size_t bit_in_byte = 7 - (bit_index % 8);  // MSB-first индексация
    data[byte_idx] ^= static_cast<std::uint8_t>(1u << bit_in_byte);
}

}  // namespace crypto_bench
