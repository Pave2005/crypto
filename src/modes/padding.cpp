#include "crypto_bench/modes/padding.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace crypto_bench::modes {

Bytes apply_padding(ByteSpan data, PaddingScheme scheme) {
    if (scheme == PaddingScheme::None) {
        if (data.size() % kBlockSize != 0) {
            throw std::invalid_argument(
                "Input length must be a multiple of block size when PaddingScheme::None is used");
        }
        return Bytes(data.begin(), data.end());
    }

    const std::size_t pad_len = kBlockSize - (data.size() % kBlockSize);
    Bytes out;
    out.resize(data.size() + pad_len, 0x00u);
    std::copy(data.begin(), data.end(), out.begin());

    if (scheme == PaddingScheme::Pkcs7) {
        std::fill(
            out.begin() + static_cast<std::ptrdiff_t>(data.size()),
            out.end(),
            static_cast<std::uint8_t>(pad_len));
    } else if (scheme == PaddingScheme::GostProc2) {
        out[data.size()] = 0x80u;
    }

    return out;
}

Bytes remove_padding(ByteSpan data, PaddingScheme scheme) {
    if (scheme == PaddingScheme::None) {
        if (data.size() % kBlockSize != 0) {
            throw std::invalid_argument(
                "Input length must be a multiple of block size when PaddingScheme::None is used");
        }
        return Bytes(data.begin(), data.end());
    }

    if (data.empty() || data.size() % kBlockSize != 0) {
        throw PaddingError("Padded buffer must be a non-empty multiple of block size");
    }

    const std::size_t last_block_start = data.size() - kBlockSize;

    if (scheme == PaddingScheme::Pkcs7) {
        const std::uint8_t pad_len = data.back();

        // Проверка всех байтов последнего блока без раннего выхода
        std::uint8_t bad = static_cast<std::uint8_t>((pad_len == 0) || (pad_len > kBlockSize));
        for (std::size_t i = 0; i < kBlockSize; ++i) {
            const std::size_t dist_from_end = kBlockSize - i;  // 16 .. 1
            const std::uint8_t mask = static_cast<std::uint8_t>(
                0u - static_cast<unsigned int>(dist_from_end <= pad_len));
            bad |= static_cast<std::uint8_t>(mask & (data[last_block_start + i] ^ pad_len));
        }

        if (bad != 0) {
            throw PaddingError("Invalid PKCS#7 padding");
        }

        return Bytes(data.begin(), data.end() - static_cast<std::ptrdiff_t>(pad_len));
    }

    // ГОСТ Р 34.13-2015 (Процедура 2) / ISO 7816-4
    std::size_t pos = data.size();
    while (pos > last_block_start && data[pos - 1] == 0x00u) {
        --pos;
    }
    if (pos == last_block_start || data[pos - 1] != 0x80u) {
        throw PaddingError("Invalid GOST R 34.13-2015 (Proc 2) padding");
    }

    return Bytes(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(pos - 1));
}

}  // namespace crypto_bench::modes
