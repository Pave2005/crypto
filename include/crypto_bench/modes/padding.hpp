#pragma once

#include "crypto_bench/types.hpp"

#include <stdexcept>

namespace crypto_bench::modes {

// Схемы дополнения сообщений до кратности размеру блока (16 байт)
enum class PaddingScheme {
    None,       // Без дополнения (длина должна быть кратна 16 байтам)
    Pkcs7,      // RFC 5652 / PKCS#7: добавляется N байт со значением N (1..16)
    GostProc2   // ГОСТ Р 34.13-2015 (Процедура 2) / ISO 7816-4: 0x80, затем нули до границы блока
};

class PaddingError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

[[nodiscard]] Bytes apply_padding(ByteSpan data, PaddingScheme scheme);
[[nodiscard]] Bytes remove_padding(ByteSpan data, PaddingScheme scheme);

}  // namespace crypto_bench::modes
