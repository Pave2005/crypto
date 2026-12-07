#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace crypto_bench::analysis {

enum class CipherMode {
    Ecb,
    Cbc,
    Cfb,
    Ofb,
    Ctr,
    Gcm,
    Mgm
};

[[nodiscard]] constexpr std::string_view mode_to_string(CipherMode mode) noexcept {
    switch (mode) {
        case CipherMode::Ecb: return "ECB";
        case CipherMode::Cbc: return "CBC";
        case CipherMode::Cfb: return "CFB";
        case CipherMode::Ofb: return "OFB";
        case CipherMode::Ctr: return "CTR";
        case CipherMode::Gcm: return "GCM";
        case CipherMode::Mgm: return "MGM";
    }
    return "UNKNOWN";
}

struct ErrorPropagationConfig {
    std::size_t num_blocks = 8;               // число 128-битных блоков сообщения
    std::size_t target_block = 2;             // индекс блока шифртекста, в котором портится 1 бит
    std::size_t num_trials = 500;             // число случайных прогонов
    std::size_t iv_blocks = 1;                // длина IV в блоках для CBC/CFB/OFB (1 = NIST 16 Б, 2 = ГОСТ 32 Б)
    std::uint64_t seed = 0xE770'0001ULL;
};

struct BlockErrorStats {
    std::size_t block_index = 0;
    double mean_flipped_bits = 0.0;
    std::size_t min_flipped_bits = 0;
    std::size_t max_flipped_bits = 0;
};

struct ErrorPropagationResult {
    CipherMode mode = CipherMode::Ecb;
    std::string_view mode_name = "ECB";
    std::size_t num_blocks = 0;
    std::size_t target_block = 0;
    std::size_t iv_blocks = 1;
    std::size_t trials = 0;

    bool is_aead = false;
    std::size_t auth_rejections = 0;          // для GCM/MGM: число срабатываний AuthenticationError

    double mean_total_flipped_bits = 0.0;     // среднее суммарное число искаженных бит открытого текста
    double mean_affected_blocks = 0.0;        // среднее число затронутых блоков открытого текста
    std::vector<BlockErrorStats> per_block;   // статистика искажений для каждого блока 0..num_blocks-1
};

struct AeadTamperReport {
    CipherMode mode = CipherMode::Gcm;
    std::string_view mode_name = "GCM";
    std::size_t trials = 0;
    std::size_t ct_flip_rejected = 0;
    std::size_t tag_flip_rejected = 0;
    std::size_t aad_flip_rejected = 0;
    std::size_t iv_flip_rejected = 0;
};

// Эксперимент распространения одиночной битовой ошибки шифртекста для выбранного режима.
// Ключ в `cipher` должен быть предварительно установлен.
[[nodiscard]] ErrorPropagationResult measure_error_propagation(
    const IBlockCipher& cipher,
    CipherMode mode,
    const ErrorPropagationConfig& cfg = {});

// Прогон эксперимента сразу по всем 7 режимам (ECB, CBC, CFB, OFB, CTR, GCM, MGM)
[[nodiscard]] std::vector<ErrorPropagationResult> measure_all_modes_error_propagation(
    const IBlockCipher& cipher,
    const ErrorPropagationConfig& cfg = {});

// Проверка детектирования 1-битового искажения каждого поля AEAD (CT, Tag, AAD, IV/Nonce)
// Принимает только CipherMode::Gcm или CipherMode::Mgm.
[[nodiscard]] AeadTamperReport measure_aead_tamper_detection(
    const IBlockCipher& cipher,
    CipherMode mode,
    std::size_t num_trials = 200,
    std::size_t payload_bytes = 128,
    std::size_t aad_bytes = 32,
    std::uint64_t seed = 0xAEAD'0001ULL);

}  // namespace crypto_bench::analysis
