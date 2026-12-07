#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace crypto_bench::attacks {

struct IntegralBalanceCheck {
    std::size_t rounds = 0;
    std::size_t active_byte = 0;
    Block128 xor_sum{};               // побайтовый XOR всех 256 шифртекстов Lambda-множества
    std::size_t balanced_bytes = 0;   // число байтов с xor_sum[i] == 0 (16 = полный интегральный отличитель)
    bool all_balanced = false;
};

struct Aes128SquareAttackResult {
    bool success = false;
    Block128 recovered_k4{};          // восстановленный 4-й раундовый ключ K_4
    Bytes recovered_master_key;       // восстановленный 16-байтный мастер-ключ K_0
    std::size_t lambda_sets_used = 0;
    std::size_t chosen_plaintexts = 0;
    std::size_t sbox_evals = 0;
    std::array<std::size_t, kBlockSize> remaining_candidates{};
};

struct KuznyechikSquareAttackResult {
    bool success = false;
    Block128 recovered_k4_equiv{};    // эквивалентный ключ K'_4 = L^-1(K_4)
    Block128 recovered_k4{};          // 4-й раундовый ключ K_4 = L(K'_4) (round_keys()[3])
    std::size_t lambda_sets_used = 0;
    std::size_t chosen_plaintexts = 0;
    std::size_t sbox_evals = 0;
    std::array<std::size_t, kBlockSize> remaining_candidates{};
};

// Проверка интегрального отличителя (сбалансированности Lambda-множества) для заданного числа раундов.
// Позволяет экспериментально зафиксировать границу отличителя: 3 раунда для AES против 2 для Кузнечика.
[[nodiscard]] IntegralBalanceCheck check_integral_balance(
    const IBlockCipher& cipher,
    std::size_t rounds,
    bool omit_final_linear = false,
    std::size_t active_byte = 0,
    std::uint64_t seed = 0x147E'0001ULL);

// Обращение расписания ключей AES-128: восстановление мастер-ключа K_0 по раундовому ключу K_r (r in [0, 10]).
[[nodiscard]] Bytes invert_aes128_round_key(const Block128& round_key, std::size_t round);

// Интегральная (Square) атака на 4-раундовый AES-128 (encrypt_rounds(p, 4, true)):
// побайтово восстанавливает K_4 по адаптивному числу Lambda-множеств и обращает его к мастер-ключу K_0.
[[nodiscard]] Aes128SquareAttackResult square_attack_aes128_4r(
    const IBlockCipher& cipher,
    std::size_t max_lambda_sets = 8,
    std::uint64_t seed = 0x5041'0128ULL);

// Интегральная (Square) атака на 3-раундовый «Кузнечик» (encrypt_rounds(p, 3, false)):
// применяет L^-1 к шифртекстам для вынесения эквивалентного ключа K'_4 = L^-1(K_4),
// побайтово восстанавливает K'_4 и вычисляет K_4 = L(K'_4).
[[nodiscard]] KuznyechikSquareAttackResult square_attack_kuznyechik_3r(
    const IBlockCipher& cipher,
    std::size_t max_lambda_sets = 8,
    std::uint64_t seed = 0x5041'3412ULL);

}  // namespace crypto_bench::attacks
