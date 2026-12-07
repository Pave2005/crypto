#pragma once

#include "crypto_bench/cipher.hpp"
#include "crypto_bench/types.hpp"

#include <cstddef>
#include <functional>
#include <optional>
#include <vector>

namespace crypto_bench::attacks {

// ============================================================================
// 1. CTR Nonce Reuse (повторное использование счетчика / Nonce)
// ============================================================================

struct CtrNonceReuseResult {
    Bytes keystream;            // восстановленная гамма: C_1 ^ P_1
    Bytes recovered_plaintext;  // восстановленный текст: C_2 ^ keystream
    Bytes plaintext_xor;        // C_1 ^ C_2 == P_1 ^ P_2 (на длине min(|C_1|, |C_2|))
};

// Восстановление второго сообщения при известном первом открытом тексте и совпадении (Key, Nonce).
[[nodiscard]] CtrNonceReuseResult ctr_nonce_reuse_attack(
    ByteSpan known_plaintext,
    ByteSpan known_ciphertext,
    ByteSpan target_ciphertext);

// Подделка шифртекста для произвольного сообщения той же (или меньшей) длины по известной паре (P_1, C_1).
[[nodiscard]] Bytes ctr_forge_ciphertext(
    ByteSpan known_plaintext,
    ByteSpan known_ciphertext,
    ByteSpan forged_plaintext);

// ============================================================================
// 2. CBC Bit-Flipping (атака подмены бит без контроля целостности)
// ============================================================================

struct CbcBitFlipResult {
    Bytes modified_iv;
    Bytes modified_ciphertext;
    std::size_t target_block = 0;
    std::optional<std::size_t> corrupted_block;  // nullopt при модификации IV (блок 0), иначе target_block - 1
};

// Модификация известного фрагмента внутри одного 16-байтного блока в CBC (16-байтный IV):
//   - для блока 0 правится IV (искажений соседних блоков нет);
//   - для блока k >= 1 правится C_{k-1} (блок P_k меняется точно, блок P_{k-1} разрушается).
[[nodiscard]] CbcBitFlipResult cbc_bit_flip_attack(
    ByteSpan iv,
    ByteSpan ciphertext,
    std::size_t byte_offset,
    ByteSpan original_slice,
    ByteSpan desired_slice);

// ============================================================================
// 3. CBC Padding Oracle (атака Воднея на PKCS#7)
// ============================================================================

// Оракул принимает (IV, ciphertext) и возвращает true, если после расшифрования PKCS#7 валиден.
using PaddingOracleFn = std::function<bool(ByteSpan iv, ByteSpan ciphertext)>;

struct CbcPaddingOracleResult {
    Bytes recovered_padded;                 // полностью восстановленные блоки с дополнением
    Bytes recovered_plaintext;              // открытый текст после снятия PKCS#7
    std::size_t total_queries = 0;          // суммарное число обращений к оракулу
    std::vector<std::size_t> block_queries; // число обращений на каждый 16-байтный блок
};

// Фабрика локального PKCS#7-оракула поверх произвольного блочного шифра (ключа атакующий не видит).
[[nodiscard]] PaddingOracleFn make_cbc_padding_oracle(const IBlockCipher& cipher);

// Побайтовое восстановление открытого текста CBC (16-байтный IV) через оракул дополнения.
// Корректно разрешает ложные срабатывания последнего байта (например, ... 0x02 0x02).
[[nodiscard]] CbcPaddingOracleResult cbc_padding_oracle_attack(
    ByteSpan iv,
    ByteSpan ciphertext,
    const PaddingOracleFn& oracle);

}  // namespace crypto_bench::attacks
