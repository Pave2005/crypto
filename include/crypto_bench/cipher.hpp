#pragma once

#include "crypto_bench/types.hpp"

#include <cstddef>
#include <span>
#include <string_view>

namespace crypto_bench {

class IBlockCipher {
public:
    virtual ~IBlockCipher() = default;

    // Метаданные реализации (например, "AES-256-Ref", "Kuznyechik-LSX")
    [[nodiscard]] virtual std::string_view name() const noexcept = 0;

    // Длина мастер-ключа в байтах (16 для AES-128, 32 для AES-256 и Кузнечика)
    [[nodiscard]] virtual std::size_t key_size() const noexcept = 0;

    // Полное число криптографических раундов (AES-128: 10, AES-256: 14, Кузнечик: 9)
    [[nodiscard]] virtual std::size_t num_rounds() const noexcept = 0;

    // Развертывание раундовых ключей (Key Schedule)
    virtual void set_key(ByteSpan key) = 0;

    // Полное шифрование / расшифрование одного 128-битного блока
    [[nodiscard]] virtual Block128 encrypt_block(const Block128& plaintext) const = 0;
    [[nodiscard]] virtual Block128 decrypt_block(const Block128& ciphertext) const = 0;

    // Усеченное шифрование/расшифрование на `rounds` раундов (1 .. num_rounds()).
    // omit_final_linear:
    //   - для AES: если true (или rounds == num_rounds()), в последнем раунде
    //     пропускается MixColumns (нужно для стандартной 4-раундовой Square-атаки);
    //     если false при rounds < num_rounds(), выполняется полный раунд
    //     (для наблюдения промежуточного состояния в лавинном эффекте).
    //   - для Кузнечика: каждый раунд r = 1..9 — это L(S(X[K_r](state))), затем
    //     прибавляется X[K_{r+1}]. Если omit_final_linear == true, в последнем
    //     раунде пропускается L (удобно для сравнения диффузии S-слоя).
    [[nodiscard]] virtual Block128 encrypt_rounds(
        const Block128& plaintext,
        std::size_t rounds,
        bool omit_final_linear = false) const = 0;

    [[nodiscard]] virtual Block128 decrypt_rounds(
        const Block128& ciphertext,
        std::size_t rounds,
        bool omit_final_linear = false) const = 0;

    // Пакетная обработка блоков (реализации на ARM64 NEON смогут переопределить
    // для конвейерной обработки 4-8 блоков одновременно в режимах ECB/CTR)
    virtual void encrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const {
        for (std::size_t i = 0; i < in.size(); ++i) {
            out[i] = encrypt_block(in[i]);
        }
    }

    virtual void decrypt_blocks(
        std::span<const Block128> in,
        std::span<Block128> out) const {
        for (std::size_t i = 0; i < in.size(); ++i) {
            out[i] = decrypt_block(in[i]);
        }
    }
};

}  // namespace crypto_bench
