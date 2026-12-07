#include "crypto_bench/attacks/mode_attacks.hpp"

#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/padding.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace crypto_bench::attacks {

// ============================================================================
// 1. CTR Nonce Reuse
// ============================================================================

CtrNonceReuseResult ctr_nonce_reuse_attack(
    ByteSpan known_plaintext,
    ByteSpan known_ciphertext,
    ByteSpan target_ciphertext) {
    if (known_plaintext.size() != known_ciphertext.size()) {
        throw std::invalid_argument("known_plaintext and known_ciphertext must have equal length");
    }

    const std::size_t ks_len = known_plaintext.size();
    const std::size_t rec_len = std::min(ks_len, target_ciphertext.size());

    CtrNonceReuseResult res{};
    res.keystream.resize(ks_len);
    for (std::size_t i = 0; i < ks_len; ++i) {
        res.keystream[i] = static_cast<std::uint8_t>(known_plaintext[i] ^ known_ciphertext[i]);
    }

    res.recovered_plaintext.resize(rec_len);
    res.plaintext_xor.resize(rec_len);
    for (std::size_t i = 0; i < rec_len; ++i) {
        res.recovered_plaintext[i] = static_cast<std::uint8_t>(target_ciphertext[i] ^ res.keystream[i]);
        res.plaintext_xor[i] = static_cast<std::uint8_t>(known_ciphertext[i] ^ target_ciphertext[i]);
    }

    return res;
}

Bytes ctr_forge_ciphertext(
    ByteSpan known_plaintext,
    ByteSpan known_ciphertext,
    ByteSpan forged_plaintext) {
    if (known_plaintext.size() != known_ciphertext.size()) {
        throw std::invalid_argument("known_plaintext and known_ciphertext must have equal length");
    }
    if (forged_plaintext.size() > known_plaintext.size()) {
        throw std::invalid_argument("forged_plaintext cannot exceed known keystream length");
    }

    Bytes forged_ct(forged_plaintext.size());
    for (std::size_t i = 0; i < forged_plaintext.size(); ++i) {
        const std::uint8_t ks = static_cast<std::uint8_t>(known_plaintext[i] ^ known_ciphertext[i]);
        forged_ct[i] = static_cast<std::uint8_t>(forged_plaintext[i] ^ ks);
    }
    return forged_ct;
}

// ============================================================================
// 2. CBC Bit-Flipping
// ============================================================================

CbcBitFlipResult cbc_bit_flip_attack(
    ByteSpan iv,
    ByteSpan ciphertext,
    std::size_t byte_offset,
    ByteSpan original_slice,
    ByteSpan desired_slice) {
    if (iv.size() != kBlockSize) {
        throw std::invalid_argument("CBC bit-flip attack expects a 16-byte IV");
    }
    if (ciphertext.empty() || ciphertext.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC ciphertext must be a non-empty multiple of 16 bytes");
    }
    if (original_slice.size() != desired_slice.size() || original_slice.empty()) {
        throw std::invalid_argument("original_slice and desired_slice must have equal non-zero length");
    }
    if (byte_offset >= ciphertext.size() || original_slice.size() > ciphertext.size() - byte_offset) {
        throw std::out_of_range("Target slice exceeds ciphertext bounds");
    }

    const std::size_t start_block = byte_offset / kBlockSize;
    const std::size_t end_block = (byte_offset + original_slice.size() - 1) / kBlockSize;
    if (start_block != end_block) {
        throw std::invalid_argument(
            "Target slice must fit inside a single 16-byte block to avoid cross-block corruption");
    }

    const std::size_t in_block_offset = byte_offset % kBlockSize;

    CbcBitFlipResult res{};
    res.modified_iv.assign(iv.begin(), iv.end());
    res.modified_ciphertext.assign(ciphertext.begin(), ciphertext.end());
    res.target_block = start_block;

    if (start_block == 0) {
        res.corrupted_block = std::nullopt;
        for (std::size_t i = 0; i < original_slice.size(); ++i) {
            const std::uint8_t delta = static_cast<std::uint8_t>(original_slice[i] ^ desired_slice[i]);
            res.modified_iv[in_block_offset + i] ^= delta;
        }
    } else {
        const std::size_t prev_block = start_block - 1;
        res.corrupted_block = prev_block;
        const std::size_t base = prev_block * kBlockSize + in_block_offset;
        for (std::size_t i = 0; i < original_slice.size(); ++i) {
            const std::uint8_t delta = static_cast<std::uint8_t>(original_slice[i] ^ desired_slice[i]);
            res.modified_ciphertext[base + i] ^= delta;
        }
    }

    return res;
}

// ============================================================================
// 3. CBC Padding Oracle (PKCS#7)
// ============================================================================

PaddingOracleFn make_cbc_padding_oracle(const IBlockCipher& cipher) {
    const modes::ModeConfig cfg{modes::PaddingScheme::Pkcs7, 1, kBlockSize};
    return [&cipher, cfg](ByteSpan iv, ByteSpan ciphertext) -> bool {
        try {
            static_cast<void>(modes::cbc_decrypt(cipher, ciphertext, iv, cfg));
            return true;
        } catch (const modes::PaddingError&) {
            return false;
        }
    };
}

CbcPaddingOracleResult cbc_padding_oracle_attack(
    ByteSpan iv,
    ByteSpan ciphertext,
    const PaddingOracleFn& oracle) {
    if (iv.size() != kBlockSize) {
        throw std::invalid_argument("CBC padding oracle attack expects a 16-byte IV");
    }
    if (ciphertext.empty() || ciphertext.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC ciphertext must be a non-empty multiple of 16 bytes");
    }
    if (!oracle) {
        throw std::invalid_argument("Padding oracle callback must be non-empty");
    }

    const std::size_t num_blocks = ciphertext.size() / kBlockSize;

    CbcPaddingOracleResult res{};
    res.recovered_padded.resize(ciphertext.size());
    res.block_queries.resize(num_blocks, 0);

    for (std::size_t blk = 0; blk < num_blocks; ++blk) {
        const ByteSpan orig_prev = (blk == 0)
            ? iv
            : ciphertext.subspan((blk - 1) * kBlockSize, kBlockSize);
        const ByteSpan target_ct = ciphertext.subspan(blk * kBlockSize, kBlockSize);

        Block128 intermediate{};  // I_blk = D_K(C_blk)
        std::size_t queries_this_block = 0;

        for (int pos = static_cast<int>(kBlockSize) - 1; pos >= 0; --pos) {
            const auto u_pos = static_cast<std::size_t>(pos);
            const auto pad_val = static_cast<std::uint8_t>(kBlockSize - u_pos);

            Block128 forged_prev{};
            for (std::size_t j = u_pos + 1; j < kBlockSize; ++j) {
                forged_prev[j] = static_cast<std::uint8_t>(intermediate[j] ^ pad_val);
            }

            bool found = false;
            for (std::uint32_t guess = 0; guess < 256; ++guess) {
                forged_prev[u_pos] = static_cast<std::uint8_t>(guess);
                ++queries_this_block;

                if (!oracle(forged_prev, target_ct)) {
                    continue;
                }

                // Для pad_val == 1 (последний байт) исключаем ложное срабатывание вида ... 0x02 0x02:
                // инверсия предпоследнего байта разрушает любое дополнение длины >= 2, но не 0x01.
                if (pad_val == 1) {
                    forged_prev[u_pos - 1] ^= 0x01u;
                    ++queries_this_block;
                    const bool still_valid = oracle(forged_prev, target_ct);
                    forged_prev[u_pos - 1] ^= 0x01u;
                    if (!still_valid) {
                        continue;
                    }
                }

                intermediate[u_pos] = static_cast<std::uint8_t>(guess ^ pad_val);
                found = true;
                break;
            }

            if (!found) {
                throw std::runtime_error("Padding oracle failed to find a valid byte");
            }
        }

        // P_blk = D_K(C_blk) ^ C_{blk-1}
        for (std::size_t i = 0; i < kBlockSize; ++i) {
            res.recovered_padded[blk * kBlockSize + i] =
                static_cast<std::uint8_t>(intermediate[i] ^ orig_prev[i]);
        }
        res.block_queries[blk] = queries_this_block;
        res.total_queries += queries_this_block;
    }

    res.recovered_plaintext = modes::remove_padding(res.recovered_padded, modes::PaddingScheme::Pkcs7);
    return res;
}

}  // namespace crypto_bench::attacks
