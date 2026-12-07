#include "crypto_bench/analysis/error_propagation.hpp"

#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/modes/mgm.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <random>
#include <stdexcept>

namespace crypto_bench::analysis {

namespace {

Bytes random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

Block128 random_block(std::mt19937_64& rng) noexcept {
    Block128 b{};
    const std::uint64_t hi = rng();
    const std::uint64_t lo = rng();
    for (std::size_t i = 0; i < 8; ++i) {
        b[i] = static_cast<std::uint8_t>((hi >> (56 - 8 * i)) & 0xffu);
        b[8 + i] = static_cast<std::uint8_t>((lo >> (56 - 8 * i)) & 0xffu);
    }
    return b;
}

std::size_t block_hamming_distance(ByteSpan a, ByteSpan b, std::size_t block_idx) noexcept {
    const std::size_t offset = block_idx * kBlockSize;
    std::size_t dist = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        dist += static_cast<std::size_t>(
            std::popcount(static_cast<unsigned int>(a[offset + i] ^ b[offset + i])));
    }
    return dist;
}

bool is_aead_mode(CipherMode mode) noexcept {
    return mode == CipherMode::Gcm || mode == CipherMode::Mgm;
}

void validate_config(const ErrorPropagationConfig& cfg) {
    if (cfg.num_blocks == 0) {
        throw std::invalid_argument("num_blocks must be greater than 0");
    }
    if (cfg.target_block >= cfg.num_blocks) {
        throw std::out_of_range("target_block must be strictly less than num_blocks");
    }
    if (cfg.num_trials == 0) {
        throw std::invalid_argument("num_trials must be greater than 0");
    }
    if (cfg.iv_blocks == 0) {
        throw std::invalid_argument("iv_blocks must be greater than 0");
    }
}

}  // namespace

ErrorPropagationResult measure_error_propagation(
    const IBlockCipher& cipher,
    CipherMode mode,
    const ErrorPropagationConfig& cfg) {
    validate_config(cfg);

    ErrorPropagationResult res{};
    res.mode = mode;
    res.mode_name = mode_to_string(mode);
    res.num_blocks = cfg.num_blocks;
    res.target_block = cfg.target_block;
    res.iv_blocks = cfg.iv_blocks;
    res.trials = cfg.num_trials;
    res.is_aead = is_aead_mode(mode);

    res.per_block.resize(cfg.num_blocks);
    for (std::size_t b = 0; b < cfg.num_blocks; ++b) {
        res.per_block[b].block_index = b;
        res.per_block[b].min_flipped_bits = std::numeric_limits<std::size_t>::max();
        res.per_block[b].max_flipped_bits = 0;
    }

    std::vector<std::uint64_t> block_bit_sums(cfg.num_blocks, 0);
    std::uint64_t total_bits_sum = 0;
    std::uint64_t affected_blocks_sum = 0;

    const std::size_t msg_bytes = cfg.num_blocks * kBlockSize;
    const modes::ModeConfig classic_cfg{modes::PaddingScheme::None, 1, kBlockSize};
    std::mt19937_64 rng(cfg.seed);

    for (std::size_t t = 0; t < cfg.num_trials; ++t) {
        const Bytes pt = random_bytes(rng, msg_bytes);
        const std::size_t bit_in_block = static_cast<std::size_t>(rng() % (kBlockSize * 8));
        const std::size_t global_bit = cfg.target_block * kBlockSize * 8 + bit_in_block;

        if (res.is_aead) {
            const Bytes aad = random_bytes(rng, 16);
            bool rejected = false;
            Bytes decrypted;

            if (mode == CipherMode::Gcm) {
                const Bytes iv = random_bytes(rng, 12);
                auto aead = modes::gcm_encrypt(cipher, pt, iv, aad);
                flip_bit(MutByteSpan{aead.ciphertext.data(), aead.ciphertext.size()}, global_bit);
                try {
                    decrypted = modes::gcm_decrypt(cipher, aead.ciphertext, iv, aad, aead.tag);
                } catch (const modes::AuthenticationError&) {
                    rejected = true;
                }
            } else {
                Bytes nonce = random_bytes(rng, kBlockSize);
                nonce[0] &= 0x7fu;  // формат RFC 9058: 0^1 || ICN
                auto aead = modes::mgm_encrypt(cipher, pt, nonce, aad);
                flip_bit(MutByteSpan{aead.ciphertext.data(), aead.ciphertext.size()}, global_bit);
                try {
                    decrypted = modes::mgm_decrypt(cipher, aead.ciphertext, nonce, aad, aead.tag);
                } catch (const modes::AuthenticationError&) {
                    rejected = true;
                }
            }

            if (rejected) {
                ++res.auth_rejections;
                for (std::size_t b = 0; b < cfg.num_blocks; ++b) {
                    res.per_block[b].min_flipped_bits = 0;
                }
            } else {
                std::size_t affected = 0;
                for (std::size_t b = 0; b < cfg.num_blocks; ++b) {
                    const std::size_t d = block_hamming_distance(pt, decrypted, b);
                    block_bit_sums[b] += d;
                    total_bits_sum += d;
                    if (d > 0) ++affected;
                    res.per_block[b].min_flipped_bits = std::min(res.per_block[b].min_flipped_bits, d);
                    res.per_block[b].max_flipped_bits = std::max(res.per_block[b].max_flipped_bits, d);
                }
                affected_blocks_sum += affected;
            }
            continue;
        }

        // Классические режимы без аутентификации
        Bytes decrypted;
        switch (mode) {
            case CipherMode::Ecb: {
                Bytes ct = modes::ecb_encrypt(cipher, pt, classic_cfg);
                flip_bit(MutByteSpan{ct.data(), ct.size()}, global_bit);
                decrypted = modes::ecb_decrypt(cipher, ct, classic_cfg);
                break;
            }
            case CipherMode::Cbc: {
                const Bytes iv = random_bytes(rng, cfg.iv_blocks * kBlockSize);
                Bytes ct = modes::cbc_encrypt(cipher, pt, iv, classic_cfg);
                flip_bit(MutByteSpan{ct.data(), ct.size()}, global_bit);
                decrypted = modes::cbc_decrypt(cipher, ct, iv, classic_cfg);
                break;
            }
            case CipherMode::Cfb: {
                const Bytes iv = random_bytes(rng, cfg.iv_blocks * kBlockSize);
                Bytes ct = modes::cfb_encrypt(cipher, pt, iv, classic_cfg);
                flip_bit(MutByteSpan{ct.data(), ct.size()}, global_bit);
                decrypted = modes::cfb_decrypt(cipher, ct, iv, classic_cfg);
                break;
            }
            case CipherMode::Ofb: {
                const Bytes iv = random_bytes(rng, cfg.iv_blocks * kBlockSize);
                Bytes ct = modes::ofb_crypt(cipher, pt, iv, classic_cfg);
                flip_bit(MutByteSpan{ct.data(), ct.size()}, global_bit);
                decrypted = modes::ofb_crypt(cipher, ct, iv, classic_cfg);
                break;
            }
            case CipherMode::Ctr: {
                const Block128 ctr_iv = random_block(rng);
                Bytes ct = modes::ctr_crypt(cipher, pt, ctr_iv, classic_cfg);
                flip_bit(MutByteSpan{ct.data(), ct.size()}, global_bit);
                decrypted = modes::ctr_crypt(cipher, ct, ctr_iv, classic_cfg);
                break;
            }
            case CipherMode::Gcm:
            case CipherMode::Mgm:
                break;
        }

        std::size_t affected = 0;
        for (std::size_t b = 0; b < cfg.num_blocks; ++b) {
            const std::size_t d = block_hamming_distance(pt, decrypted, b);
            block_bit_sums[b] += d;
            total_bits_sum += d;
            if (d > 0) ++affected;
            res.per_block[b].min_flipped_bits = std::min(res.per_block[b].min_flipped_bits, d);
            res.per_block[b].max_flipped_bits = std::max(res.per_block[b].max_flipped_bits, d);
        }
        affected_blocks_sum += affected;
    }

    const double inv_trials = 1.0 / static_cast<double>(cfg.num_trials);
    res.mean_total_flipped_bits = static_cast<double>(total_bits_sum) * inv_trials;
    res.mean_affected_blocks = static_cast<double>(affected_blocks_sum) * inv_trials;
    for (std::size_t b = 0; b < cfg.num_blocks; ++b) {
        res.per_block[b].mean_flipped_bits = static_cast<double>(block_bit_sums[b]) * inv_trials;
        if (res.per_block[b].min_flipped_bits == std::numeric_limits<std::size_t>::max()) {
            res.per_block[b].min_flipped_bits = 0;
        }
    }

    return res;
}

std::vector<ErrorPropagationResult> measure_all_modes_error_propagation(
    const IBlockCipher& cipher,
    const ErrorPropagationConfig& cfg) {
    constexpr std::array<CipherMode, 7> kAllModes = {
        CipherMode::Ecb,
        CipherMode::Cbc,
        CipherMode::Cfb,
        CipherMode::Ofb,
        CipherMode::Ctr,
        CipherMode::Gcm,
        CipherMode::Mgm
    };

    std::vector<ErrorPropagationResult> reports;
    reports.reserve(kAllModes.size());
    for (std::size_t i = 0; i < kAllModes.size(); ++i) {
        ErrorPropagationConfig local_cfg = cfg;
        local_cfg.seed = cfg.seed + static_cast<std::uint64_t>(i) * 0x9e3779b97f4a7c15ULL;
        reports.push_back(measure_error_propagation(cipher, kAllModes[i], local_cfg));
    }
    return reports;
}

AeadTamperReport measure_aead_tamper_detection(
    const IBlockCipher& cipher,
    CipherMode mode,
    std::size_t num_trials,
    std::size_t payload_bytes,
    std::size_t aad_bytes,
    std::uint64_t seed) {
    if (!is_aead_mode(mode)) {
        throw std::invalid_argument("measure_aead_tamper_detection supports only GCM and MGM");
    }
    if (num_trials == 0 || payload_bytes == 0 || aad_bytes == 0) {
        throw std::invalid_argument("num_trials, payload_bytes and aad_bytes must be > 0");
    }

    AeadTamperReport rep{};
    rep.mode = mode;
    rep.mode_name = mode_to_string(mode);
    rep.trials = num_trials;

    std::mt19937_64 rng(seed);

    auto try_decrypt = [&](ByteSpan ct, ByteSpan iv, ByteSpan aad, ByteSpan tag) -> bool {
        try {
            if (mode == CipherMode::Gcm) {
                static_cast<void>(modes::gcm_decrypt(cipher, ct, iv, aad, tag));
            } else {
                static_cast<void>(modes::mgm_decrypt(cipher, ct, iv, aad, tag));
            }
            return false;
        } catch (const modes::AuthenticationError&) {
            return true;
        }
    };

    for (std::size_t t = 0; t < num_trials; ++t) {
        const Bytes pt = random_bytes(rng, payload_bytes);
        const Bytes aad = random_bytes(rng, aad_bytes);
        Bytes iv = (mode == CipherMode::Gcm)
            ? random_bytes(rng, 12)
            : random_bytes(rng, kBlockSize);
        if (mode == CipherMode::Mgm) {
            iv[0] &= 0x7fu;
        }

        const auto aead = (mode == CipherMode::Gcm)
            ? modes::gcm_encrypt(cipher, pt, iv, aad)
            : modes::mgm_encrypt(cipher, pt, iv, aad);

        // 1. Искажение 1 бита шифртекста
        Bytes bad_ct = aead.ciphertext;
        flip_bit(MutByteSpan{bad_ct.data(), bad_ct.size()},
                 static_cast<std::size_t>(rng() % (bad_ct.size() * 8)));
        if (try_decrypt(bad_ct, iv, aad, aead.tag)) {
            ++rep.ct_flip_rejected;
        }

        // 2. Искажение 1 бита тега (имитовставки)
        Bytes bad_tag = aead.tag;
        flip_bit(MutByteSpan{bad_tag.data(), bad_tag.size()},
                 static_cast<std::size_t>(rng() % (bad_tag.size() * 8)));
        if (try_decrypt(aead.ciphertext, iv, aad, bad_tag)) {
            ++rep.tag_flip_rejected;
        }

        // 3. Искажение 1 бита AAD
        Bytes bad_aad = aad;
        flip_bit(MutByteSpan{bad_aad.data(), bad_aad.size()},
                 static_cast<std::size_t>(rng() % (bad_aad.size() * 8)));
        if (try_decrypt(aead.ciphertext, iv, bad_aad, aead.tag)) {
            ++rep.aad_flip_rejected;
        }

        // 4. Искажение 1 бита IV/Nonce (для MGM сохраняем старший бит 0, чтобы проверить именно криптопроверку)
        Bytes bad_iv = iv;
        const std::size_t iv_bit = (mode == CipherMode::Mgm)
            ? (1u + static_cast<std::size_t>(rng() % (bad_iv.size() * 8 - 1)))
            : static_cast<std::size_t>(rng() % (bad_iv.size() * 8));
        flip_bit(MutByteSpan{bad_iv.data(), bad_iv.size()}, iv_bit);
        if (try_decrypt(aead.ciphertext, bad_iv, aad, aead.tag)) {
            ++rep.iv_flip_rejected;
        }
    }

    return rep;
}

}  // namespace crypto_bench::analysis
