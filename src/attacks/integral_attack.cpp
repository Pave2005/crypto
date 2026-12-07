#include "crypto_bench/attacks/integral_attack.hpp"

#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <random>
#include <stdexcept>

namespace crypto_bench::attacks {

namespace {

using Word = std::array<std::uint8_t, 4>;

constexpr std::array<std::uint8_t, 11> kAesRcon = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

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

constexpr Word rot_word(const Word& w) noexcept {
    return {w[1], w[2], w[3], w[0]};
}

constexpr Word sub_word(const Word& w) noexcept {
    return {aes::kSbox[w[0]], aes::kSbox[w[1]], aes::kSbox[w[2]], aes::kSbox[w[3]]};
}

// Общее ядро побайтовой фильтрации кандидатов ключа по условию сбалансированности
// sum_{m=0..255} inv_sbox[u[m][byte_idx] ^ guess] == 0
struct ByteKeyRecovery {
    bool all_unique = false;
    Block128 key{};
    std::size_t lambda_sets_used = 0;
    std::size_t sbox_evals = 0;
    std::array<std::size_t, kBlockSize> remaining{};
};

template <typename CollectSetFn>
ByteKeyRecovery recover_key_by_integral(
    const std::array<std::uint8_t, 256>& inv_sbox,
    std::size_t max_lambda_sets,
    std::uint64_t seed,
    CollectSetFn&& collect_set) {
    if (max_lambda_sets == 0) {
        throw std::invalid_argument("max_lambda_sets must be greater than 0");
    }

    std::array<std::array<bool, 256>, kBlockSize> alive{};
    for (auto& row : alive) {
        row.fill(true);
    }

    ByteKeyRecovery out{};
    out.remaining.fill(256);

    std::mt19937_64 rng(seed);
    std::array<Block128, 256> states{};

    for (std::size_t set_idx = 0; set_idx < max_lambda_sets; ++set_idx) {
        const Block128 base = random_block(rng);
        const std::size_t active_byte = set_idx % kBlockSize;
        collect_set(base, active_byte, states);
        ++out.lambda_sets_used;

        bool all_single = true;
        for (std::size_t byte_idx = 0; byte_idx < kBlockSize; ++byte_idx) {
            if (out.remaining[byte_idx] <= 1) {
                if (out.remaining[byte_idx] == 0) {
                    all_single = false;
                }
                continue;
            }

            std::size_t count = 0;
            for (std::size_t guess = 0; guess < 256; ++guess) {
                if (!alive[byte_idx][guess]) {
                    continue;
                }

                std::uint8_t acc = 0;
                const auto g = static_cast<std::uint8_t>(guess);
                for (std::size_t m = 0; m < 256; ++m) {
                    acc ^= inv_sbox[states[m][byte_idx] ^ g];
                }
                out.sbox_evals += 256;

                if (acc == 0) {
                    ++count;
                } else {
                    alive[byte_idx][guess] = false;
                }
            }

            out.remaining[byte_idx] = count;
            if (count != 1) {
                all_single = false;
            }
        }

        if (all_single) {
            out.all_unique = true;
            break;
        }
    }

    if (out.all_unique) {
        for (std::size_t byte_idx = 0; byte_idx < kBlockSize; ++byte_idx) {
            for (std::size_t guess = 0; guess < 256; ++guess) {
                if (alive[byte_idx][guess]) {
                    out.key[byte_idx] = static_cast<std::uint8_t>(guess);
                    break;
                }
            }
        }
    }

    return out;
}

}  // namespace

IntegralBalanceCheck check_integral_balance(
    const IBlockCipher& cipher,
    std::size_t rounds,
    bool omit_final_linear,
    std::size_t active_byte,
    std::uint64_t seed) {
    if (rounds == 0 || rounds > cipher.num_rounds()) {
        throw std::invalid_argument("Invalid round count for integral balance check");
    }
    if (active_byte >= kBlockSize) {
        throw std::out_of_range("active_byte must be in range [0, 15]");
    }

    std::mt19937_64 rng(seed);
    Block128 pt = random_block(rng);

    IntegralBalanceCheck res{};
    res.rounds = rounds;
    res.active_byte = active_byte;

    for (std::size_t v = 0; v < 256; ++v) {
        pt[active_byte] = static_cast<std::uint8_t>(v);
        const Block128 ct = cipher.encrypt_rounds(pt, rounds, omit_final_linear);
        xor_block_inplace(res.xor_sum, ct);
    }

    for (std::uint8_t b : res.xor_sum) {
        if (b == 0) {
            ++res.balanced_bytes;
        }
    }
    res.all_balanced = (res.balanced_bytes == kBlockSize);
    return res;
}

Bytes invert_aes128_round_key(const Block128& round_key, std::size_t round) {
    if (round > 10) {
        throw std::invalid_argument("AES-128 round index must be in range [0, 10]");
    }

    std::array<Word, 4> cur{};
    for (std::size_t c = 0; c < 4; ++c) {
        for (std::size_t b = 0; b < 4; ++b) {
            cur[c][b] = round_key[4 * c + b];
        }
    }

    for (std::size_t r = round; r >= 1; --r) {
        std::array<Word, 4> prev{};
        for (std::size_t c = 3; c >= 1; --c) {
            for (std::size_t b = 0; b < 4; ++b) {
                prev[c][b] = static_cast<std::uint8_t>(cur[c][b] ^ cur[c - 1][b]);
            }
        }

        Word temp = sub_word(rot_word(prev[3]));
        temp[0] ^= kAesRcon[r];
        for (std::size_t b = 0; b < 4; ++b) {
            prev[0][b] = static_cast<std::uint8_t>(cur[0][b] ^ temp[b]);
        }
        cur = prev;
    }

    Bytes master(kBlockSize);
    for (std::size_t c = 0; c < 4; ++c) {
        for (std::size_t b = 0; b < 4; ++b) {
            master[4 * c + b] = cur[c][b];
        }
    }
    return master;
}

Aes128SquareAttackResult square_attack_aes128_4r(
    const IBlockCipher& cipher,
    std::size_t max_lambda_sets,
    std::uint64_t seed) {
    if (cipher.key_size() != kBlockSize || cipher.num_rounds() < 4) {
        throw std::invalid_argument("square_attack_aes128_4r requires a 128-bit key AES cipher");
    }

    const auto rec = recover_key_by_integral(
        aes::kInvSbox,
        max_lambda_sets,
        seed,
        [&](const Block128& base, std::size_t active_byte, std::array<Block128, 256>& out) {
            Block128 pt = base;
            for (std::size_t v = 0; v < 256; ++v) {
                pt[active_byte] = static_cast<std::uint8_t>(v);
                // 4 раунда без финального MixColumns — классическая постановка Square-атаки
                out[v] = cipher.encrypt_rounds(pt, 4, true);
            }
        });

    Aes128SquareAttackResult res{};
    res.success = rec.all_unique;
    res.lambda_sets_used = rec.lambda_sets_used;
    res.chosen_plaintexts = rec.lambda_sets_used * 256;
    res.sbox_evals = rec.sbox_evals;
    res.remaining_candidates = rec.remaining;

    if (res.success) {
        res.recovered_k4 = rec.key;
        res.recovered_master_key = invert_aes128_round_key(rec.key, 4);
    }

    return res;
}

KuznyechikSquareAttackResult square_attack_kuznyechik_3r(
    const IBlockCipher& cipher,
    std::size_t max_lambda_sets,
    std::uint64_t seed) {
    if (cipher.key_size() != kuznyechik::KuznyechikRef::kKeySize || cipher.num_rounds() < 3) {
        throw std::invalid_argument("square_attack_kuznyechik_3r requires a Kuznyechik cipher");
    }

    const auto rec = recover_key_by_integral(
        kuznyechik::kInvPi,
        max_lambda_sets,
        seed,
        [&](const Block128& base, std::size_t active_byte, std::array<Block128, 256>& out) {
            Block128 pt = base;
            for (std::size_t v = 0; v < 256; ++v) {
                pt[active_byte] = static_cast<std::uint8_t>(v);
                // 3 полных раунда: C = L(S(X[K_3](state_2))) ^ K_4
                // L^-1(C) = S(X[K_3](state_2)) ^ L^-1(K_4)
                Block128 ct = cipher.encrypt_rounds(pt, 3, false);
                kuznyechik::apply_l_inv(ct);
                out[v] = ct;
            }
        });

    KuznyechikSquareAttackResult res{};
    res.success = rec.all_unique;
    res.lambda_sets_used = rec.lambda_sets_used;
    res.chosen_plaintexts = rec.lambda_sets_used * 256;
    res.sbox_evals = rec.sbox_evals;
    res.remaining_candidates = rec.remaining;

    if (res.success) {
        res.recovered_k4_equiv = rec.key;
        Block128 k4 = rec.key;
        kuznyechik::apply_l(k4);
        res.recovered_k4 = k4;
    }

    return res;
}

}  // namespace crypto_bench::attacks
