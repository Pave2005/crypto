#include "crypto_bench/analysis/avalanche.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <random>
#include <stdexcept>

namespace crypto_bench::analysis {

namespace {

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

Bytes random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

// Согласовано с flip_bit() из types.cpp: MSB-first индексация внутри каждого байта
inline bool get_bit_msb(const Block128& block, std::size_t bit_idx) noexcept {
    const std::size_t byte_idx = bit_idx / 8;
    const std::size_t shift = 7 - (bit_idx % 8);
    return ((block[byte_idx] >> shift) & 1u) != 0;
}

struct RunningStats {
    std::size_t count = 0;
    double mean = 0.0;
    double m2 = 0.0;  // сумма квадратов отклонений (алгоритм Уэлфорда)
    std::size_t min_val = std::numeric_limits<std::size_t>::max();
    std::size_t max_val = 0;

    void add(std::size_t x) noexcept {
        ++count;
        const double dx = static_cast<double>(x) - mean;
        mean += dx / static_cast<double>(count);
        const double dx2 = static_cast<double>(x) - mean;
        m2 += dx * dx2;
        if (x < min_val) min_val = x;
        if (x > max_val) max_val = x;
    }

    [[nodiscard]] AvalancheRoundStats finalize(std::size_t round) const noexcept {
        AvalancheRoundStats s{};
        s.round = round;
        s.trials = count;
        s.mean_bits = mean;
        s.mean_ratio = mean / static_cast<double>(kBlockBits);
        s.std_dev_bits = (count > 1)
            ? std::sqrt(m2 / static_cast<double>(count - 1))
            : 0.0;
        s.min_bits = (count > 0) ? min_val : 0;
        s.max_bits = max_val;
        return s;
    }
};

}  // namespace

std::vector<AvalancheRoundStats> measure_plaintext_avalanche(
    const IBlockCipher& cipher,
    std::size_t num_trials,
    bool omit_final_linear,
    std::uint64_t seed) {
    if (num_trials == 0) {
        throw std::invalid_argument("num_trials must be greater than 0");
    }

    const std::size_t total_rounds = cipher.num_rounds();
    std::vector<RunningStats> acc(total_rounds);
    std::mt19937_64 rng(seed);

    for (std::size_t t = 0; t < num_trials; ++t) {
        const Block128 p1 = random_block(rng);
        Block128 p2 = p1;
        flip_bit(p2, static_cast<std::size_t>(rng() % kBlockBits));

        for (std::size_t r = 1; r <= total_rounds; ++r) {
            const Block128 c1 = cipher.encrypt_rounds(p1, r, omit_final_linear);
            const Block128 c2 = cipher.encrypt_rounds(p2, r, omit_final_linear);
            acc[r - 1].add(hamming_distance(c1, c2));
        }
    }

    std::vector<AvalancheRoundStats> result;
    result.reserve(total_rounds);
    for (std::size_t r = 1; r <= total_rounds; ++r) {
        result.push_back(acc[r - 1].finalize(r));
    }
    return result;
}

std::vector<AvalancheRoundStats> measure_key_avalanche(
    IBlockCipher& cipher,
    std::size_t num_trials,
    bool omit_final_linear,
    std::uint64_t seed) {
    if (num_trials == 0) {
        throw std::invalid_argument("num_trials must be greater than 0");
    }

    const std::size_t total_rounds = cipher.num_rounds();
    const std::size_t key_bytes = cipher.key_size();
    const std::size_t key_bits = key_bytes * 8;

    std::vector<RunningStats> acc(total_rounds);
    std::vector<Block128> ct_key1(total_rounds);
    std::mt19937_64 rng(seed);

    for (std::size_t t = 0; t < num_trials; ++t) {
        const Block128 pt = random_block(rng);
        const Bytes key1 = random_bytes(rng, key_bytes);
        Bytes key2 = key1;
        flip_bit(MutByteSpan{key2.data(), key2.size()},
                 static_cast<std::size_t>(rng() % key_bits));

        cipher.set_key(key1);
        for (std::size_t r = 1; r <= total_rounds; ++r) {
            ct_key1[r - 1] = cipher.encrypt_rounds(pt, r, omit_final_linear);
        }

        cipher.set_key(key2);
        for (std::size_t r = 1; r <= total_rounds; ++r) {
            const Block128 ct2 = cipher.encrypt_rounds(pt, r, omit_final_linear);
            acc[r - 1].add(hamming_distance(ct_key1[r - 1], ct2));
        }
    }

    std::vector<AvalancheRoundStats> result;
    result.reserve(total_rounds);
    for (std::size_t r = 1; r <= total_rounds; ++r) {
        result.push_back(acc[r - 1].finalize(r));
    }
    return result;
}

SacResult measure_sac_matrix(
    const IBlockCipher& cipher,
    std::size_t rounds,
    std::size_t trials_per_bit,
    bool omit_final_linear,
    std::uint64_t seed) {
    if (trials_per_bit == 0) {
        throw std::invalid_argument("trials_per_bit must be greater than 0");
    }
    if (rounds == 0 || rounds > cipher.num_rounds()) {
        throw std::invalid_argument("Invalid round count for SAC measurement");
    }

    SacResult res{};
    res.round = rounds;
    res.trials_per_bit = trials_per_bit;

    std::mt19937_64 rng(seed);
    double sum_p = 0.0;
    double sum_sq_err = 0.0;
    double max_dev = 0.0;

    for (std::size_t in_bit = 0; in_bit < kBlockBits; ++in_bit) {
        std::array<std::size_t, kBlockBits> counts{};

        for (std::size_t t = 0; t < trials_per_bit; ++t) {
            const Block128 p1 = random_block(rng);
            Block128 p2 = p1;
            flip_bit(p2, in_bit);

            const Block128 diff = xor_block(
                cipher.encrypt_rounds(p1, rounds, omit_final_linear),
                cipher.encrypt_rounds(p2, rounds, omit_final_linear));

            for (std::size_t byte_idx = 0; byte_idx < kBlockSize; ++byte_idx) {
                const std::uint8_t byte = diff[byte_idx];
                if (byte == 0) continue;
                const std::size_t base = byte_idx * 8;
                for (std::size_t bit = 0; bit < 8; ++bit) {
                    counts[base + bit] += static_cast<std::size_t>((byte >> (7 - bit)) & 1u);
                }
            }
        }

        for (std::size_t out_bit = 0; out_bit < kBlockBits; ++out_bit) {
            const double p = static_cast<double>(counts[out_bit]) /
                             static_cast<double>(trials_per_bit);
            res.matrix[in_bit][out_bit] = p;
            const double dev = p - 0.5;
            sum_p += p;
            sum_sq_err += dev * dev;
            max_dev = std::max(max_dev, std::abs(dev));
        }
    }

    constexpr double kTotalCells = static_cast<double>(kBlockBits * kBlockBits);
    res.mean_prob = sum_p / kTotalCells;
    res.max_deviation = max_dev;
    res.rmse_from_half = std::sqrt(sum_sq_err / kTotalCells);
    return res;
}

BicResult measure_bic(
    const IBlockCipher& cipher,
    std::size_t rounds,
    std::size_t num_trials,
    std::optional<std::size_t> fixed_input_bit,
    bool omit_final_linear,
    std::uint64_t seed) {
    if (num_trials < 2) {
        throw std::invalid_argument("num_trials for BIC must be at least 2");
    }
    if (rounds == 0 || rounds > cipher.num_rounds()) {
        throw std::invalid_argument("Invalid round count for BIC measurement");
    }
    if (fixed_input_bit.has_value() && *fixed_input_bit >= kBlockBits) {
        throw std::out_of_range("fixed_input_bit out of range [0, 127]");
    }

    std::array<std::uint64_t, kBlockBits> ones{};
    std::array<std::array<std::uint64_t, kBlockBits>, kBlockBits> both{};
    std::array<std::uint64_t, kBlockBits> bitplane{};

    std::mt19937_64 rng(seed);
    std::size_t in_chunk = 0;

    auto flush_bitplane = [&]() noexcept {
        for (std::size_t j = 0; j < kBlockBits; ++j) {
            const std::uint64_t pj = bitplane[j];
            if (pj == 0) continue;
            ones[j] += static_cast<std::uint64_t>(std::popcount(pj));
            for (std::size_t k = j + 1; k < kBlockBits; ++k) {
                const std::uint64_t joint = pj & bitplane[k];
                if (joint != 0) {
                    both[j][k] += static_cast<std::uint64_t>(std::popcount(joint));
                }
            }
        }
        bitplane.fill(0);
        in_chunk = 0;
    };

    for (std::size_t t = 0; t < num_trials; ++t) {
        const Block128 p1 = random_block(rng);
        Block128 p2 = p1;
        const std::size_t flip_idx = fixed_input_bit.has_value()
            ? *fixed_input_bit
            : static_cast<std::size_t>(rng() % kBlockBits);
        flip_bit(p2, flip_idx);

        const Block128 diff = xor_block(
            cipher.encrypt_rounds(p1, rounds, omit_final_linear),
            cipher.encrypt_rounds(p2, rounds, omit_final_linear));

        const std::uint64_t trial_mask = std::uint64_t{1} << in_chunk;
        for (std::size_t j = 0; j < kBlockBits; ++j) {
            if (get_bit_msb(diff, j)) {
                bitplane[j] |= trial_mask;
            }
        }

        if (++in_chunk == 64) {
            flush_bitplane();
        }
    }
    if (in_chunk > 0) {
        flush_bitplane();
    }

    const double inv_n = 1.0 / static_cast<double>(num_trials);
    std::array<double, kBlockBits> prob{};
    std::array<double, kBlockBits> std_dev{};
    std::size_t active_bits = 0;

    for (std::size_t j = 0; j < kBlockBits; ++j) {
        prob[j] = static_cast<double>(ones[j]) * inv_n;
        const double var = prob[j] * (1.0 - prob[j]);
        if (var > 0.0) {
            std_dev[j] = std::sqrt(var);
            ++active_bits;
        }
    }

    double sum_abs = 0.0;
    double sum_sq = 0.0;
    double max_abs = 0.0;
    std::size_t pairs = 0;

    for (std::size_t j = 0; j < kBlockBits; ++j) {
        if (std_dev[j] == 0.0) continue;
        for (std::size_t k = j + 1; k < kBlockBits; ++k) {
            if (std_dev[k] == 0.0) continue;
            const double p_jk = static_cast<double>(both[j][k]) * inv_n;
            const double corr = (p_jk - prob[j] * prob[k]) / (std_dev[j] * std_dev[k]);
            const double abs_c = std::abs(corr);
            sum_abs += abs_c;
            sum_sq += corr * corr;
            max_abs = std::max(max_abs, abs_c);
            ++pairs;
        }
    }

    BicResult res{};
    res.round = rounds;
    res.trials = num_trials;
    res.active_output_bits = active_bits;
    res.evaluated_pairs = pairs;
    if (pairs > 0) {
        const double d_pairs = static_cast<double>(pairs);
        res.mean_abs_corr = sum_abs / d_pairs;
        res.max_abs_corr = max_abs;
        res.rms_corr = std::sqrt(sum_sq / d_pairs);
    }
    return res;
}

}  // namespace crypto_bench::analysis
