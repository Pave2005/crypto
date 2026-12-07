#include "crypto_bench/modes/classic_modes.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <span>
#include <stdexcept>
#include <thread>
#include <vector>

namespace crypto_bench::modes {

namespace {

constexpr std::size_t kBatchBlocks = 256;  // 4 КБ на поток — помещается в L1-кэш
constexpr std::size_t kMinParallelItems = 16;

inline Block128 load_block(const std::uint8_t* ptr) noexcept {
    Block128 b{};
    std::memcpy(b.data(), ptr, kBlockSize);
    return b;
}

inline void store_block(std::uint8_t* ptr, const Block128& b) noexcept {
    std::memcpy(ptr, b.data(), kBlockSize);
}

void validate_segment_size(std::size_t s) {
    if (s == 0 || s > kBlockSize) {
        throw std::invalid_argument("segment_bytes must be in range [1, 16]");
    }
}

std::size_t resolve_threads(std::size_t requested) noexcept {
    if (requested != 0) {
        return requested;
    }
    const unsigned int hw = std::thread::hardware_concurrency();
    return hw == 0 ? 1u : static_cast<std::size_t>(hw);
}

// Безопасное распараллеливание диапазона [0, total_items) с пробросом исключений из рабочих потоков
template <typename Fn>
void parallel_for_range(std::size_t total_items, std::size_t requested_threads, Fn&& fn) {
    if (total_items == 0) {
        return;
    }

    const std::size_t max_threads = resolve_threads(requested_threads);
    if (max_threads <= 1 || total_items < kMinParallelItems) {
        fn(0, total_items);
        return;
    }

    const std::size_t workers = std::min(max_threads, total_items);
    std::vector<std::thread> threads;
    threads.reserve(workers - 1);
    std::vector<std::exception_ptr> errors(workers - 1, nullptr);

    const std::size_t base = total_items / workers;
    const std::size_t rem = total_items % workers;

    std::size_t begin = 0;
    for (std::size_t t = 0; t < workers - 1; ++t) {
        const std::size_t count = base + (t < rem ? 1u : 0u);
        const std::size_t end = begin + count;
        threads.emplace_back([&fn, &errors, t, begin, end] {
            try {
                fn(begin, end);
            } catch (...) {
                errors[t] = std::current_exception();
            }
        });
        begin = end;
    }

    std::exception_ptr main_error = nullptr;
    try {
        fn(begin, total_items);
    } catch (...) {
        main_error = std::current_exception();
    }

    for (auto& th : threads) {
        th.join();
    }

    if (main_error) {
        std::rethrow_exception(main_error);
    }
    for (auto& err : errors) {
        if (err) {
            std::rethrow_exception(err);
        }
    }
}

Bytes cfb_process(
    const IBlockCipher& cipher,
    ByteSpan input,
    ByteSpan iv,
    const ModeConfig& cfg,
    bool encrypt) {
    validate_segment_size(cfg.segment_bytes);
    if (iv.size() < kBlockSize) {
        throw std::invalid_argument("CFB IV length must be at least 16 bytes");
    }

    Bytes out(input.size());
    if (input.empty()) {
        return out;
    }

    const std::size_t s = cfg.segment_bytes;
    const std::size_t m = iv.size();
    Bytes reg(iv.begin(), iv.end());

    for (std::size_t offset = 0; offset < input.size(); offset += s) {
        const std::size_t chunk_len = std::min(s, input.size() - offset);
        const Block128 gamma = cipher.encrypt_block(load_block(reg.data()));

        for (std::size_t i = 0; i < chunk_len; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ gamma[i]);
        }

        if (offset + chunk_len < input.size()) {
            if (m > s) {
                std::memmove(reg.data(), reg.data() + s, m - s);
            }
            const std::uint8_t* feedback = encrypt ? (out.data() + offset) : (input.data() + offset);
            std::memcpy(reg.data() + (m - s), feedback, s);
        }
    }

    return out;
}

}  // namespace

Block128 make_gost_ctr_block(ByteSpan iv8) {
    if (iv8.size() != kBlockSize / 2) {
        throw std::invalid_argument("GOST CTR IV must be exactly 8 bytes");
    }
    Block128 ctr{};
    std::memcpy(ctr.data(), iv8.data(), iv8.size());
    return ctr;
}

Block128 add_be128(const Block128& counter, std::uint64_t delta) noexcept {
    std::uint64_t hi = 0;
    std::uint64_t lo = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        hi = (hi << 8u) | counter[i];
        lo = (lo << 8u) | counter[8 + i];
    }

    const std::uint64_t new_lo = lo + delta;
    const std::uint64_t carry = (new_lo < lo) ? 1u : 0u;
    const std::uint64_t new_hi = hi + carry;

    Block128 out{};
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>((new_hi >> (56 - 8 * i)) & 0xffu);
        out[8 + i] = static_cast<std::uint8_t>((new_lo >> (56 - 8 * i)) & 0xffu);
    }
    return out;
}

// ============================================================================
// ECB
// ============================================================================

Bytes ecb_encrypt(const IBlockCipher& cipher, ByteSpan plaintext, const ModeConfig& cfg) {
    const Bytes padded = apply_padding(plaintext, cfg.padding);
    const std::size_t num_blocks = padded.size() / kBlockSize;
    Bytes out(padded.size());

    parallel_for_range(num_blocks, cfg.num_threads, [&](std::size_t b_begin, std::size_t b_end) {
        std::array<Block128, kBatchBlocks> in_buf{};
        std::array<Block128, kBatchBlocks> out_buf{};

        for (std::size_t idx = b_begin; idx < b_end; idx += kBatchBlocks) {
            const std::size_t cnt = std::min(kBatchBlocks, b_end - idx);
            for (std::size_t j = 0; j < cnt; ++j) {
                in_buf[j] = load_block(padded.data() + (idx + j) * kBlockSize);
            }
            cipher.encrypt_blocks(
                std::span<const Block128>{in_buf.data(), cnt},
                std::span<Block128>{out_buf.data(), cnt});
            for (std::size_t j = 0; j < cnt; ++j) {
                store_block(out.data() + (idx + j) * kBlockSize, out_buf[j]);
            }
        }
    });

    return out;
}

Bytes ecb_decrypt(const IBlockCipher& cipher, ByteSpan ciphertext, const ModeConfig& cfg) {
    if (ciphertext.size() % kBlockSize != 0) {
        throw std::invalid_argument("ECB ciphertext length must be a multiple of 16 bytes");
    }
    if (ciphertext.empty()) {
        return remove_padding(ciphertext, cfg.padding);
    }

    const std::size_t num_blocks = ciphertext.size() / kBlockSize;
    Bytes raw(ciphertext.size());

    parallel_for_range(num_blocks, cfg.num_threads, [&](std::size_t b_begin, std::size_t b_end) {
        std::array<Block128, kBatchBlocks> in_buf{};
        std::array<Block128, kBatchBlocks> out_buf{};

        for (std::size_t idx = b_begin; idx < b_end; idx += kBatchBlocks) {
            const std::size_t cnt = std::min(kBatchBlocks, b_end - idx);
            for (std::size_t j = 0; j < cnt; ++j) {
                in_buf[j] = load_block(ciphertext.data() + (idx + j) * kBlockSize);
            }
            cipher.decrypt_blocks(
                std::span<const Block128>{in_buf.data(), cnt},
                std::span<Block128>{out_buf.data(), cnt});
            for (std::size_t j = 0; j < cnt; ++j) {
                store_block(raw.data() + (idx + j) * kBlockSize, out_buf[j]);
            }
        }
    });

    return remove_padding(raw, cfg.padding);
}

// ============================================================================
// CBC
// ============================================================================

Bytes cbc_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    const ModeConfig& cfg) {
    if (iv.empty() || iv.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC IV length must be a non-zero multiple of 16 bytes");
    }

    const Bytes padded = apply_padding(plaintext, cfg.padding);
    const std::size_t num_blocks = padded.size() / kBlockSize;
    const std::size_t reg_blocks = iv.size() / kBlockSize;  // k = m / 16 (1 для NIST, 2 для ГОСТ)
    Bytes out(padded.size());

    for (std::size_t i = 0; i < num_blocks; ++i) {
        const Block128 pt = load_block(padded.data() + i * kBlockSize);
        const Block128 prev = (i < reg_blocks)
            ? load_block(iv.data() + i * kBlockSize)
            : load_block(out.data() + (i - reg_blocks) * kBlockSize);
        const Block128 ct = cipher.encrypt_block(xor_block(pt, prev));
        store_block(out.data() + i * kBlockSize, ct);
    }

    return out;
}

Bytes cbc_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    const ModeConfig& cfg) {
    if (iv.empty() || iv.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC IV length must be a non-zero multiple of 16 bytes");
    }
    if (ciphertext.size() % kBlockSize != 0) {
        throw std::invalid_argument("CBC ciphertext length must be a multiple of 16 bytes");
    }
    if (ciphertext.empty()) {
        return remove_padding(ciphertext, cfg.padding);
    }

    const std::size_t num_blocks = ciphertext.size() / kBlockSize;
    const std::size_t reg_blocks = iv.size() / kBlockSize;
    Bytes raw(ciphertext.size());

    // Расшифрование CBC полностью параллелизуется по блокам
    parallel_for_range(num_blocks, cfg.num_threads, [&](std::size_t b_begin, std::size_t b_end) {
        std::array<Block128, kBatchBlocks> in_buf{};
        std::array<Block128, kBatchBlocks> out_buf{};

        for (std::size_t idx = b_begin; idx < b_end; idx += kBatchBlocks) {
            const std::size_t cnt = std::min(kBatchBlocks, b_end - idx);
            for (std::size_t j = 0; j < cnt; ++j) {
                in_buf[j] = load_block(ciphertext.data() + (idx + j) * kBlockSize);
            }
            cipher.decrypt_blocks(
                std::span<const Block128>{in_buf.data(), cnt},
                std::span<Block128>{out_buf.data(), cnt});

            for (std::size_t j = 0; j < cnt; ++j) {
                const std::size_t block_idx = idx + j;
                const Block128 prev = (block_idx < reg_blocks)
                    ? load_block(iv.data() + block_idx * kBlockSize)
                    : load_block(ciphertext.data() + (block_idx - reg_blocks) * kBlockSize);
                xor_block_inplace(out_buf[j], prev);
                store_block(raw.data() + block_idx * kBlockSize, out_buf[j]);
            }
        }
    });

    return remove_padding(raw, cfg.padding);
}

// ============================================================================
// CFB
// ============================================================================

Bytes cfb_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    const ModeConfig& cfg) {
    return cfb_process(cipher, plaintext, iv, cfg, true);
}

Bytes cfb_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    const ModeConfig& cfg) {
    return cfb_process(cipher, ciphertext, iv, cfg, false);
}

// ============================================================================
// OFB
// ============================================================================

Bytes ofb_crypt(
    const IBlockCipher& cipher,
    ByteSpan input,
    ByteSpan iv,
    const ModeConfig& cfg) {
    validate_segment_size(cfg.segment_bytes);
    if (iv.empty() || iv.size() % kBlockSize != 0) {
        throw std::invalid_argument("OFB IV length must be a non-zero multiple of 16 bytes");
    }

    Bytes out(input.size());
    if (input.empty()) {
        return out;
    }

    const std::size_t s = cfg.segment_bytes;
    const std::size_t m = iv.size();
    Bytes reg(iv.begin(), iv.end());

    for (std::size_t offset = 0; offset < input.size(); offset += s) {
        const std::size_t chunk_len = std::min(s, input.size() - offset);
        const Block128 gamma = cipher.encrypt_block(load_block(reg.data()));

        for (std::size_t i = 0; i < chunk_len; ++i) {
            out[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ gamma[i]);
        }

        if (offset + chunk_len < input.size()) {
            if (m > kBlockSize) {
                std::memmove(reg.data(), reg.data() + kBlockSize, m - kBlockSize);
            }
            store_block(reg.data() + (m - kBlockSize), gamma);
        }
    }

    return out;
}

// ============================================================================
// CTR
// ============================================================================

Bytes ctr_crypt(
    const IBlockCipher& cipher,
    ByteSpan input,
    const Block128& initial_counter,
    const ModeConfig& cfg) {
    validate_segment_size(cfg.segment_bytes);

    Bytes out(input.size());
    if (input.empty()) {
        return out;
    }

    const std::size_t s = cfg.segment_bytes;
    const std::size_t num_chunks = (input.size() + s - 1) / s;

    parallel_for_range(num_chunks, cfg.num_threads, [&](std::size_t c_begin, std::size_t c_end) {
        std::array<Block128, kBatchBlocks> ctr_buf{};
        std::array<Block128, kBatchBlocks> gamma_buf{};

        for (std::size_t idx = c_begin; idx < c_end; idx += kBatchBlocks) {
            const std::size_t cnt = std::min(kBatchBlocks, c_end - idx);
            for (std::size_t j = 0; j < cnt; ++j) {
                ctr_buf[j] = add_be128(initial_counter, static_cast<std::uint64_t>(idx + j));
            }

            cipher.encrypt_blocks(
                std::span<const Block128>{ctr_buf.data(), cnt},
                std::span<Block128>{gamma_buf.data(), cnt});

            for (std::size_t j = 0; j < cnt; ++j) {
                const std::size_t offset = (idx + j) * s;
                const std::size_t chunk_len = std::min(s, input.size() - offset);
                for (std::size_t b = 0; b < chunk_len; ++b) {
                    out[offset + b] = static_cast<std::uint8_t>(input[offset + b] ^ gamma_buf[j][b]);
                }
            }
        }
    });

    return out;
}

}  // namespace crypto_bench::modes
