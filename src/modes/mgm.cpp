#include "crypto_bench/modes/mgm.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>

#if CRYPTO_BENCH_HAS_ARMV8_PMULL
#include <arm_neon.h>
#endif

namespace crypto_bench::modes {

namespace {

constexpr std::size_t kMinTagLen = 4;
constexpr std::size_t kBatchBlocks = 256;

inline std::uint64_t load_be64(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint64_t>(p[0]) << 56u) |
           (static_cast<std::uint64_t>(p[1]) << 48u) |
           (static_cast<std::uint64_t>(p[2]) << 40u) |
           (static_cast<std::uint64_t>(p[3]) << 32u) |
           (static_cast<std::uint64_t>(p[4]) << 24u) |
           (static_cast<std::uint64_t>(p[5]) << 16u) |
           (static_cast<std::uint64_t>(p[6]) << 8u)  |
            static_cast<std::uint64_t>(p[7]);
}

inline void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 56u) & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 48u) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 40u) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 32u) & 0xffu);
    p[4] = static_cast<std::uint8_t>((v >> 24u) & 0xffu);
    p[5] = static_cast<std::uint8_t>((v >> 16u) & 0xffu);
    p[6] = static_cast<std::uint8_t>((v >> 8u)  & 0xffu);
    p[7] = static_cast<std::uint8_t>(v & 0xffu);
}

void validate_mgm_inputs(
    ByteSpan nonce,
    ByteSpan aad,
    ByteSpan payload,
    std::size_t tag_len) {
    if (nonce.size() != kBlockSize) {
        throw std::invalid_argument("MGM nonce must be exactly 16 bytes (0^1 || ICN)");
    }
    if ((nonce[0] & 0x80u) != 0) {
        throw std::invalid_argument("MGM nonce must have its most significant bit set to 0");
    }
    if (aad.empty() && payload.empty()) {
        throw std::invalid_argument("MGM requires |AAD| + |Message| > 0 (RFC 9058, Section 4)");
    }
    if (tag_len < kMinTagLen || tag_len > kBlockSize) {
        throw std::invalid_argument("MGM tag length must be in range [4, 16] bytes");
    }
}

#if CRYPTO_BENCH_HAS_ARMV8_PMULL

static_assert(std::endian::native == std::endian::little,
              "ARMv8 PMULL MGM assumes little-endian layout");

struct MgmPoly128 {
    std::uint64_t lo = 0;  // коэффициенты w^0  .. w^63  (байты 8..15, big-endian)
    std::uint64_t hi = 0;  // коэффициенты w^64 .. w^127 (байты 0..7,  big-endian)
};

inline MgmPoly128 block_to_mgm_poly(const std::uint8_t* ptr) noexcept {
    return {load_be64(ptr + 8), load_be64(ptr)};
}

inline Block128 mgm_poly_to_block(MgmPoly128 p) noexcept {
    Block128 out{};
    store_be64(out.data(), p.hi);
    store_be64(out.data() + 8, p.lo);
    return out;
}

inline MgmPoly128 pmull64(std::uint64_t a, std::uint64_t b) noexcept {
    const poly128_t prod = vmull_p64(static_cast<poly64_t>(a), static_cast<poly64_t>(b));
    return {static_cast<std::uint64_t>(prod), static_cast<std::uint64_t>(prod >> 64u)};
}

// Умножение по Карацубе и редукция по модулю w^128 + w^7 + w^2 + w + 1
inline MgmPoly128 mgm_poly_mul_mod(MgmPoly128 a, MgmPoly128 b) noexcept {
    constexpr std::uint64_t kG = 0x87ULL;  // w^7 + w^2 + w + 1

    const MgmPoly128 lo = pmull64(a.lo, b.lo);
    const MgmPoly128 hi = pmull64(a.hi, b.hi);
    const MgmPoly128 mid_raw = pmull64(a.lo ^ a.hi, b.lo ^ b.hi);

    const std::uint64_t m_lo = mid_raw.lo ^ lo.lo ^ hi.lo;
    const std::uint64_t m_hi = mid_raw.hi ^ lo.hi ^ hi.hi;

    const std::uint64_t c0 = lo.lo;
    std::uint64_t c1 = lo.hi ^ m_lo;
    std::uint64_t c2 = hi.lo ^ m_hi;
    const std::uint64_t c3 = hi.hi;

    // Шаг 1: c3 * w^192 === (c3 * g(w)) * w^64 (mod f(w))
    const MgmPoly128 t = pmull64(c3, kG);
    c1 ^= t.lo;
    c2 ^= t.hi;

    // Шаг 2: c2 * w^128 === c2 * g(w) (mod f(w))
    const MgmPoly128 u = pmull64(c2, kG);
    return {c0 ^ u.lo, c1 ^ u.hi};
}

#endif  // CRYPTO_BENCH_HAS_ARMV8_PMULL

// Гаммирование в MGM: Y_1 = E_K(0^1 || ICN), Y_{i+1} = incr_r(Y_i), C_i = P_i ^ E_K(Y_i)
Bytes mgm_ctr_crypt(const IBlockCipher& cipher, ByteSpan nonce, ByteSpan input) {
    Bytes out(input.size());
    if (input.empty()) {
        return out;
    }

    Block128 y0{};
    std::memcpy(y0.data(), nonce.data(), kBlockSize);
    Block128 y_ctr = cipher.encrypt_block(y0);

    const std::size_t num_blocks = (input.size() + kBlockSize - 1) / kBlockSize;
    std::array<Block128, kBatchBlocks> ctr_buf{};
    std::array<Block128, kBatchBlocks> gamma_buf{};

    for (std::size_t idx = 0; idx < num_blocks; idx += kBatchBlocks) {
        const std::size_t cnt = std::min(kBatchBlocks, num_blocks - idx);
        for (std::size_t j = 0; j < cnt; ++j) {
            ctr_buf[j] = y_ctr;
            y_ctr = mgm_incr_r(y_ctr);
        }

        cipher.encrypt_blocks(
            std::span<const Block128>{ctr_buf.data(), cnt},
            std::span<Block128>{gamma_buf.data(), cnt});

        for (std::size_t j = 0; j < cnt; ++j) {
            const std::size_t offset = (idx + j) * kBlockSize;
            const std::size_t chunk_len = std::min(kBlockSize, input.size() - offset);
            for (std::size_t b = 0; b < chunk_len; ++b) {
                out[offset + b] = static_cast<std::uint8_t>(input[offset + b] ^ gamma_buf[j][b]);
            }
        }
    }

    return out;
}

// Вычисление полного 128-битного тега MGM (RFC 9058, Section 4.1)
Block128 compute_mgm_full_tag(
    const IBlockCipher& cipher,
    ByteSpan nonce,
    ByteSpan aad,
    ByteSpan ciphertext) {
    Block128 z0{};
    std::memcpy(z0.data(), nonce.data(), kBlockSize);
    z0[0] |= 0x80u;  // 1^1 || ICN
    Block128 z_ctr = cipher.encrypt_block(z0);

    std::array<Block128, kBatchBlocks> z_buf{};
    std::array<Block128, kBatchBlocks> h_buf{};

#if CRYPTO_BENCH_HAS_ARMV8_PMULL
    MgmPoly128 acc{};
#else
    Block128 acc{};
#endif

    auto absorb = [&](ByteSpan data) {
        if (data.empty()) {
            return;
        }
        const std::size_t num_blocks = (data.size() + kBlockSize - 1) / kBlockSize;
        for (std::size_t idx = 0; idx < num_blocks; idx += kBatchBlocks) {
            const std::size_t cnt = std::min(kBatchBlocks, num_blocks - idx);
            for (std::size_t j = 0; j < cnt; ++j) {
                z_buf[j] = z_ctr;
                z_ctr = mgm_incr_l(z_ctr);
            }

            cipher.encrypt_blocks(
                std::span<const Block128>{z_buf.data(), cnt},
                std::span<Block128>{h_buf.data(), cnt});

            for (std::size_t j = 0; j < cnt; ++j) {
                const std::size_t offset = (idx + j) * kBlockSize;
                const std::size_t chunk_len = std::min(kBlockSize, data.size() - offset);

                Block128 blk{};
                std::memcpy(blk.data(), data.data() + offset, chunk_len);
#if CRYPTO_BENCH_HAS_ARMV8_PMULL
                const MgmPoly128 prod = mgm_poly_mul_mod(
                    block_to_mgm_poly(h_buf[j].data()),
                    block_to_mgm_poly(blk.data()));
                acc.lo ^= prod.lo;
                acc.hi ^= prod.hi;
#else
                xor_block_inplace(acc, mgm_gf128_mul_scalar(h_buf[j], blk));
#endif
            }
        }
    };

    absorb(aad);
    absorb(ciphertext);

    // Финальный блок длин: [|A| в битах]_64 || [|C| в битах]_64
    Block128 len_block{};
    store_be64(len_block.data(), static_cast<std::uint64_t>(aad.size()) * 8ULL);
    store_be64(len_block.data() + 8, static_cast<std::uint64_t>(ciphertext.size()) * 8ULL);

    const Block128 h_len = cipher.encrypt_block(z_ctr);
#if CRYPTO_BENCH_HAS_ARMV8_PMULL
    const MgmPoly128 len_prod = mgm_poly_mul_mod(
        block_to_mgm_poly(h_len.data()),
        block_to_mgm_poly(len_block.data()));
    acc.lo ^= len_prod.lo;
    acc.hi ^= len_prod.hi;
    const Block128 sum = mgm_poly_to_block(acc);
#else
    xor_block_inplace(acc, mgm_gf128_mul_scalar(h_len, len_block));
    const Block128 sum = acc;
#endif

    return cipher.encrypt_block(sum);
}

}  // namespace

Block128 mgm_incr_l(const Block128& block) noexcept {
    Block128 out = block;
    const std::uint64_t left = load_be64(block.data()) + 1ULL;
    store_be64(out.data(), left);
    return out;
}

Block128 mgm_incr_r(const Block128& block) noexcept {
    Block128 out = block;
    const std::uint64_t right = load_be64(block.data() + 8) + 1ULL;
    store_be64(out.data() + 8, right);
    return out;
}

Block128 mgm_gf128_mul_scalar(const Block128& x, const Block128& y) noexcept {
    const std::uint64_t x_hi = load_be64(x.data());
    const std::uint64_t x_lo = load_be64(x.data() + 8);
    std::uint64_t v_hi = load_be64(y.data());
    std::uint64_t v_lo = load_be64(y.data() + 8);

    std::uint64_t z_hi = 0;
    std::uint64_t z_lo = 0;

    constexpr std::uint64_t kReductionPolyLo = 0x87ULL;  // w^7 + w^2 + w + 1

    for (int i = 0; i < 128; ++i) {
        const std::uint64_t bit = (i < 64)
            ? ((x_lo >> i) & 1ULL)
            : ((x_hi >> (i - 64)) & 1ULL);
        const std::uint64_t mask = 0ULL - bit;

        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;

        const std::uint64_t msb = v_hi >> 63u;
        const std::uint64_t red_mask = 0ULL - msb;

        v_hi = (v_hi << 1u) | (v_lo >> 63u);
        v_lo = (v_lo << 1u) ^ (kReductionPolyLo & red_mask);
    }

    Block128 out{};
    store_be64(out.data(), z_hi);
    store_be64(out.data() + 8, z_lo);
    return out;
}

Block128 mgm_gf128_mul(const Block128& x, const Block128& y) noexcept {
#if CRYPTO_BENCH_HAS_ARMV8_PMULL
    return mgm_poly_to_block(mgm_poly_mul_mod(
        block_to_mgm_poly(x.data()),
        block_to_mgm_poly(y.data())));
#else
    return mgm_gf128_mul_scalar(x, y);
#endif
}

AeadResult mgm_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan nonce,
    ByteSpan aad,
    const MgmConfig& cfg) {
    validate_mgm_inputs(nonce, aad, plaintext, cfg.tag_len);

    Bytes ciphertext = mgm_ctr_crypt(cipher, nonce, plaintext);
    const Block128 full_tag = compute_mgm_full_tag(cipher, nonce, aad, ciphertext);
    Bytes tag(full_tag.begin(), full_tag.begin() + static_cast<std::ptrdiff_t>(cfg.tag_len));

    return AeadResult{std::move(ciphertext), std::move(tag)};
}

Bytes mgm_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan nonce,
    ByteSpan aad,
    ByteSpan tag) {
    validate_mgm_inputs(nonce, aad, ciphertext, tag.size());

    const Block128 expected_full = compute_mgm_full_tag(cipher, nonce, aad, ciphertext);
    const ByteSpan expected_tag{expected_full.data(), tag.size()};
    if (!constant_time_equal(expected_tag, tag)) {
        throw AuthenticationError("MGM authentication tag verification failed");
    }

    return mgm_ctr_crypt(cipher, nonce, ciphertext);
}

}  // namespace crypto_bench::modes
