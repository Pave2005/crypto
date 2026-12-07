#include "crypto_bench/modes/gcm.hpp"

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

// Инкремент младших 32 бит счетчика по модулю 2^32 (NIST SP 800-38D, Section 6.2)
inline Block128 inc32(Block128 ctr) noexcept {
    std::uint32_t c =
        (static_cast<std::uint32_t>(ctr[12]) << 24u) |
        (static_cast<std::uint32_t>(ctr[13]) << 16u) |
        (static_cast<std::uint32_t>(ctr[14]) << 8u)  |
         static_cast<std::uint32_t>(ctr[15]);
    ++c;
    ctr[12] = static_cast<std::uint8_t>((c >> 24u) & 0xffu);
    ctr[13] = static_cast<std::uint8_t>((c >> 16u) & 0xffu);
    ctr[14] = static_cast<std::uint8_t>((c >> 8u)  & 0xffu);
    ctr[15] = static_cast<std::uint8_t>(c & 0xffu);
    return ctr;
}

#if CRYPTO_BENCH_HAS_ARMV8_PMULL

static_assert(std::endian::native == std::endian::little,
              "ARMv8 PMULL GHASH assumes little-endian layout");

struct Poly128 {
    std::uint64_t lo = 0;  // коэффициенты x^0  .. x^63
    std::uint64_t hi = 0;  // коэффициенты x^64 .. x^127
};

inline Poly128 block_to_poly(const std::uint8_t* ptr) noexcept {
    const uint8x16_t reflected = vrbitq_u8(vld1q_u8(ptr));
    const uint64x2_t lanes = vreinterpretq_u64_u8(reflected);
    return {vgetq_lane_u64(lanes, 0), vgetq_lane_u64(lanes, 1)};
}

inline Block128 poly_to_block(Poly128 p) noexcept {
    const uint64x2_t lanes = vcombine_u64(vcreate_u64(p.lo), vcreate_u64(p.hi));
    const uint8x16_t reflected = vrbitq_u8(vreinterpretq_u8_u64(lanes));
    Block128 out{};
    vst1q_u8(out.data(), reflected);
    return out;
}

inline Poly128 pmull64(std::uint64_t a, std::uint64_t b) noexcept {
    const poly128_t prod = vmull_p64(static_cast<poly64_t>(a), static_cast<poly64_t>(b));
    return {static_cast<std::uint64_t>(prod), static_cast<std::uint64_t>(prod >> 64u)};
}

// Умножение и редукция по модулю x^128 + x^7 + x^2 + x + 1 в стандартном домене полиномов
inline Poly128 poly_mul_mod(Poly128 a, Poly128 b) noexcept {
    constexpr std::uint64_t kG = 0x87ULL;  // x^7 + x^2 + x + 1

    const Poly128 lo = pmull64(a.lo, b.lo);
    const Poly128 hi = pmull64(a.hi, b.hi);
    const Poly128 mid_raw = pmull64(a.lo ^ a.hi, b.lo ^ b.hi);

    const std::uint64_t m_lo = mid_raw.lo ^ lo.lo ^ hi.lo;
    const std::uint64_t m_hi = mid_raw.hi ^ lo.hi ^ hi.hi;

    // 256-битное произведение: c0 + c1*x^64 + c2*x^128 + c3*x^192
    const std::uint64_t c0 = lo.lo;
    std::uint64_t c1 = lo.hi ^ m_lo;
    std::uint64_t c2 = hi.lo ^ m_hi;
    const std::uint64_t c3 = hi.hi;

    // Шаг 1: редукция c3 * x^192 === (c3 * g(x)) * x^64 (mod P(x))
    const Poly128 t = pmull64(c3, kG);
    c1 ^= t.lo;
    c2 ^= t.hi;

    // Шаг 2: редукция c2 * x^128 === c2 * g(x) (mod P(x))
    const Poly128 u = pmull64(c2, kG);
    return {c0 ^ u.lo, c1 ^ u.hi};
}

#endif  // CRYPTO_BENCH_HAS_ARMV8_PMULL

// GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
Block128 compute_ghash(const Block128& h, ByteSpan aad, ByteSpan ct) noexcept {
    Block128 len_block{};
    store_be64(len_block.data(), static_cast<std::uint64_t>(aad.size()) * 8ULL);
    store_be64(len_block.data() + 8, static_cast<std::uint64_t>(ct.size()) * 8ULL);

#if CRYPTO_BENCH_HAS_ARMV8_PMULL
    const Poly128 h_poly = block_to_poly(h.data());
    Poly128 acc{};

    auto absorb = [&](ByteSpan data) noexcept {
        std::size_t offset = 0;
        for (; offset + kBlockSize <= data.size(); offset += kBlockSize) {
            const Poly128 blk = block_to_poly(data.data() + offset);
            acc.lo ^= blk.lo;
            acc.hi ^= blk.hi;
            acc = poly_mul_mod(acc, h_poly);
        }
        if (offset < data.size()) {
            Block128 tail{};
            std::memcpy(tail.data(), data.data() + offset, data.size() - offset);
            const Poly128 blk = block_to_poly(tail.data());
            acc.lo ^= blk.lo;
            acc.hi ^= blk.hi;
            acc = poly_mul_mod(acc, h_poly);
        }
    };

    absorb(aad);
    absorb(ct);

    const Poly128 len_poly = block_to_poly(len_block.data());
    acc.lo ^= len_poly.lo;
    acc.hi ^= len_poly.hi;
    acc = poly_mul_mod(acc, h_poly);

    return poly_to_block(acc);
#else
    Block128 acc{};

    auto absorb = [&](ByteSpan data) noexcept {
        std::size_t offset = 0;
        for (; offset + kBlockSize <= data.size(); offset += kBlockSize) {
            Block128 blk{};
            std::memcpy(blk.data(), data.data() + offset, kBlockSize);
            xor_block_inplace(acc, blk);
            acc = gcm_gf128_mul_scalar(acc, h);
        }
        if (offset < data.size()) {
            Block128 tail{};
            std::memcpy(tail.data(), data.data() + offset, data.size() - offset);
            xor_block_inplace(acc, tail);
            acc = gcm_gf128_mul_scalar(acc, h);
        }
    };

    absorb(aad);
    absorb(ct);
    xor_block_inplace(acc, len_block);
    return gcm_gf128_mul_scalar(acc, h);
#endif
}

// Формирование предсчетчика J_0 по NIST SP 800-38D (Section 7.1)
Block128 derive_j0(const Block128& h, ByteSpan iv) {
    if (iv.empty()) {
        throw std::invalid_argument("GCM IV must not be empty");
    }

    if (iv.size() == 12) {
        Block128 j0{};
        std::memcpy(j0.data(), iv.data(), 12);
        j0[15] = 0x01u;
        return j0;
    }

    // GHASH_H(IV || 0^(s+64) || [len(IV)]_64) совпадает с compute_ghash(h, {}, iv)
    return compute_ghash(h, {}, iv);
}

// GCTR_K(ICB, X) с пакетным вызовом cipher.encrypt_blocks для ARM64-конвейеров
Bytes gctr_crypt(const IBlockCipher& cipher, Block128 counter, ByteSpan input) {
    Bytes out(input.size());
    if (input.empty()) {
        return out;
    }

    const std::size_t num_blocks = (input.size() + kBlockSize - 1) / kBlockSize;
    std::array<Block128, kBatchBlocks> ctr_buf{};
    std::array<Block128, kBatchBlocks> gamma_buf{};

    for (std::size_t idx = 0; idx < num_blocks; idx += kBatchBlocks) {
        const std::size_t cnt = std::min(kBatchBlocks, num_blocks - idx);
        for (std::size_t j = 0; j < cnt; ++j) {
            ctr_buf[j] = counter;
            counter = inc32(counter);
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

void validate_tag_len(std::size_t tag_len) {
    if (tag_len < kMinTagLen || tag_len > kBlockSize) {
        throw std::invalid_argument("GCM tag length must be in range [4, 16] bytes");
    }
}

}  // namespace

bool constant_time_equal(ByteSpan a, ByteSpan b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

Block128 gcm_gf128_mul_scalar(const Block128& x, const Block128& y) noexcept {
    const std::uint64_t x_hi = load_be64(x.data());
    const std::uint64_t x_lo = load_be64(x.data() + 8);
    std::uint64_t v_hi = load_be64(y.data());
    std::uint64_t v_lo = load_be64(y.data() + 8);

    std::uint64_t z_hi = 0;
    std::uint64_t z_lo = 0;

    // R = 11100001 || 0^120 (представляет 1 + x + x^2 + x^7 в bit-reflected порядке)
    constexpr std::uint64_t kReductionPolyHi = 0xe100000000000000ULL;

    for (int i = 0; i < 128; ++i) {
        const std::uint64_t bit = (i < 64)
            ? ((x_hi >> (63 - i)) & 1ULL)
            : ((x_lo >> (127 - i)) & 1ULL);
        const std::uint64_t mask = 0ULL - bit;

        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;

        const std::uint64_t lsb = v_lo & 1ULL;
        const std::uint64_t red_mask = 0ULL - lsb;

        v_lo = (v_lo >> 1u) | (v_hi << 63u);
        v_hi = (v_hi >> 1u) ^ (kReductionPolyHi & red_mask);
    }

    Block128 out{};
    store_be64(out.data(), z_hi);
    store_be64(out.data() + 8, z_lo);
    return out;
}

Block128 gcm_gf128_mul(const Block128& x, const Block128& y) noexcept {
#if CRYPTO_BENCH_HAS_ARMV8_PMULL
    return poly_to_block(poly_mul_mod(block_to_poly(x.data()), block_to_poly(y.data())));
#else
    return gcm_gf128_mul_scalar(x, y);
#endif
}

AeadResult gcm_encrypt(
    const IBlockCipher& cipher,
    ByteSpan plaintext,
    ByteSpan iv,
    ByteSpan aad,
    const GcmConfig& cfg) {
    validate_tag_len(cfg.tag_len);

    const Block128 zero{};
    const Block128 h = cipher.encrypt_block(zero);
    const Block128 j0 = derive_j0(h, iv);

    Bytes ciphertext = gctr_crypt(cipher, inc32(j0), plaintext);
    const Block128 s = compute_ghash(h, aad, ciphertext);
    const Block128 full_tag = xor_block(s, cipher.encrypt_block(j0));

    Bytes tag(full_tag.begin(), full_tag.begin() + static_cast<std::ptrdiff_t>(cfg.tag_len));
    return AeadResult{std::move(ciphertext), std::move(tag)};
}

Bytes gcm_decrypt(
    const IBlockCipher& cipher,
    ByteSpan ciphertext,
    ByteSpan iv,
    ByteSpan aad,
    ByteSpan tag) {
    validate_tag_len(tag.size());

    const Block128 zero{};
    const Block128 h = cipher.encrypt_block(zero);
    const Block128 j0 = derive_j0(h, iv);

    const Block128 s = compute_ghash(h, aad, ciphertext);
    const Block128 expected_full = xor_block(s, cipher.encrypt_block(j0));

    const ByteSpan expected_tag{expected_full.data(), tag.size()};
    if (!constant_time_equal(expected_tag, tag)) {
        throw AuthenticationError("GCM authentication tag verification failed");
    }

    return gctr_crypt(cipher, inc32(j0), ciphertext);
}

}  // namespace crypto_bench::modes
