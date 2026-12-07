#include "crypto_bench/kuznyechik/kuznyechik_ct.hpp"

#include <bit>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace crypto_bench::kuznyechik {

namespace {

using MatrixCols = std::array<Block128, kBlockSize>;

constexpr std::uint8_t poly_mod_kuznyechik(std::uint16_t val) noexcept {
    constexpr std::uint16_t kPoly = 0x1c3u;  // x^8 + x^7 + x^6 + x + 1
    for (int bit = 14; bit >= 8; --bit) {
        if ((val & (static_cast<std::uint16_t>(1u) << bit)) != 0) {
            val ^= static_cast<std::uint16_t>(kPoly << (bit - 8));
        }
    }
    return static_cast<std::uint8_t>(val & 0xffu);
}

struct CtTables {
    alignas(64) std::array<std::uint8_t, 256> s_enc{};
    alignas(64) std::array<std::uint8_t, 256> s_dec{};
    alignas(64) MatrixCols l_cols{};                  // l_cols[i]     = L(e_i)
    alignas(64) MatrixCols l_inv_cols{};              // l_inv_cols[i] = L^-1(e_i)
    alignas(16) std::array<std::uint8_t, 16> red_lo{}; // (v * x^8)  mod P(x), v in 0..15
    alignas(16) std::array<std::uint8_t, 16> red_hi{}; // (v * x^12) mod P(x), v in 0..15
    alignas(64) std::array<Block128, 32> constants{};  // C_i = L(Vec_128(i)), i = 1..32
};

const CtTables& get_ct_tables() noexcept {
    static const CtTables kTables = [] {
        CtTables t{};
        t.s_enc = kPi;
        t.s_dec = kInvPi;

        for (std::size_t i = 0; i < kBlockSize; ++i) {
            Block128 basis{};
            basis[i] = 0x01u;

            Block128 col_l = basis;
            apply_l(col_l);
            t.l_cols[i] = col_l;

            Block128 col_linv = basis;
            apply_l_inv(col_linv);
            t.l_inv_cols[i] = col_linv;
        }

        for (std::uint16_t v = 0; v < 16; ++v) {
            t.red_lo[v] = poly_mod_kuznyechik(static_cast<std::uint16_t>(v << 8u));
            t.red_hi[v] = poly_mod_kuznyechik(static_cast<std::uint16_t>(v << 12u));
        }

        for (std::size_t i = 0; i < 32; ++i) {
            Block128 c{};
            c[kBlockSize - 1] = static_cast<std::uint8_t>(i + 1);
            apply_l(c);
            t.constants[i] = c;
        }

        return t;
    }();
    return kTables;
}

#if CRYPTO_BENCH_HAS_NEON_CT

static_assert(std::endian::native == std::endian::little,
              "ARM64 NEON constant-time path assumes little-endian layout");

inline uint8x16x4_t load_64b_table(const std::uint8_t* ptr) noexcept {
    uint8x16x4_t t;
    t.val[0] = vld1q_u8(ptr + 0);
    t.val[1] = vld1q_u8(ptr + 16);
    t.val[2] = vld1q_u8(ptr + 32);
    t.val[3] = vld1q_u8(ptr + 48);
    return t;
}

// Регистровый S-блок на 4 четверках vqtbl4q_u8: ровно один из 4 диапазонов дает байт,
// остальные три возвращают 0x00, после чего результаты объединяются через XOR.
inline uint8x16_t apply_s_neon(
    uint8x16_t x,
    const std::array<std::uint8_t, 256>& sbox) noexcept {
    const uint8x16x4_t q0 = load_64b_table(sbox.data() + 0);
    const uint8x16x4_t q1 = load_64b_table(sbox.data() + 64);
    const uint8x16x4_t q2 = load_64b_table(sbox.data() + 128);
    const uint8x16x4_t q3 = load_64b_table(sbox.data() + 192);

    const uint8x16_t r0 = vqtbl4q_u8(q0, x);
    const uint8x16_t r1 = vqtbl4q_u8(q1, vsubq_u8(x, vdupq_n_u8(64)));
    const uint8x16_t r2 = vqtbl4q_u8(q2, vsubq_u8(x, vdupq_n_u8(128)));
    const uint8x16_t r3 = vqtbl4q_u8(q3, vsubq_u8(x, vdupq_n_u8(192)));

    return veorq_u8(veorq_u8(r0, r1), veorq_u8(r2, r3));
}

inline void apply_s_neon_x2(
    uint8x16_t& x0,
    uint8x16_t& x1,
    const std::array<std::uint8_t, 256>& sbox) noexcept {
    const uint8x16x4_t q0 = load_64b_table(sbox.data() + 0);
    const uint8x16x4_t q1 = load_64b_table(sbox.data() + 64);
    const uint8x16x4_t q2 = load_64b_table(sbox.data() + 128);
    const uint8x16x4_t q3 = load_64b_table(sbox.data() + 192);

    const uint8x16_t c64 = vdupq_n_u8(64);
    const uint8x16_t c128 = vdupq_n_u8(128);
    const uint8x16_t c192 = vdupq_n_u8(192);

    const uint8x16_t a0 = vqtbl4q_u8(q0, x0);
    const uint8x16_t b0 = vqtbl4q_u8(q0, x1);

    const uint8x16_t a1 = vqtbl4q_u8(q1, vsubq_u8(x0, c64));
    const uint8x16_t b1 = vqtbl4q_u8(q1, vsubq_u8(x1, c64));

    const uint8x16_t a2 = vqtbl4q_u8(q2, vsubq_u8(x0, c128));
    const uint8x16_t b2 = vqtbl4q_u8(q2, vsubq_u8(x1, c128));

    const uint8x16_t a3 = vqtbl4q_u8(q3, vsubq_u8(x0, c192));
    const uint8x16_t b3 = vqtbl4q_u8(q3, vsubq_u8(x1, c192));

    x0 = veorq_u8(veorq_u8(a0, a1), veorq_u8(a2, a3));
    x1 = veorq_u8(veorq_u8(b0, b1), veorq_u8(b2, b3));
}

inline uint8x16_t reduce_poly16_neon(
    uint16x8_t acc_lo,
    uint16x8_t acc_hi,
    uint8x16_t red_lo,
    uint8x16_t red_hi) noexcept {
    const uint8x16_t acc_lo_u8 = vreinterpretq_u8_u16(acc_lo);
    const uint8x16_t acc_hi_u8 = vreinterpretq_u8_u16(acc_hi);

    // В little-endian четные байты — младшие (биты 0..7), нечетные — старшие (биты 8..14)
    const uint8x16_t lo = vuzp1q_u8(acc_lo_u8, acc_hi_u8);
    const uint8x16_t hi = vuzp2q_u8(acc_lo_u8, acc_hi_u8);

    const uint8x16_t r_lo = vqtbl1q_u8(red_lo, vandq_u8(hi, vdupq_n_u8(0x0fu)));
    const uint8x16_t r_hi = vqtbl1q_u8(red_hi, vshrq_n_u8(hi, 4));
    return veorq_u8(lo, veorq_u8(r_lo, r_hi));
}

template <std::size_t... Is>
inline uint8x16_t apply_matrix_neon_impl(
    uint8x16_t state,
    const MatrixCols& cols,
    uint8x16_t red_lo,
    uint8x16_t red_hi,
    std::index_sequence<Is...>) noexcept {
    uint16x8_t acc_lo = vdupq_n_u16(0);
    uint16x8_t acc_hi = vdupq_n_u16(0);

    auto step = [&](auto idx_ic) {
        constexpr int lane = static_cast<int>(decltype(idx_ic)::value);
        const poly8x16_t col = vreinterpretq_p8_u8(vld1q_u8(cols[lane].data()));
        const poly8x16_t x_dup = vreinterpretq_p8_u8(vdupq_laneq_u8(state, lane));
        acc_lo = veorq_u16(
            acc_lo, vreinterpretq_u16_p16(vmull_p8(vget_low_p8(col), vget_low_p8(x_dup))));
        acc_hi = veorq_u16(
            acc_hi, vreinterpretq_u16_p16(vmull_high_p8(col, x_dup)));
    };
    (step(std::integral_constant<std::size_t, Is>{}), ...);

    return reduce_poly16_neon(acc_lo, acc_hi, red_lo, red_hi);
}

inline uint8x16_t apply_matrix_neon(
    uint8x16_t state,
    const MatrixCols& cols,
    const CtTables& tables) noexcept {
    return apply_matrix_neon_impl(
        state,
        cols,
        vld1q_u8(tables.red_lo.data()),
        vld1q_u8(tables.red_hi.data()),
        std::make_index_sequence<kBlockSize>{});
}

template <std::size_t... Is>
inline void apply_matrix_neon_x2_impl(
    uint8x16_t& s0,
    uint8x16_t& s1,
    const MatrixCols& cols,
    uint8x16_t red_lo,
    uint8x16_t red_hi,
    std::index_sequence<Is...>) noexcept {
    uint16x8_t acc0_lo = vdupq_n_u16(0);
    uint16x8_t acc0_hi = vdupq_n_u16(0);
    uint16x8_t acc1_lo = vdupq_n_u16(0);
    uint16x8_t acc1_hi = vdupq_n_u16(0);

    auto step = [&](auto idx_ic) {
        constexpr int lane = static_cast<int>(decltype(idx_ic)::value);
        const poly8x16_t col = vreinterpretq_p8_u8(vld1q_u8(cols[lane].data()));
        const poly8x8_t col_lo = vget_low_p8(col);

        const poly8x16_t x0 = vreinterpretq_p8_u8(vdupq_laneq_u8(s0, lane));
        const poly8x16_t x1 = vreinterpretq_p8_u8(vdupq_laneq_u8(s1, lane));

        acc0_lo = veorq_u16(acc0_lo, vreinterpretq_u16_p16(vmull_p8(col_lo, vget_low_p8(x0))));
        acc0_hi = veorq_u16(acc0_hi, vreinterpretq_u16_p16(vmull_high_p8(col, x0)));

        acc1_lo = veorq_u16(acc1_lo, vreinterpretq_u16_p16(vmull_p8(col_lo, vget_low_p8(x1))));
        acc1_hi = veorq_u16(acc1_hi, vreinterpretq_u16_p16(vmull_high_p8(col, x1)));
    };
    (step(std::integral_constant<std::size_t, Is>{}), ...);

    s0 = reduce_poly16_neon(acc0_lo, acc0_hi, red_lo, red_hi);
    s1 = reduce_poly16_neon(acc1_lo, acc1_hi, red_lo, red_hi);
}

inline void apply_matrix_neon_x2(
    uint8x16_t& s0,
    uint8x16_t& s1,
    const MatrixCols& cols,
    const CtTables& tables) noexcept {
    apply_matrix_neon_x2_impl(
        s0,
        s1,
        cols,
        vld1q_u8(tables.red_lo.data()),
        vld1q_u8(tables.red_hi.data()),
        std::make_index_sequence<kBlockSize>{});
}

#else

// Портативный constant-time fallback (без ветвлений и секретно-зависимых индексов)
inline std::uint8_t ct_eq_mask(std::uint8_t a, std::uint8_t b) noexcept {
    const std::uint16_t diff = static_cast<std::uint16_t>(a ^ b);
    return static_cast<std::uint8_t>(-static_cast<std::int16_t>((diff - 1u) >> 15u));
}

inline std::uint8_t ct_sbox_byte(
    std::uint8_t x,
    const std::array<std::uint8_t, 256>& table) noexcept {
    std::uint8_t out = 0;
    for (std::size_t i = 0; i < 256; ++i) {
        out |= static_cast<std::uint8_t>(table[i] & ct_eq_mask(x, static_cast<std::uint8_t>(i)));
    }
    return out;
}

inline void apply_s_ct_scalar(
    Block128& state,
    const std::array<std::uint8_t, 256>& table) noexcept {
    for (auto& b : state) {
        b = ct_sbox_byte(b, table);
    }
}

inline std::uint8_t ct_gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t acc = 0;
    for (int bit = 0; bit < 8; ++bit) {
        const std::uint8_t bit_mask = static_cast<std::uint8_t>(-(b & 1u));
        acc ^= static_cast<std::uint8_t>(a & bit_mask);
        const std::uint8_t msb_mask = static_cast<std::uint8_t>(-(a >> 7u));
        a = static_cast<std::uint8_t>((a << 1u) ^ (kFieldPoly & msb_mask));
        b >>= 1u;
    }
    return acc;
}

inline Block128 apply_matrix_ct_scalar(const Block128& state, const MatrixCols& cols) noexcept {
    Block128 out{};
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        const std::uint8_t xi = state[i];
        for (std::size_t j = 0; j < kBlockSize; ++j) {
            out[j] ^= ct_gf_mul(xi, cols[i][j]);
        }
    }
    return out;
}

#endif  // CRYPTO_BENCH_HAS_NEON_CT

}  // namespace

KuznyechikCt::KuznyechikCt() {
    static_cast<void>(get_ct_tables());
}

KuznyechikCt::KuznyechikCt(ByteSpan key) : KuznyechikCt() {
    set_key(key);
}

std::string_view KuznyechikCt::name() const noexcept {
    return "Kuznyechik-CT";
}

std::size_t KuznyechikCt::key_size() const noexcept {
    return kKeySize;
}

std::size_t KuznyechikCt::num_rounds() const noexcept {
    return kNumRounds;
}

void KuznyechikCt::set_key(ByteSpan key) {
    if (key.size() != kKeySize) {
        throw std::invalid_argument("Invalid Kuznyechik key length (expected 32 bytes)");
    }

    const auto& tables = get_ct_tables();

#if CRYPTO_BENCH_HAS_NEON_CT
    rk_[0] = vld1q_u8(key.data());
    rk_[1] = vld1q_u8(key.data() + kBlockSize);

    uint8x16_t a1 = rk_[0];
    uint8x16_t a0 = rk_[1];

    for (std::size_t pair_idx = 0; pair_idx < 4; ++pair_idx) {
        for (std::size_t iter = 0; iter < 8; ++iter) {
            const uint8x16_t c = vld1q_u8(tables.constants[pair_idx * 8 + iter].data());
            uint8x16_t tmp = veorq_u8(a1, c);
            tmp = apply_s_neon(tmp, tables.s_enc);
            tmp = apply_matrix_neon(tmp, tables.l_cols, tables);
            tmp = veorq_u8(tmp, a0);
            a0 = a1;
            a1 = tmp;
        }
        rk_[2 * pair_idx + 2] = a1;
        rk_[2 * pair_idx + 3] = a0;
    }
#else
    std::memcpy(rk_[0].data(), key.data(), kBlockSize);
    std::memcpy(rk_[1].data(), key.data() + kBlockSize, kBlockSize);

    Block128 a1 = rk_[0];
    Block128 a0 = rk_[1];

    for (std::size_t pair_idx = 0; pair_idx < 4; ++pair_idx) {
        for (std::size_t iter = 0; iter < 8; ++iter) {
            Block128 tmp = xor_block(a1, tables.constants[pair_idx * 8 + iter]);
            apply_s_ct_scalar(tmp, tables.s_enc);
            tmp = apply_matrix_ct_scalar(tmp, tables.l_cols);
            xor_block_inplace(tmp, a0);
            a0 = a1;
            a1 = tmp;
        }
        rk_[2 * pair_idx + 2] = a1;
        rk_[2 * pair_idx + 3] = a0;
    }
#endif

    key_initialized_ = true;
}

Block128 KuznyechikCt::encrypt_block(const Block128& plaintext) const {
    return encrypt_rounds(plaintext, kNumRounds, false);
}

Block128 KuznyechikCt::decrypt_block(const Block128& ciphertext) const {
    return decrypt_rounds(ciphertext, kNumRounds, false);
}

Block128 KuznyechikCt::encrypt_rounds(
    const Block128& plaintext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    const auto& tables = get_ct_tables();

#if CRYPTO_BENCH_HAS_NEON_CT
    uint8x16_t s = vld1q_u8(plaintext.data());
    for (std::size_t r = 0; r + 1 < rounds; ++r) {
        s = apply_s_neon(veorq_u8(s, rk_[r]), tables.s_enc);
        s = apply_matrix_neon(s, tables.l_cols, tables);
    }

    s = apply_s_neon(veorq_u8(s, rk_[rounds - 1]), tables.s_enc);
    if (!omit_final_linear) {
        s = apply_matrix_neon(s, tables.l_cols, tables);
    }
    s = veorq_u8(s, rk_[rounds]);

    Block128 out{};
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = plaintext;
    for (std::size_t r = 0; r + 1 < rounds; ++r) {
        xor_block_inplace(s, rk_[r]);
        apply_s_ct_scalar(s, tables.s_enc);
        s = apply_matrix_ct_scalar(s, tables.l_cols);
    }

    xor_block_inplace(s, rk_[rounds - 1]);
    apply_s_ct_scalar(s, tables.s_enc);
    if (!omit_final_linear) {
        s = apply_matrix_ct_scalar(s, tables.l_cols);
    }
    xor_block_inplace(s, rk_[rounds]);
    return s;
#endif
}

Block128 KuznyechikCt::decrypt_rounds(
    const Block128& ciphertext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    const auto& tables = get_ct_tables();

#if CRYPTO_BENCH_HAS_NEON_CT
    uint8x16_t s = veorq_u8(vld1q_u8(ciphertext.data()), rk_[rounds]);
    if (!omit_final_linear) {
        s = apply_matrix_neon(s, tables.l_inv_cols, tables);
    }
    s = apply_s_neon(s, tables.s_dec);
    s = veorq_u8(s, rk_[rounds - 1]);

    for (std::size_t r = rounds - 1; r >= 1; --r) {
        s = apply_matrix_neon(s, tables.l_inv_cols, tables);
        s = apply_s_neon(s, tables.s_dec);
        s = veorq_u8(s, rk_[r - 1]);
    }

    Block128 out{};
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = xor_block(ciphertext, rk_[rounds]);
    if (!omit_final_linear) {
        s = apply_matrix_ct_scalar(s, tables.l_inv_cols);
    }
    apply_s_ct_scalar(s, tables.s_dec);
    xor_block_inplace(s, rk_[rounds - 1]);

    for (std::size_t r = rounds - 1; r >= 1; --r) {
        s = apply_matrix_ct_scalar(s, tables.l_inv_cols);
        apply_s_ct_scalar(s, tables.s_dec);
        xor_block_inplace(s, rk_[r - 1]);
    }
    return s;
#endif
}

void KuznyechikCt::encrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

#if CRYPTO_BENCH_HAS_NEON_CT
    const auto& tables = get_ct_tables();
    std::size_t i = 0;

    for (; i + 2 <= in.size(); i += 2) {
        uint8x16_t s0 = vld1q_u8(in[i + 0].data());
        uint8x16_t s1 = vld1q_u8(in[i + 1].data());

        for (std::size_t r = 0; r < kNumRounds; ++r) {
            const uint8x16_t rk = rk_[r];
            s0 = veorq_u8(s0, rk);
            s1 = veorq_u8(s1, rk);
            apply_s_neon_x2(s0, s1, tables.s_enc);
            apply_matrix_neon_x2(s0, s1, tables.l_cols, tables);
        }

        const uint8x16_t rk_last = rk_[kNumRounds];
        vst1q_u8(out[i + 0].data(), veorq_u8(s0, rk_last));
        vst1q_u8(out[i + 1].data(), veorq_u8(s1, rk_last));
    }

    for (; i < in.size(); ++i) {
        out[i] = encrypt_block(in[i]);
    }
#else
    for (std::size_t i = 0; i < in.size(); ++i) {
        out[i] = encrypt_block(in[i]);
    }
#endif
}

void KuznyechikCt::decrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

#if CRYPTO_BENCH_HAS_NEON_CT
    const auto& tables = get_ct_tables();
    std::size_t i = 0;

    for (; i + 2 <= in.size(); i += 2) {
        const uint8x16_t rk_last = rk_[kNumRounds];
        uint8x16_t s0 = veorq_u8(vld1q_u8(in[i + 0].data()), rk_last);
        uint8x16_t s1 = veorq_u8(vld1q_u8(in[i + 1].data()), rk_last);

        for (std::size_t r = kNumRounds; r >= 1; --r) {
            apply_matrix_neon_x2(s0, s1, tables.l_inv_cols, tables);
            apply_s_neon_x2(s0, s1, tables.s_dec);
            const uint8x16_t rk = rk_[r - 1];
            s0 = veorq_u8(s0, rk);
            s1 = veorq_u8(s1, rk);
        }

        vst1q_u8(out[i + 0].data(), s0);
        vst1q_u8(out[i + 1].data(), s1);
    }

    for (; i < in.size(); ++i) {
        out[i] = decrypt_block(in[i]);
    }
#else
    for (std::size_t i = 0; i < in.size(); ++i) {
        out[i] = decrypt_block(in[i]);
    }
#endif
}

}  // namespace crypto_bench::kuznyechik
