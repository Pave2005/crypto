#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"

#include <bit>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace crypto_bench::kuznyechik {

namespace {

static_assert(sizeof(Block128) == kBlockSize, "Block128 must be tightly packed (16 bytes)");

using Table64K = std::array<std::array<Block128, 256>, kBlockSize>;

struct PrecomputedTables {
    alignas(64) Table64K enc{};                       // enc[i][x] = L(e_i * pi(x))
    alignas(64) Table64K dec{};                       // dec[i][x] = L^-1(e_i * pi^-1(x))
    alignas(64) std::array<Block128, 32> constants{}; // C_i = L(Vec_128(i)), i = 1..32
};

const PrecomputedTables& get_tables() noexcept {
    static const PrecomputedTables kTables = [] {
        PrecomputedTables t{};

        for (std::size_t pos = 0; pos < kBlockSize; ++pos) {
            for (std::size_t val = 0; val < 256; ++val) {
                Block128 enc_b{};
                enc_b[pos] = kPi[val];
                apply_l(enc_b);
                t.enc[pos][val] = enc_b;

                Block128 dec_b{};
                dec_b[pos] = kInvPi[val];
                apply_l_inv(dec_b);
                t.dec[pos][val] = dec_b;
            }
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

#if CRYPTO_BENCH_HAS_NEON

static_assert(std::endian::native == std::endian::little,
              "NEON path assumes little-endian ARM64");

inline uint8x16_t apply_table_neon(uint8x16_t state, const Table64K& t) noexcept {
    const uint64x2_t lanes = vreinterpretq_u64_u8(state);
    const std::uint64_t lo = vgetq_lane_u64(lanes, 0);
    const std::uint64_t hi = vgetq_lane_u64(lanes, 1);

    // 4-путевое дерево XOR для параллельного исполнения в NEON-конвейерах Apple Silicon
    const uint8x16_t a0 = veorq_u8(
        veorq_u8(vld1q_u8(t[0][(lo >> 0u) & 0xffu].data()),
                 vld1q_u8(t[1][(lo >> 8u) & 0xffu].data())),
        veorq_u8(vld1q_u8(t[2][(lo >> 16u) & 0xffu].data()),
                 vld1q_u8(t[3][(lo >> 24u) & 0xffu].data())));

    const uint8x16_t a1 = veorq_u8(
        veorq_u8(vld1q_u8(t[4][(lo >> 32u) & 0xffu].data()),
                 vld1q_u8(t[5][(lo >> 40u) & 0xffu].data())),
        veorq_u8(vld1q_u8(t[6][(lo >> 48u) & 0xffu].data()),
                 vld1q_u8(t[7][(lo >> 56u) & 0xffu].data())));

    const uint8x16_t a2 = veorq_u8(
        veorq_u8(vld1q_u8(t[8][(hi >> 0u) & 0xffu].data()),
                 vld1q_u8(t[9][(hi >> 8u) & 0xffu].data())),
        veorq_u8(vld1q_u8(t[10][(hi >> 16u) & 0xffu].data()),
                 vld1q_u8(t[11][(hi >> 24u) & 0xffu].data())));

    const uint8x16_t a3 = veorq_u8(
        veorq_u8(vld1q_u8(t[12][(hi >> 32u) & 0xffu].data()),
                 vld1q_u8(t[13][(hi >> 40u) & 0xffu].data())),
        veorq_u8(vld1q_u8(t[14][(hi >> 48u) & 0xffu].data()),
                 vld1q_u8(t[15][(hi >> 56u) & 0xffu].data())));

    return veorq_u8(veorq_u8(a0, a1), veorq_u8(a2, a3));
}

// L^-1(x) через таблицу dec и компенсацию S-блока: dec[i][pi(x_i)] = L^-1(e_i * x_i)
inline uint8x16_t apply_l_inv_neon(uint8x16_t state, const Table64K& dec) noexcept {
    const uint64x2_t lanes = vreinterpretq_u64_u8(state);
    const std::uint64_t lo = vgetq_lane_u64(lanes, 0);
    const std::uint64_t hi = vgetq_lane_u64(lanes, 1);

    const uint8x16_t a0 = veorq_u8(
        veorq_u8(vld1q_u8(dec[0][kPi[(lo >> 0u) & 0xffu]].data()),
                 vld1q_u8(dec[1][kPi[(lo >> 8u) & 0xffu]].data())),
        veorq_u8(vld1q_u8(dec[2][kPi[(lo >> 16u) & 0xffu]].data()),
                 vld1q_u8(dec[3][kPi[(lo >> 24u) & 0xffu]].data())));

    const uint8x16_t a1 = veorq_u8(
        veorq_u8(vld1q_u8(dec[4][kPi[(lo >> 32u) & 0xffu]].data()),
                 vld1q_u8(dec[5][kPi[(lo >> 40u) & 0xffu]].data())),
        veorq_u8(vld1q_u8(dec[6][kPi[(lo >> 48u) & 0xffu]].data()),
                 vld1q_u8(dec[7][kPi[(lo >> 56u) & 0xffu]].data())));

    const uint8x16_t a2 = veorq_u8(
        veorq_u8(vld1q_u8(dec[8][kPi[(hi >> 0u) & 0xffu]].data()),
                 vld1q_u8(dec[9][kPi[(hi >> 8u) & 0xffu]].data())),
        veorq_u8(vld1q_u8(dec[10][kPi[(hi >> 16u) & 0xffu]].data()),
                 vld1q_u8(dec[11][kPi[(hi >> 24u) & 0xffu]].data())));

    const uint8x16_t a3 = veorq_u8(
        veorq_u8(vld1q_u8(dec[12][kPi[(hi >> 32u) & 0xffu]].data()),
                 vld1q_u8(dec[13][kPi[(hi >> 40u) & 0xffu]].data())),
        veorq_u8(vld1q_u8(dec[14][kPi[(hi >> 48u) & 0xffu]].data()),
                 vld1q_u8(dec[15][kPi[(hi >> 56u) & 0xffu]].data())));

    return veorq_u8(veorq_u8(a0, a1), veorq_u8(a2, a3));
}

#else

inline Block128 apply_table_scalar(const Block128& state, const Table64K& t) noexcept {
    std::uint64_t acc0 = 0;
    std::uint64_t acc1 = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        std::uint64_t w0 = 0;
        std::uint64_t w1 = 0;
        std::memcpy(&w0, t[i][state[i]].data(), 8);
        std::memcpy(&w1, t[i][state[i]].data() + 8, 8);
        acc0 ^= w0;
        acc1 ^= w1;
    }
    Block128 out{};
    std::memcpy(out.data(), &acc0, 8);
    std::memcpy(out.data() + 8, &acc1, 8);
    return out;
}

inline Block128 apply_l_inv_scalar(const Block128& state, const Table64K& dec) noexcept {
    std::uint64_t acc0 = 0;
    std::uint64_t acc1 = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        const std::uint8_t idx = kPi[state[i]];
        std::uint64_t w0 = 0;
        std::uint64_t w1 = 0;
        std::memcpy(&w0, dec[i][idx].data(), 8);
        std::memcpy(&w1, dec[i][idx].data() + 8, 8);
        acc0 ^= w0;
        acc1 ^= w1;
    }
    Block128 out{};
    std::memcpy(out.data(), &acc0, 8);
    std::memcpy(out.data() + 8, &acc1, 8);
    return out;
}

#endif  // CRYPTO_BENCH_HAS_NEON

}  // namespace

KuznyechikLsx::KuznyechikLsx() {
    // Гарантируем прогрев таблиц при создании объекта (вне замеров set_key/encrypt)
    static_cast<void>(get_tables());
}

KuznyechikLsx::KuznyechikLsx(ByteSpan key) : KuznyechikLsx() {
    set_key(key);
}

std::string_view KuznyechikLsx::name() const noexcept {
    return "Kuznyechik-LSX";
}

std::size_t KuznyechikLsx::key_size() const noexcept {
    return kKeySize;
}

std::size_t KuznyechikLsx::num_rounds() const noexcept {
    return kNumRounds;
}

void KuznyechikLsx::set_key(ByteSpan key) {
    if (key.size() != kKeySize) {
        throw std::invalid_argument("Invalid Kuznyechik key length (expected 32 bytes)");
    }

    const auto& tables = get_tables();

#if CRYPTO_BENCH_HAS_NEON
    enc_rk_[0] = vld1q_u8(key.data());
    enc_rk_[1] = vld1q_u8(key.data() + kBlockSize);

    uint8x16_t a1 = enc_rk_[0];
    uint8x16_t a0 = enc_rk_[1];

    for (std::size_t pair_idx = 0; pair_idx < 4; ++pair_idx) {
        for (std::size_t iter = 0; iter < 8; ++iter) {
            const uint8x16_t c = vld1q_u8(tables.constants[pair_idx * 8 + iter].data());
            const uint8x16_t tmp = veorq_u8(apply_table_neon(veorq_u8(a1, c), tables.enc), a0);
            a0 = a1;
            a1 = tmp;
        }
        enc_rk_[2 * pair_idx + 2] = a1;
        enc_rk_[2 * pair_idx + 3] = a0;
    }

    // Промежуточные ключи расшифрования: dec_rk_[r] = L^-1(enc_rk_[r])
    dec_rk_[0] = enc_rk_[0];
    dec_rk_[kNumRounds] = enc_rk_[kNumRounds];
    for (std::size_t r = 1; r < kNumRounds; ++r) {
        dec_rk_[r] = apply_l_inv_neon(enc_rk_[r], tables.dec);
    }
#else
    std::memcpy(enc_rk_[0].data(), key.data(), kBlockSize);
    std::memcpy(enc_rk_[1].data(), key.data() + kBlockSize, kBlockSize);

    Block128 a1 = enc_rk_[0];
    Block128 a0 = enc_rk_[1];

    for (std::size_t pair_idx = 0; pair_idx < 4; ++pair_idx) {
        for (std::size_t iter = 0; iter < 8; ++iter) {
            Block128 tmp = apply_table_scalar(xor_block(a1, tables.constants[pair_idx * 8 + iter]),
                                              tables.enc);
            xor_block_inplace(tmp, a0);
            a0 = a1;
            a1 = tmp;
        }
        enc_rk_[2 * pair_idx + 2] = a1;
        enc_rk_[2 * pair_idx + 3] = a0;
    }

    dec_rk_[0] = enc_rk_[0];
    dec_rk_[kNumRounds] = enc_rk_[kNumRounds];
    for (std::size_t r = 1; r < kNumRounds; ++r) {
        dec_rk_[r] = apply_l_inv_scalar(enc_rk_[r], tables.dec);
    }
#endif

    key_initialized_ = true;
}

Block128 KuznyechikLsx::encrypt_block(const Block128& plaintext) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }

    const auto& tables = get_tables();

#if CRYPTO_BENCH_HAS_NEON
    uint8x16_t s = vld1q_u8(plaintext.data());
    for (std::size_t r = 0; r < kNumRounds; ++r) {
        s = apply_table_neon(veorq_u8(s, enc_rk_[r]), tables.enc);
    }
    s = veorq_u8(s, enc_rk_[kNumRounds]);

    Block128 out{};
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = plaintext;
    for (std::size_t r = 0; r < kNumRounds; ++r) {
        s = apply_table_scalar(xor_block(s, enc_rk_[r]), tables.enc);
    }
    xor_block_inplace(s, enc_rk_[kNumRounds]);
    return s;
#endif
}

Block128 KuznyechikLsx::decrypt_block(const Block128& ciphertext) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }

    const auto& tables = get_tables();

#if CRYPTO_BENCH_HAS_NEON
    uint8x16_t s = apply_l_inv_neon(veorq_u8(vld1q_u8(ciphertext.data()), enc_rk_[kNumRounds]),
                                    tables.dec);
    for (std::size_t r = kNumRounds - 1; r >= 1; --r) {
        s = veorq_u8(apply_table_neon(s, tables.dec), dec_rk_[r]);
    }

    Block128 out{};
    vst1q_u8(out.data(), s);
    apply_s_inv(out);
    s = veorq_u8(vld1q_u8(out.data()), enc_rk_[0]);
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = apply_l_inv_scalar(xor_block(ciphertext, enc_rk_[kNumRounds]), tables.dec);
    for (std::size_t r = kNumRounds - 1; r >= 1; --r) {
        s = xor_block(apply_table_scalar(s, tables.dec), dec_rk_[r]);
    }
    apply_s_inv(s);
    xor_block_inplace(s, enc_rk_[0]);
    return s;
#endif
}

Block128 KuznyechikLsx::encrypt_rounds(
    const Block128& plaintext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    const auto& tables = get_tables();
    const std::size_t full_ls_rounds = omit_final_linear ? (rounds - 1) : rounds;

#if CRYPTO_BENCH_HAS_NEON
    uint8x16_t s = vld1q_u8(plaintext.data());
    for (std::size_t r = 0; r < full_ls_rounds; ++r) {
        s = apply_table_neon(veorq_u8(s, enc_rk_[r]), tables.enc);
    }

    Block128 out{};
    if (omit_final_linear) {
        s = veorq_u8(s, enc_rk_[rounds - 1]);
        vst1q_u8(out.data(), s);
        apply_s(out);
        s = veorq_u8(vld1q_u8(out.data()), enc_rk_[rounds]);
    } else {
        s = veorq_u8(s, enc_rk_[rounds]);
    }
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = plaintext;
    for (std::size_t r = 0; r < full_ls_rounds; ++r) {
        s = apply_table_scalar(xor_block(s, enc_rk_[r]), tables.enc);
    }
    if (omit_final_linear) {
        xor_block_inplace(s, enc_rk_[rounds - 1]);
        apply_s(s);
    }
    xor_block_inplace(s, enc_rk_[rounds]);
    return s;
#endif
}

Block128 KuznyechikLsx::decrypt_rounds(
    const Block128& ciphertext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    const auto& tables = get_tables();

#if CRYPTO_BENCH_HAS_NEON
    uint8x16_t s = veorq_u8(vld1q_u8(ciphertext.data()), enc_rk_[rounds]);
    if (!omit_final_linear) {
        s = apply_l_inv_neon(s, tables.dec);
    }
    for (std::size_t r = rounds - 1; r >= 1; --r) {
        s = veorq_u8(apply_table_neon(s, tables.dec), dec_rk_[r]);
    }

    Block128 out{};
    vst1q_u8(out.data(), s);
    apply_s_inv(out);
    s = veorq_u8(vld1q_u8(out.data()), enc_rk_[0]);
    vst1q_u8(out.data(), s);
    return out;
#else
    Block128 s = xor_block(ciphertext, enc_rk_[rounds]);
    if (!omit_final_linear) {
        s = apply_l_inv_scalar(s, tables.dec);
    }
    for (std::size_t r = rounds - 1; r >= 1; --r) {
        s = xor_block(apply_table_scalar(s, tables.dec), dec_rk_[r]);
    }
    apply_s_inv(s);
    xor_block_inplace(s, enc_rk_[0]);
    return s;
#endif
}

void KuznyechikLsx::encrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

#if CRYPTO_BENCH_HAS_NEON
    const auto& tables = get_tables();
    std::size_t i = 0;

    // 2-блочное чередование скрывает задержки чтений из 64 КБ таблицы
    for (; i + 2 <= in.size(); i += 2) {
        uint8x16_t s0 = vld1q_u8(in[i + 0].data());
        uint8x16_t s1 = vld1q_u8(in[i + 1].data());

        for (std::size_t r = 0; r < kNumRounds; ++r) {
            const uint8x16_t rk = enc_rk_[r];
            s0 = apply_table_neon(veorq_u8(s0, rk), tables.enc);
            s1 = apply_table_neon(veorq_u8(s1, rk), tables.enc);
        }

        const uint8x16_t rk_last = enc_rk_[kNumRounds];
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

void KuznyechikLsx::decrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

#if CRYPTO_BENCH_HAS_NEON
    const auto& tables = get_tables();
    std::size_t i = 0;

    for (; i + 2 <= in.size(); i += 2) {
        const uint8x16_t rk_last = enc_rk_[kNumRounds];
        uint8x16_t s0 = apply_l_inv_neon(veorq_u8(vld1q_u8(in[i + 0].data()), rk_last), tables.dec);
        uint8x16_t s1 = apply_l_inv_neon(veorq_u8(vld1q_u8(in[i + 1].data()), rk_last), tables.dec);

        for (std::size_t r = kNumRounds - 1; r >= 1; --r) {
            const uint8x16_t rk = dec_rk_[r];
            s0 = veorq_u8(apply_table_neon(s0, tables.dec), rk);
            s1 = veorq_u8(apply_table_neon(s1, tables.dec), rk);
        }

        Block128 b0{};
        Block128 b1{};
        vst1q_u8(b0.data(), s0);
        vst1q_u8(b1.data(), s1);
        apply_s_inv(b0);
        apply_s_inv(b1);

        const uint8x16_t rk0 = enc_rk_[0];
        vst1q_u8(out[i + 0].data(), veorq_u8(vld1q_u8(b0.data()), rk0));
        vst1q_u8(out[i + 1].data(), veorq_u8(vld1q_u8(b1.data()), rk0));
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
