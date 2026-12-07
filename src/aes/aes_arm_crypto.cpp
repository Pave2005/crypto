#include "crypto_bench/aes/aes_arm_crypto.hpp"

#include <bit>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace crypto_bench::aes {

namespace {

#if CRYPTO_BENCH_HAS_ARMV8_AES

static_assert(std::endian::native == std::endian::little,
              "AesArmCrypto assumes little-endian ARM64");

constexpr std::array<std::uint8_t, 11> kRcon = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    std::uint32_t w = 0;
    std::memcpy(&w, p, sizeof(w));
    return w;
}

// Constant-time SubWord через аппаратную инструкцию vaeseq_u8:
// дублирование 32-битного слова во все 4 столбца делает ShiftRows тождественным.
inline std::uint32_t hw_sub_word(std::uint32_t w) noexcept {
    const uint8x16_t dup = vreinterpretq_u8_u32(vdupq_n_u32(w));
    const uint8x16_t sub = vaeseq_u8(dup, vdupq_n_u8(0));
    return vgetq_lane_u32(vreinterpretq_u32_u8(sub), 0);
}

#endif  // CRYPTO_BENCH_HAS_ARMV8_AES

}  // namespace

AesArmCrypto::AesArmCrypto(AesKeySize key_size)
    : key_size_(key_size),
      num_rounds_(key_size == AesKeySize::Bits128 ? 10 : 14) {}

AesArmCrypto::AesArmCrypto(AesKeySize key_size, ByteSpan key) : AesArmCrypto(key_size) {
    set_key(key);
}

std::string_view AesArmCrypto::name() const noexcept {
    return key_size_ == AesKeySize::Bits128 ? "AES-128-ARMv8" : "AES-256-ARMv8";
}

std::size_t AesArmCrypto::key_size() const noexcept {
    return static_cast<std::size_t>(key_size_);
}

std::size_t AesArmCrypto::num_rounds() const noexcept {
    return num_rounds_;
}

void AesArmCrypto::set_key(ByteSpan key) {
#if !CRYPTO_BENCH_HAS_ARMV8_AES
    (void)key;
    throw std::runtime_error("ARMv8 AES crypto extensions are not available on this target");
#else
    const std::size_t expected_bytes = key_size();
    if (key.size() != expected_bytes) {
        throw std::invalid_argument("Invalid AES key length");
    }

    const std::size_t nk = expected_bytes / 4;
    const std::size_t total_words = 4 * (num_rounds_ + 1);

    alignas(16) std::array<std::uint32_t, 60> words{};
    for (std::size_t i = 0; i < nk; ++i) {
        words[i] = load_le32(key.data() + 4 * i);
    }

    for (std::size_t i = nk; i < total_words; ++i) {
        std::uint32_t temp = words[i - 1];
        if (i % nk == 0) {
            // В little-endian RotWord([b0,b1,b2,b3]) == [b1,b2,b3,b0] == rotr(w, 8)
            temp = hw_sub_word(std::rotr(temp, 8)) ^ static_cast<std::uint32_t>(kRcon[i / nk]);
        } else if (nk > 6 && (i % nk == 4)) {
            temp = hw_sub_word(temp);
        }
        words[i] = words[i - nk] ^ temp;
    }

    for (std::size_t r = 0; r <= num_rounds_; ++r) {
        enc_rk_[r] = vreinterpretq_u8_u32(vld1q_u32(words.data() + 4 * r));
    }

    // Ключи Equivalent Inverse Cipher для аппаратного расшифрования
    dec_rk_[0] = enc_rk_[0];
    dec_rk_[num_rounds_] = enc_rk_[num_rounds_];
    for (std::size_t r = 1; r < num_rounds_; ++r) {
        dec_rk_[r] = vaesimcq_u8(enc_rk_[r]);
    }

    key_initialized_ = true;
#endif
}

Block128 AesArmCrypto::encrypt_block(const Block128& plaintext) const {
    return encrypt_rounds(plaintext, num_rounds_, true);
}

Block128 AesArmCrypto::decrypt_block(const Block128& ciphertext) const {
    return decrypt_rounds(ciphertext, num_rounds_, true);
}

Block128 AesArmCrypto::encrypt_rounds(
    const Block128& plaintext,
    std::size_t rounds,
    bool omit_final_linear) const {
#if !CRYPTO_BENCH_HAS_ARMV8_AES
    (void)plaintext;
    (void)rounds;
    (void)omit_final_linear;
    throw std::runtime_error("ARMv8 AES crypto extensions are not available on this target");
#else
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (rounds == 0 || rounds > num_rounds_) {
        throw std::invalid_argument("Invalid AES round count");
    }

    const bool skip_last_mix = omit_final_linear || (rounds == num_rounds_);
    const std::size_t full_rounds = skip_last_mix ? (rounds - 1) : rounds;

    uint8x16_t s = vld1q_u8(plaintext.data());
    for (std::size_t r = 0; r < full_rounds; ++r) {
        s = vaesmcq_u8(vaeseq_u8(s, enc_rk_[r]));
    }
    if (skip_last_mix) {
        s = vaeseq_u8(s, enc_rk_[rounds - 1]);
    }
    s = veorq_u8(s, enc_rk_[rounds]);

    Block128 out{};
    vst1q_u8(out.data(), s);
    return out;
#endif
}

Block128 AesArmCrypto::decrypt_rounds(
    const Block128& ciphertext,
    std::size_t rounds,
    bool omit_final_linear) const {
#if !CRYPTO_BENCH_HAS_ARMV8_AES
    (void)ciphertext;
    (void)rounds;
    (void)omit_final_linear;
    throw std::runtime_error("ARMv8 AES crypto extensions are not available on this target");
#else
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (rounds == 0 || rounds > num_rounds_) {
        throw std::invalid_argument("Invalid AES round count");
    }

    const bool skip_last_mix = omit_final_linear || (rounds == num_rounds_);
    uint8x16_t s = vld1q_u8(ciphertext.data());

    if (skip_last_mix) {
        if (rounds == 1) {
            s = vaesdq_u8(s, enc_rk_[1]);
        } else {
            s = vaesimcq_u8(vaesdq_u8(s, enc_rk_[rounds]));
            for (std::size_t r = rounds - 1; r >= 2; --r) {
                s = vaesimcq_u8(vaesdq_u8(s, dec_rk_[r]));
            }
            s = vaesdq_u8(s, dec_rk_[1]);
        }
    } else {
        s = vaesimcq_u8(s);
        for (std::size_t r = rounds; r >= 2; --r) {
            s = vaesimcq_u8(vaesdq_u8(s, dec_rk_[r]));
        }
        s = vaesdq_u8(s, dec_rk_[1]);
    }

    s = veorq_u8(s, enc_rk_[0]);

    Block128 out{};
    vst1q_u8(out.data(), s);
    return out;
#endif
}

void AesArmCrypto::encrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
#if !CRYPTO_BENCH_HAS_ARMV8_AES
    (void)in;
    (void)out;
    throw std::runtime_error("ARMv8 AES crypto extensions are not available on this target");
#else
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

    std::size_t i = 0;
    const std::size_t full_rounds = num_rounds_ - 1;
    const uint8x16_t rk_penult = enc_rk_[num_rounds_ - 1];
    const uint8x16_t rk_last = enc_rk_[num_rounds_];

    for (; i + 4 <= in.size(); i += 4) {
        uint8x16_t s0 = vld1q_u8(in[i + 0].data());
        uint8x16_t s1 = vld1q_u8(in[i + 1].data());
        uint8x16_t s2 = vld1q_u8(in[i + 2].data());
        uint8x16_t s3 = vld1q_u8(in[i + 3].data());

        for (std::size_t r = 0; r < full_rounds; ++r) {
            const uint8x16_t rk = enc_rk_[r];
            s0 = vaesmcq_u8(vaeseq_u8(s0, rk));
            s1 = vaesmcq_u8(vaeseq_u8(s1, rk));
            s2 = vaesmcq_u8(vaeseq_u8(s2, rk));
            s3 = vaesmcq_u8(vaeseq_u8(s3, rk));
        }

        s0 = veorq_u8(vaeseq_u8(s0, rk_penult), rk_last);
        s1 = veorq_u8(vaeseq_u8(s1, rk_penult), rk_last);
        s2 = veorq_u8(vaeseq_u8(s2, rk_penult), rk_last);
        s3 = veorq_u8(vaeseq_u8(s3, rk_penult), rk_last);

        vst1q_u8(out[i + 0].data(), s0);
        vst1q_u8(out[i + 1].data(), s1);
        vst1q_u8(out[i + 2].data(), s2);
        vst1q_u8(out[i + 3].data(), s3);
    }

    for (; i < in.size(); ++i) {
        out[i] = encrypt_block(in[i]);
    }
#endif
}

void AesArmCrypto::decrypt_blocks(
    std::span<const Block128> in,
    std::span<Block128> out) const {
#if !CRYPTO_BENCH_HAS_ARMV8_AES
    (void)in;
    (void)out;
    throw std::runtime_error("ARMv8 AES crypto extensions are not available on this target");
#else
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (in.size() != out.size()) {
        throw std::invalid_argument("Input and output block spans must have equal size");
    }

    std::size_t i = 0;
    const uint8x16_t rk_first = enc_rk_[num_rounds_];
    const uint8x16_t rk_last_dec = dec_rk_[1];
    const uint8x16_t rk_zero = enc_rk_[0];

    for (; i + 4 <= in.size(); i += 4) {
        uint8x16_t s0 = vaesimcq_u8(vaesdq_u8(vld1q_u8(in[i + 0].data()), rk_first));
        uint8x16_t s1 = vaesimcq_u8(vaesdq_u8(vld1q_u8(in[i + 1].data()), rk_first));
        uint8x16_t s2 = vaesimcq_u8(vaesdq_u8(vld1q_u8(in[i + 2].data()), rk_first));
        uint8x16_t s3 = vaesimcq_u8(vaesdq_u8(vld1q_u8(in[i + 3].data()), rk_first));

        for (std::size_t r = num_rounds_ - 1; r >= 2; --r) {
            const uint8x16_t rk = dec_rk_[r];
            s0 = vaesimcq_u8(vaesdq_u8(s0, rk));
            s1 = vaesimcq_u8(vaesdq_u8(s1, rk));
            s2 = vaesimcq_u8(vaesdq_u8(s2, rk));
            s3 = vaesimcq_u8(vaesdq_u8(s3, rk));
        }

        s0 = veorq_u8(vaesdq_u8(s0, rk_last_dec), rk_zero);
        s1 = veorq_u8(vaesdq_u8(s1, rk_last_dec), rk_zero);
        s2 = veorq_u8(vaesdq_u8(s2, rk_last_dec), rk_zero);
        s3 = veorq_u8(vaesdq_u8(s3, rk_last_dec), rk_zero);

        vst1q_u8(out[i + 0].data(), s0);
        vst1q_u8(out[i + 1].data(), s1);
        vst1q_u8(out[i + 2].data(), s2);
        vst1q_u8(out[i + 3].data(), s3);
    }

    for (; i < in.size(); ++i) {
        out[i] = decrypt_block(in[i]);
    }
#endif
}

}  // namespace crypto_bench::aes
