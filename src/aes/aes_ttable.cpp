#include "crypto_bench/aes/aes_ttable.hpp"

#include <bit>
#include <stdexcept>

namespace crypto_bench::aes {

namespace {

using Table256 = std::array<std::uint32_t, 256>;

constexpr std::array<std::uint8_t, 11> kRcon = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

// Генерация таблиц шифрования: Te0[x] = [2*S[x], S[x], S[x], 3*S[x]]
constexpr Table256 make_te0() noexcept {
    Table256 t{};
    for (std::size_t i = 0; i < 256; ++i) {
        const std::uint8_t s = kSbox[i];
        const std::uint8_t s2 = xtime(s);
        const std::uint8_t s3 = static_cast<std::uint8_t>(s2 ^ s);
        t[i] = (static_cast<std::uint32_t>(s2) << 24u) |
               (static_cast<std::uint32_t>(s)  << 16u) |
               (static_cast<std::uint32_t>(s)  << 8u)  |
                static_cast<std::uint32_t>(s3);
    }
    return t;
}

// Генерация таблиц расшифрования: Td0[x] = [0e*IS[x], 09*IS[x], 0d*IS[x], 0b*IS[x]]
constexpr Table256 make_td0() noexcept {
    Table256 t{};
    for (std::size_t i = 0; i < 256; ++i) {
        const std::uint8_t s = kInvSbox[i];
        t[i] = (static_cast<std::uint32_t>(gf_mul(s, 0x0e)) << 24u) |
               (static_cast<std::uint32_t>(gf_mul(s, 0x09)) << 16u) |
               (static_cast<std::uint32_t>(gf_mul(s, 0x0d)) << 8u)  |
                static_cast<std::uint32_t>(gf_mul(s, 0x0b));
    }
    return t;
}

constexpr Table256 rotate_table(const Table256& src, int shift_right_bits) noexcept {
    Table256 dst{};
    for (std::size_t i = 0; i < 256; ++i) {
        dst[i] = std::rotr(src[i], shift_right_bits);
    }
    return dst;
}

alignas(64) constexpr Table256 kTe0 = make_te0();
alignas(64) constexpr Table256 kTe1 = rotate_table(kTe0, 8);
alignas(64) constexpr Table256 kTe2 = rotate_table(kTe0, 16);
alignas(64) constexpr Table256 kTe3 = rotate_table(kTe0, 24);

alignas(64) constexpr Table256 kTd0 = make_td0();
alignas(64) constexpr Table256 kTd1 = rotate_table(kTd0, 8);
alignas(64) constexpr Table256 kTd2 = rotate_table(kTd0, 16);
alignas(64) constexpr Table256 kTd3 = rotate_table(kTd0, 24);

constexpr std::uint32_t load_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24u) |
           (static_cast<std::uint32_t>(p[1]) << 16u) |
           (static_cast<std::uint32_t>(p[2]) << 8u)  |
            static_cast<std::uint32_t>(p[3]);
}

constexpr void store_be32(std::uint8_t* p, std::uint32_t w) noexcept {
    p[0] = static_cast<std::uint8_t>((w >> 24u) & 0xffu);
    p[1] = static_cast<std::uint8_t>((w >> 16u) & 0xffu);
    p[2] = static_cast<std::uint8_t>((w >> 8u)  & 0xffu);
    p[3] = static_cast<std::uint8_t>(w & 0xffu);
}

constexpr std::uint32_t sub_word32(std::uint32_t w) noexcept {
    return (static_cast<std::uint32_t>(kSbox[(w >> 24u) & 0xffu]) << 24u) |
           (static_cast<std::uint32_t>(kSbox[(w >> 16u) & 0xffu]) << 16u) |
           (static_cast<std::uint32_t>(kSbox[(w >> 8u)  & 0xffu]) << 8u)  |
            static_cast<std::uint32_t>(kSbox[w & 0xffu]);
}

// InvMixColumns над одним 32-битным столбцом через Td-таблицы (Sbox компенсирует InvSbox)
constexpr std::uint32_t inv_mix_column_word(std::uint32_t w) noexcept {
    return kTd0[kSbox[(w >> 24u) & 0xffu]] ^
           kTd1[kSbox[(w >> 16u) & 0xffu]] ^
           kTd2[kSbox[(w >> 8u)  & 0xffu]] ^
           kTd3[kSbox[w & 0xffu]];
}

}  // namespace

AesTTable::AesTTable(AesKeySize key_size)
    : key_size_(key_size),
      num_rounds_(key_size == AesKeySize::Bits128 ? 10 : 14) {}

AesTTable::AesTTable(AesKeySize key_size, ByteSpan key) : AesTTable(key_size) {
    set_key(key);
}

std::string_view AesTTable::name() const noexcept {
    return key_size_ == AesKeySize::Bits128 ? "AES-128-TTable" : "AES-256-TTable";
}

std::size_t AesTTable::key_size() const noexcept {
    return static_cast<std::size_t>(key_size_);
}

std::size_t AesTTable::num_rounds() const noexcept {
    return num_rounds_;
}

void AesTTable::set_key(ByteSpan key) {
    const std::size_t expected_bytes = key_size();
    if (key.size() != expected_bytes) {
        throw std::invalid_argument("Invalid AES key length");
    }

    const std::size_t nk = expected_bytes / 4;
    const std::size_t total_words = 4 * (num_rounds_ + 1);

    std::array<std::uint32_t, 60> words{};
    for (std::size_t i = 0; i < nk; ++i) {
        words[i] = load_be32(key.data() + 4 * i);
    }

    for (std::size_t i = nk; i < total_words; ++i) {
        std::uint32_t temp = words[i - 1];
        if (i % nk == 0) {
            temp = sub_word32(std::rotl(temp, 8)) ^
                   (static_cast<std::uint32_t>(kRcon[i / nk]) << 24u);
        } else if (nk > 6 && (i % nk == 4)) {
            temp = sub_word32(temp);
        }
        words[i] = words[i - nk] ^ temp;
    }

    for (std::size_t r = 0; r <= num_rounds_; ++r) {
        for (std::size_t c = 0; c < 4; ++c) {
            enc_rk_[r][c] = words[4 * r + c];
        }
    }

    // Подготовка ключей Equivalent Inverse Cipher: InvMixColumns для промежуточных раундов
    dec_rk_[0] = enc_rk_[0];
    dec_rk_[num_rounds_] = enc_rk_[num_rounds_];
    for (std::size_t r = 1; r < num_rounds_; ++r) {
        for (std::size_t c = 0; c < 4; ++c) {
            dec_rk_[r][c] = inv_mix_column_word(enc_rk_[r][c]);
        }
    }

    key_initialized_ = true;
}

Block128 AesTTable::encrypt_block(const Block128& plaintext) const {
    return encrypt_rounds(plaintext, num_rounds_, true);
}

Block128 AesTTable::decrypt_block(const Block128& ciphertext) const {
    return decrypt_rounds(ciphertext, num_rounds_, true);
}

Block128 AesTTable::encrypt_rounds(
    const Block128& plaintext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (rounds == 0 || rounds > num_rounds_) {
        throw std::invalid_argument("Invalid AES round count");
    }

    const bool skip_last_mix = omit_final_linear || (rounds == num_rounds_);

    std::uint32_t s0 = load_be32(plaintext.data() + 0)  ^ enc_rk_[0][0];
    std::uint32_t s1 = load_be32(plaintext.data() + 4)  ^ enc_rk_[0][1];
    std::uint32_t s2 = load_be32(plaintext.data() + 8)  ^ enc_rk_[0][2];
    std::uint32_t s3 = load_be32(plaintext.data() + 12) ^ enc_rk_[0][3];

    const std::size_t full_rounds = skip_last_mix ? (rounds - 1) : rounds;
    for (std::size_t r = 1; r <= full_rounds; ++r) {
        const auto& rk = enc_rk_[r];
        const std::uint32_t t0 =
            kTe0[(s0 >> 24u) & 0xffu] ^ kTe1[(s1 >> 16u) & 0xffu] ^
            kTe2[(s2 >> 8u)  & 0xffu] ^ kTe3[s3 & 0xffu] ^ rk[0];
        const std::uint32_t t1 =
            kTe0[(s1 >> 24u) & 0xffu] ^ kTe1[(s2 >> 16u) & 0xffu] ^
            kTe2[(s3 >> 8u)  & 0xffu] ^ kTe3[s0 & 0xffu] ^ rk[1];
        const std::uint32_t t2 =
            kTe0[(s2 >> 24u) & 0xffu] ^ kTe1[(s3 >> 16u) & 0xffu] ^
            kTe2[(s0 >> 8u)  & 0xffu] ^ kTe3[s1 & 0xffu] ^ rk[2];
        const std::uint32_t t3 =
            kTe0[(s3 >> 24u) & 0xffu] ^ kTe1[(s0 >> 16u) & 0xffu] ^
            kTe2[(s1 >> 8u)  & 0xffu] ^ kTe3[s2 & 0xffu] ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    if (skip_last_mix) {
        const auto& rk = enc_rk_[rounds];
        const std::uint32_t t0 =
            ((static_cast<std::uint32_t>(kSbox[(s0 >> 24u) & 0xffu]) << 24u) |
             (static_cast<std::uint32_t>(kSbox[(s1 >> 16u) & 0xffu]) << 16u) |
             (static_cast<std::uint32_t>(kSbox[(s2 >> 8u)  & 0xffu]) << 8u)  |
              static_cast<std::uint32_t>(kSbox[s3 & 0xffu])) ^ rk[0];
        const std::uint32_t t1 =
            ((static_cast<std::uint32_t>(kSbox[(s1 >> 24u) & 0xffu]) << 24u) |
             (static_cast<std::uint32_t>(kSbox[(s2 >> 16u) & 0xffu]) << 16u) |
             (static_cast<std::uint32_t>(kSbox[(s3 >> 8u)  & 0xffu]) << 8u)  |
              static_cast<std::uint32_t>(kSbox[s0 & 0xffu])) ^ rk[1];
        const std::uint32_t t2 =
            ((static_cast<std::uint32_t>(kSbox[(s2 >> 24u) & 0xffu]) << 24u) |
             (static_cast<std::uint32_t>(kSbox[(s3 >> 16u) & 0xffu]) << 16u) |
             (static_cast<std::uint32_t>(kSbox[(s0 >> 8u)  & 0xffu]) << 8u)  |
              static_cast<std::uint32_t>(kSbox[s1 & 0xffu])) ^ rk[2];
        const std::uint32_t t3 =
            ((static_cast<std::uint32_t>(kSbox[(s3 >> 24u) & 0xffu]) << 24u) |
             (static_cast<std::uint32_t>(kSbox[(s0 >> 16u) & 0xffu]) << 16u) |
             (static_cast<std::uint32_t>(kSbox[(s1 >> 8u)  & 0xffu]) << 8u)  |
              static_cast<std::uint32_t>(kSbox[s2 & 0xffu])) ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    Block128 out{};
    store_be32(out.data() + 0,  s0);
    store_be32(out.data() + 4,  s1);
    store_be32(out.data() + 8,  s2);
    store_be32(out.data() + 12, s3);
    return out;
}

Block128 AesTTable::decrypt_rounds(
    const Block128& ciphertext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("AES key is not initialized");
    }
    if (rounds == 0 || rounds > num_rounds_) {
        throw std::invalid_argument("Invalid AES round count");
    }

    const bool skip_last_mix = omit_final_linear || (rounds == num_rounds_);

    std::uint32_t s0 = load_be32(ciphertext.data() + 0)  ^ enc_rk_[rounds][0];
    std::uint32_t s1 = load_be32(ciphertext.data() + 4)  ^ enc_rk_[rounds][1];
    std::uint32_t s2 = load_be32(ciphertext.data() + 8)  ^ enc_rk_[rounds][2];
    std::uint32_t s3 = load_be32(ciphertext.data() + 12) ^ enc_rk_[rounds][3];

    if (!skip_last_mix) {
        s0 = inv_mix_column_word(s0);
        s1 = inv_mix_column_word(s1);
        s2 = inv_mix_column_word(s2);
        s3 = inv_mix_column_word(s3);
    }

    for (std::size_t r = rounds - 1; r >= 1; --r) {
        const auto& rk = dec_rk_[r];
        const std::uint32_t t0 =
            kTd0[(s0 >> 24u) & 0xffu] ^ kTd1[(s3 >> 16u) & 0xffu] ^
            kTd2[(s2 >> 8u)  & 0xffu] ^ kTd3[s1 & 0xffu] ^ rk[0];
        const std::uint32_t t1 =
            kTd0[(s1 >> 24u) & 0xffu] ^ kTd1[(s0 >> 16u) & 0xffu] ^
            kTd2[(s3 >> 8u)  & 0xffu] ^ kTd3[s2 & 0xffu] ^ rk[1];
        const std::uint32_t t2 =
            kTd0[(s2 >> 24u) & 0xffu] ^ kTd1[(s1 >> 16u) & 0xffu] ^
            kTd2[(s0 >> 8u)  & 0xffu] ^ kTd3[s3 & 0xffu] ^ rk[2];
        const std::uint32_t t3 =
            kTd0[(s3 >> 24u) & 0xffu] ^ kTd1[(s2 >> 16u) & 0xffu] ^
            kTd2[(s1 >> 8u)  & 0xffu] ^ kTd3[s0 & 0xffu] ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    // Финальный обратный раунд (без InvMixColumns) + исходный ключ K_0
    const auto& rk0 = enc_rk_[0];
    const std::uint32_t t0 =
        ((static_cast<std::uint32_t>(kInvSbox[(s0 >> 24u) & 0xffu]) << 24u) |
         (static_cast<std::uint32_t>(kInvSbox[(s3 >> 16u) & 0xffu]) << 16u) |
         (static_cast<std::uint32_t>(kInvSbox[(s2 >> 8u)  & 0xffu]) << 8u)  |
          static_cast<std::uint32_t>(kInvSbox[s1 & 0xffu])) ^ rk0[0];
    const std::uint32_t t1 =
        ((static_cast<std::uint32_t>(kInvSbox[(s1 >> 24u) & 0xffu]) << 24u) |
         (static_cast<std::uint32_t>(kInvSbox[(s0 >> 16u) & 0xffu]) << 16u) |
         (static_cast<std::uint32_t>(kInvSbox[(s3 >> 8u)  & 0xffu]) << 8u)  |
          static_cast<std::uint32_t>(kInvSbox[s2 & 0xffu])) ^ rk0[1];
    const std::uint32_t t2 =
        ((static_cast<std::uint32_t>(kInvSbox[(s2 >> 24u) & 0xffu]) << 24u) |
         (static_cast<std::uint32_t>(kInvSbox[(s1 >> 16u) & 0xffu]) << 16u) |
         (static_cast<std::uint32_t>(kInvSbox[(s0 >> 8u)  & 0xffu]) << 8u)  |
          static_cast<std::uint32_t>(kInvSbox[s3 & 0xffu])) ^ rk0[2];
    const std::uint32_t t3 =
        ((static_cast<std::uint32_t>(kInvSbox[(s3 >> 24u) & 0xffu]) << 24u) |
         (static_cast<std::uint32_t>(kInvSbox[(s2 >> 16u) & 0xffu]) << 16u) |
         (static_cast<std::uint32_t>(kInvSbox[(s1 >> 8u)  & 0xffu]) << 8u)  |
          static_cast<std::uint32_t>(kInvSbox[s0 & 0xffu])) ^ rk0[3];

    Block128 out{};
    store_be32(out.data() + 0,  t0);
    store_be32(out.data() + 4,  t1);
    store_be32(out.data() + 8,  t2);
    store_be32(out.data() + 12, t3);
    return out;
}

}  // namespace crypto_bench::aes
