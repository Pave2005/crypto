#include "crypto_bench/aes/aes_ref.hpp"

#include <stdexcept>

namespace crypto_bench::aes {

namespace {

using Word = std::array<std::uint8_t, 4>;

// Раундовые константы Rcon[1..10] (индекс 0 не используется)
constexpr std::array<std::uint8_t, 11> kRcon = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

constexpr Word rot_word(const Word& w) noexcept {
    return {w[1], w[2], w[3], w[0]};
}

constexpr Word sub_word(const Word& w) noexcept {
    return {kSbox[w[0]], kSbox[w[1]], kSbox[w[2]], kSbox[w[3]]};
}

constexpr void sub_bytes(Block128& s) noexcept {
    for (auto& b : s) {
        b = kSbox[b];
    }
}

constexpr void inv_sub_bytes(Block128& s) noexcept {
    for (auto& b : s) {
        b = kInvSbox[b];
    }
}

// Состояние AES хранится по столбцам: state[row + 4 * col]
constexpr void shift_rows(Block128& s) noexcept {
    // Строка 1: циклический сдвиг влево на 1
    std::uint8_t t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;

    // Строка 2: циклический сдвиг влево на 2
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    // Строка 3: циклический сдвиг влево на 3 (вправо на 1)
    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

constexpr void inv_shift_rows(Block128& s) noexcept {
    // Строка 1: циклический сдвиг вправо на 1
    std::uint8_t t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;

    // Строка 2: циклический сдвиг вправо на 2
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;

    // Строка 3: циклический сдвиг вправо на 3 (влево на 1)
    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

constexpr void mix_columns(Block128& s) noexcept {
    for (std::size_t col = 0; col < 4; ++col) {
        const std::size_t i = col * 4;
        const std::uint8_t a0 = s[i + 0];
        const std::uint8_t a1 = s[i + 1];
        const std::uint8_t a2 = s[i + 2];
        const std::uint8_t a3 = s[i + 3];

        const std::uint8_t x0 = xtime(a0);
        const std::uint8_t x1 = xtime(a1);
        const std::uint8_t x2 = xtime(a2);
        const std::uint8_t x3 = xtime(a3);

        // mul3(a) = xtime(a) ^ a
        s[i + 0] = static_cast<std::uint8_t>(x0 ^ (x1 ^ a1) ^ a2 ^ a3);
        s[i + 1] = static_cast<std::uint8_t>(a0 ^ x1 ^ (x2 ^ a2) ^ a3);
        s[i + 2] = static_cast<std::uint8_t>(a0 ^ a1 ^ x2 ^ (x3 ^ a3));
        s[i + 3] = static_cast<std::uint8_t>((x0 ^ a0) ^ a1 ^ a2 ^ x3);
    }
}

constexpr void inv_mix_columns(Block128& s) noexcept {
    for (std::size_t col = 0; col < 4; ++col) {
        const std::size_t i = col * 4;
        const std::uint8_t a0 = s[i + 0];
        const std::uint8_t a1 = s[i + 1];
        const std::uint8_t a2 = s[i + 2];
        const std::uint8_t a3 = s[i + 3];

        s[i + 0] = static_cast<std::uint8_t>(
            gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09));
        s[i + 1] = static_cast<std::uint8_t>(
            gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d));
        s[i + 2] = static_cast<std::uint8_t>(
            gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b));
        s[i + 3] = static_cast<std::uint8_t>(
            gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e));
    }
}

}  // namespace

AesRef::AesRef(AesKeySize key_size)
    : key_size_(key_size),
      num_rounds_(key_size == AesKeySize::Bits128 ? 10 : 14) {}

AesRef::AesRef(AesKeySize key_size, ByteSpan key) : AesRef(key_size) {
    set_key(key);
}

std::string_view AesRef::name() const noexcept {
    return key_size_ == AesKeySize::Bits128 ? "AES-128-Ref" : "AES-256-Ref";
}

std::size_t AesRef::key_size() const noexcept {
    return static_cast<std::size_t>(key_size_);
}

std::size_t AesRef::num_rounds() const noexcept {
    return num_rounds_;
}

void AesRef::set_key(ByteSpan key) {
    const std::size_t expected_bytes = key_size();
    if (key.size() != expected_bytes) {
        throw std::invalid_argument("Invalid AES key length");
    }

    const std::size_t nk = expected_bytes / 4;          // 4 или 8 слов
    const std::size_t total_words = 4 * (num_rounds_ + 1);  // 44 или 60 слов

    std::array<Word, 60> words{};
    for (std::size_t i = 0; i < nk; ++i) {
        words[i] = {key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]};
    }

    for (std::size_t i = nk; i < total_words; ++i) {
        Word temp = words[i - 1];
        if (i % nk == 0) {
            temp = sub_word(rot_word(temp));
            temp[0] ^= kRcon[i / nk];
        } else if (nk > 6 && (i % nk == 4)) {
            temp = sub_word(temp);
        }
        for (std::size_t b = 0; b < 4; ++b) {
            words[i][b] = static_cast<std::uint8_t>(words[i - nk][b] ^ temp[b]);
        }
    }

    for (std::size_t r = 0; r <= num_rounds_; ++r) {
        for (std::size_t c = 0; c < 4; ++c) {
            for (std::size_t b = 0; b < 4; ++b) {
                round_keys_[r][4 * c + b] = words[4 * r + c][b];
            }
        }
    }
    key_initialized_ = true;
}

Block128 AesRef::encrypt_block(const Block128& plaintext) const {
    return encrypt_rounds(plaintext, num_rounds_, true);
}

Block128 AesRef::decrypt_block(const Block128& ciphertext) const {
    return decrypt_rounds(ciphertext, num_rounds_, true);
}

Block128 AesRef::encrypt_rounds(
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

    Block128 state = plaintext;
    xor_block_inplace(state, round_keys_[0]);

    for (std::size_t r = 1; r < rounds; ++r) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        xor_block_inplace(state, round_keys_[r]);
    }

    sub_bytes(state);
    shift_rows(state);
    if (!skip_last_mix) {
        mix_columns(state);
    }
    xor_block_inplace(state, round_keys_[rounds]);

    return state;
}

Block128 AesRef::decrypt_rounds(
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

    Block128 state = ciphertext;
    xor_block_inplace(state, round_keys_[rounds]);

    if (!skip_last_mix) {
        inv_mix_columns(state);
    }
    inv_shift_rows(state);
    inv_sub_bytes(state);

    for (std::size_t r = rounds - 1; r >= 1; --r) {
        xor_block_inplace(state, round_keys_[r]);
        inv_mix_columns(state);
        inv_shift_rows(state);
        inv_sub_bytes(state);
    }

    xor_block_inplace(state, round_keys_[0]);
    return state;
}

std::span<const Block128> AesRef::round_keys() const noexcept {
    return std::span<const Block128>{round_keys_.data(), num_rounds_ + 1};
}

}  // namespace crypto_bench::aes
