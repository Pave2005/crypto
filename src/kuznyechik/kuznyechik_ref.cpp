#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>

namespace crypto_bench::kuznyechik {

namespace {

// Вычисление линейной функции l(a_15, ..., a_0) над GF(2^8)
std::uint8_t linear_func(const Block128& state) noexcept {
    std::uint8_t acc = 0;
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        acc ^= gf_mul(state[i], kLinearVec[i]);
    }
    return acc;
}

// Итерационные константы C_i = L(Vec_128(i)) для i = 1..32 (индексы 0..31)
const std::array<Block128, 32>& iteration_constants() noexcept {
    static const std::array<Block128, 32> kConstants = [] {
        std::array<Block128, 32> c{};
        for (std::size_t i = 0; i < 32; ++i) {
            c[i][kBlockSize - 1] = static_cast<std::uint8_t>(i + 1);
            apply_l(c[i]);
        }
        return c;
    }();
    return kConstants;
}

// Один раунд сети Фейстеля для развертывания ключей:
// F[k](a1, a0) = (L(S(X[k](a1))) ^ a0, a1)
void feistel_round(Block128& a1, Block128& a0, const Block128& c) noexcept {
    Block128 tmp = xor_block(a1, c);
    apply_s(tmp);
    apply_l(tmp);
    xor_block_inplace(tmp, a0);
    a0 = a1;
    a1 = tmp;
}

}  // namespace

void apply_s(Block128& state) noexcept {
    for (auto& byte : state) {
        byte = kPi[byte];
    }
}

void apply_s_inv(Block128& state) noexcept {
    for (auto& byte : state) {
        byte = kInvPi[byte];
    }
}

void apply_r(Block128& state) noexcept {
    const std::uint8_t l_val = linear_func(state);
    for (std::size_t i = kBlockSize - 1; i > 0; --i) {
        state[i] = state[i - 1];
    }
    state[0] = l_val;
}

void apply_r_inv(Block128& state) noexcept {
    const std::uint8_t head = state[0];
    for (std::size_t i = 0; i < kBlockSize - 1; ++i) {
        state[i] = state[i + 1];
    }
    state[kBlockSize - 1] = head;
    // Поскольку kLinearVec[15] == 1, linear_func(state) восстанавливает a_0
    state[kBlockSize - 1] = linear_func(state);
}

void apply_l(Block128& state) noexcept {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        apply_r(state);
    }
}

void apply_l_inv(Block128& state) noexcept {
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        apply_r_inv(state);
    }
}

KuznyechikRef::KuznyechikRef(ByteSpan key) {
    set_key(key);
}

std::string_view KuznyechikRef::name() const noexcept {
    return "Kuznyechik-Ref";
}

std::size_t KuznyechikRef::key_size() const noexcept {
    return kKeySize;
}

std::size_t KuznyechikRef::num_rounds() const noexcept {
    return kNumRounds;
}

void KuznyechikRef::set_key(ByteSpan key) {
    if (key.size() != kKeySize) {
        throw std::invalid_argument("Invalid Kuznyechik key length (expected 32 bytes)");
    }

    // K_1 — старшие 16 байт ключа, K_2 — младшие 16 байт
    std::copy_n(key.begin(), kBlockSize, round_keys_[0].begin());
    std::copy_n(key.begin() + kBlockSize, kBlockSize, round_keys_[1].begin());

    const auto& constants = iteration_constants();
    Block128 a1 = round_keys_[0];
    Block128 a0 = round_keys_[1];

    // 4 пары раундовых ключей (K_3, K_4), ..., (K_9, K_10) по 8 итераций Фейстеля
    for (std::size_t pair_idx = 0; pair_idx < 4; ++pair_idx) {
        for (std::size_t iter = 0; iter < 8; ++iter) {
            feistel_round(a1, a0, constants[pair_idx * 8 + iter]);
        }
        round_keys_[2 * pair_idx + 2] = a1;
        round_keys_[2 * pair_idx + 3] = a0;
    }

    key_initialized_ = true;
}

Block128 KuznyechikRef::encrypt_block(const Block128& plaintext) const {
    return encrypt_rounds(plaintext, kNumRounds, false);
}

Block128 KuznyechikRef::decrypt_block(const Block128& ciphertext) const {
    return decrypt_rounds(ciphertext, kNumRounds, false);
}

Block128 KuznyechikRef::encrypt_rounds(
    const Block128& plaintext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    Block128 state = plaintext;

    for (std::size_t r = 0; r + 1 < rounds; ++r) {
        xor_block_inplace(state, round_keys_[r]);
        apply_s(state);
        apply_l(state);
    }

    xor_block_inplace(state, round_keys_[rounds - 1]);
    apply_s(state);
    if (!omit_final_linear) {
        apply_l(state);
    }
    xor_block_inplace(state, round_keys_[rounds]);

    return state;
}

Block128 KuznyechikRef::decrypt_rounds(
    const Block128& ciphertext,
    std::size_t rounds,
    bool omit_final_linear) const {
    if (!key_initialized_) {
        throw std::logic_error("Kuznyechik key is not initialized");
    }
    if (rounds == 0 || rounds > kNumRounds) {
        throw std::invalid_argument("Invalid Kuznyechik round count");
    }

    Block128 state = ciphertext;

    xor_block_inplace(state, round_keys_[rounds]);
    if (!omit_final_linear) {
        apply_l_inv(state);
    }
    apply_s_inv(state);
    xor_block_inplace(state, round_keys_[rounds - 1]);

    for (std::size_t r = rounds - 1; r >= 1; --r) {
        apply_l_inv(state);
        apply_s_inv(state);
        xor_block_inplace(state, round_keys_[r - 1]);
    }

    return state;
}

std::span<const Block128> KuznyechikRef::round_keys() const noexcept {
    return std::span<const Block128>{round_keys_.data(), kNumRoundKeys};
}

}  // namespace crypto_bench::kuznyechik
