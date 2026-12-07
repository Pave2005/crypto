#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ct.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/modes/mgm.hpp"
#include "crypto_bench/types.hpp"

#include <benchmark/benchmark.h>

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <vector>

#if defined(__APPLE__)
#include <pthread/qos.h>
#endif

namespace crypto_bench::bench {

namespace {

struct CipherDescriptor {
    std::string name;
    bool fast_tier = false;     // участие в сканировании буферов до 16 МБ
    bool compare_pair = false;  // основные пары сравнения: AES-256 и Кузнечик
    std::function<std::unique_ptr<IBlockCipher>()> factory;
};

Bytes make_deterministic_bytes(std::size_t len, std::uint64_t seed) {
    std::mt19937_64 rng(seed);
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

Block128 make_deterministic_block(std::uint64_t seed) {
    const Bytes b = make_deterministic_bytes(kBlockSize, seed);
    Block128 out{};
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        out[i] = b[i];
    }
    return out;
}

std::vector<CipherDescriptor> build_cipher_catalog() {
    std::vector<CipherDescriptor> list;

    // Уровень 1: эталонные реализации (Reference)
    list.push_back({
        "AES-128-Ref", false, false,
        [] { return std::make_unique<aes::AesRef>(aes::AesKeySize::Bits128); }
    });
    list.push_back({
        "AES-256-Ref", false, false,
        [] { return std::make_unique<aes::AesRef>(aes::AesKeySize::Bits256); }
    });
    list.push_back({
        "Kuznyechik-Ref", false, false,
        [] { return std::make_unique<kuznyechik::KuznyechikRef>(); }
    });

    // Уровень 2: оптимизированные программные (T-tables / 64 КБ LSX + NEON)
    list.push_back({
        "AES-128-TTable", true, false,
        [] { return std::make_unique<aes::AesTTable>(aes::AesKeySize::Bits128); }
    });
    list.push_back({
        "AES-256-TTable", true, true,
        [] { return std::make_unique<aes::AesTTable>(aes::AesKeySize::Bits256); }
    });
    list.push_back({
        "Kuznyechik-LSX", true, true,
        [] { return std::make_unique<kuznyechik::KuznyechikLsx>(); }
    });

    // Уровень 3: аппаратный ARMv8 Crypto (AES) и Constant-Time NEON (Кузнечик)
    if (aes::AesArmCrypto::is_supported()) {
        list.push_back({
            "AES-128-ARMv8", true, false,
            [] { return std::make_unique<aes::AesArmCrypto>(aes::AesKeySize::Bits128); }
        });
        list.push_back({
            "AES-256-ARMv8", true, true,
            [] { return std::make_unique<aes::AesArmCrypto>(aes::AesKeySize::Bits256); }
        });
    }
    list.push_back({
        "Kuznyechik-CT", true, true,
        [] { return std::make_unique<kuznyechik::KuznyechikCt>(); }
    });

    return list;
}

// ============================================================================
// 1. Key Schedule + одиночный блок + пакет из 256 блоков (4 КБ)
// ============================================================================

void register_primitive_benchmarks(const std::vector<CipherDescriptor>& catalog) {
    for (const auto& desc : catalog) {
        // Развертывание ключа (Key Schedule)
        benchmark::RegisterBenchmark(
            "KeySchedule/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                auto cipher = factory();
                Bytes key = make_deterministic_bytes(cipher->key_size(), 0x1001ULL);

                for ([[maybe_unused]] auto _ : state) {
                    cipher->set_key(key);
                    benchmark::ClobberMemory();
                    key[0] = static_cast<std::uint8_t>(key[0] + 1u);
                }
                state.SetItemsProcessed(static_cast<std::int64_t>(state.iterations()));
            })
            ->Unit(benchmark::kNanosecond);

        // Одиночный блок: шифрование
        benchmark::RegisterBenchmark(
            "BlockEnc/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x2001ULL));
                Block128 blk = make_deterministic_block(0x2002ULL);

                for ([[maybe_unused]] auto _ : state) {
                    blk = cipher->encrypt_block(blk);
                    benchmark::DoNotOptimize(blk);
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(kBlockSize));
            })
            ->Unit(benchmark::kNanosecond);

        // Одиночный блок: расшифрование
        benchmark::RegisterBenchmark(
            "BlockDec/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x2003ULL));
                Block128 blk = make_deterministic_block(0x2004ULL);

                for ([[maybe_unused]] auto _ : state) {
                    blk = cipher->decrypt_block(blk);
                    benchmark::DoNotOptimize(blk);
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(kBlockSize));
            })
            ->Unit(benchmark::kNanosecond);

        // Пакетная обработка 256 блоков (4 КБ) — оценка выигрыша SIMD/конвейеров
        benchmark::RegisterBenchmark(
            "BatchEnc256/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                constexpr std::size_t kBatch = 256;
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x2005ULL));
                std::vector<Block128> in(kBatch, make_deterministic_block(0x2006ULL));
                std::vector<Block128> out(kBatch);

                for ([[maybe_unused]] auto _ : state) {
                    cipher->encrypt_blocks(in, out);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(kBatch * kBlockSize));
            })
            ->Unit(benchmark::kMicrosecond);

        benchmark::RegisterBenchmark(
            "BatchDec256/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                constexpr std::size_t kBatch = 256;
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x2007ULL));
                std::vector<Block128> in(kBatch, make_deterministic_block(0x2008ULL));
                std::vector<Block128> out(kBatch);

                for ([[maybe_unused]] auto _ : state) {
                    cipher->decrypt_blocks(in, out);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(kBatch * kBlockSize));
            })
            ->Unit(benchmark::kMicrosecond);
    }
}

// ============================================================================
// 2. Сканирование размеров буфера (16 Б .. 16 МБ — границы L1/L2 кэшей)
// ============================================================================

void register_buffer_sweep_benchmarks(const std::vector<CipherDescriptor>& catalog) {
    constexpr std::array<std::int64_t, 8> kBufferSizes = {
        16, 64, 256, 1024, 16 * 1024, 64 * 1024, 1024 * 1024, 16 * 1024 * 1024
    };

    for (const auto& desc : catalog) {
        if (!desc.fast_tier) {
            continue;
        }

        auto* ctr_bm = benchmark::RegisterBenchmark(
            "BufferSweep/CTR/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x3001ULL));
                const Bytes data = make_deterministic_bytes(size, 0x3002ULL);
                const Block128 ctr = make_deterministic_block(0x3003ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, 1, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::ctr_crypt(*cipher, data, ctr, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        auto* cbc_bm = benchmark::RegisterBenchmark(
            "BufferSweep/CBC_Enc/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x3004ULL));
                const Bytes data = make_deterministic_bytes(size, 0x3005ULL);
                const Bytes iv = make_deterministic_bytes(kBlockSize, 0x3006ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, 1, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::cbc_encrypt(*cipher, data, iv, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        for (std::int64_t sz : kBufferSizes) {
            ctr_bm->Arg(sz);
            cbc_bm->Arg(sz);
        }
        ctr_bm->Unit(benchmark::kMicrosecond);
        cbc_bm->Unit(benchmark::kMicrosecond);
    }
}

// ============================================================================
// 3. Сравнение всех классических режимов (64 КБ и 1 МБ)
// ============================================================================

enum class ClassicBenchMode {
    EcbEnc,
    EcbDec,
    CbcEnc,
    CbcDec,
    CfbEnc,
    CfbDec,
    Ofb,
    Ctr
};

std::string classic_mode_label(ClassicBenchMode m) {
    switch (m) {
        case ClassicBenchMode::EcbEnc: return "ECB_Enc";
        case ClassicBenchMode::EcbDec: return "ECB_Dec";
        case ClassicBenchMode::CbcEnc: return "CBC_Enc";
        case ClassicBenchMode::CbcDec: return "CBC_Dec";
        case ClassicBenchMode::CfbEnc: return "CFB_Enc";
        case ClassicBenchMode::CfbDec: return "CFB_Dec";
        case ClassicBenchMode::Ofb:    return "OFB";
        case ClassicBenchMode::Ctr:    return "CTR";
    }
    return "UNKNOWN";
}

void register_all_modes_benchmarks(const std::vector<CipherDescriptor>& catalog) {
    constexpr std::array<ClassicBenchMode, 8> kModes = {
        ClassicBenchMode::EcbEnc, ClassicBenchMode::EcbDec,
        ClassicBenchMode::CbcEnc, ClassicBenchMode::CbcDec,
        ClassicBenchMode::CfbEnc, ClassicBenchMode::CfbDec,
        ClassicBenchMode::Ofb,    ClassicBenchMode::Ctr
    };
    constexpr std::array<std::int64_t, 2> kSizes = {64 * 1024, 1024 * 1024};

    for (const auto& desc : catalog) {
        if (!desc.compare_pair) {
            continue;
        }
        for (ClassicBenchMode mode : kModes) {
            auto* bm = benchmark::RegisterBenchmark(
                "Modes/" + classic_mode_label(mode) + "/" + desc.name,
                [factory = desc.factory, mode](benchmark::State& state) {
                    const auto size = static_cast<std::size_t>(state.range(0));
                    auto cipher = factory();
                    cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x4001ULL));
                    const Bytes data = make_deterministic_bytes(size, 0x4002ULL);
                    const Bytes iv = make_deterministic_bytes(kBlockSize, 0x4003ULL);
                    const Block128 ctr = make_deterministic_block(0x4004ULL);
                    const modes::ModeConfig cfg{modes::PaddingScheme::None, 1, kBlockSize};

                    for ([[maybe_unused]] auto _ : state) {
                        Bytes out;
                        switch (mode) {
                            case ClassicBenchMode::EcbEnc:
                                out = modes::ecb_encrypt(*cipher, data, cfg);
                                break;
                            case ClassicBenchMode::EcbDec:
                                out = modes::ecb_decrypt(*cipher, data, cfg);
                                break;
                            case ClassicBenchMode::CbcEnc:
                                out = modes::cbc_encrypt(*cipher, data, iv, cfg);
                                break;
                            case ClassicBenchMode::CbcDec:
                                out = modes::cbc_decrypt(*cipher, data, iv, cfg);
                                break;
                            case ClassicBenchMode::CfbEnc:
                                out = modes::cfb_encrypt(*cipher, data, iv, cfg);
                                break;
                            case ClassicBenchMode::CfbDec:
                                out = modes::cfb_decrypt(*cipher, data, iv, cfg);
                                break;
                            case ClassicBenchMode::Ofb:
                                out = modes::ofb_crypt(*cipher, data, iv, cfg);
                                break;
                            case ClassicBenchMode::Ctr:
                                out = modes::ctr_crypt(*cipher, data, ctr, cfg);
                                break;
                        }
                        benchmark::DoNotOptimize(out.data());
                        benchmark::ClobberMemory();
                    }
                    state.SetBytesProcessed(
                        static_cast<std::int64_t>(state.iterations()) *
                        static_cast<std::int64_t>(size));
                });

            for (std::int64_t sz : kSizes) {
                bm->Arg(sz);
            }
            bm->Unit(benchmark::kMicrosecond);
        }
    }
}

// ============================================================================
// 4. AEAD-накладные расходы: CTR vs GCM vs MGM
// ============================================================================

void register_aead_benchmarks(const std::vector<CipherDescriptor>& catalog) {
    constexpr std::array<std::int64_t, 4> kSizes = {64, 1024, 64 * 1024, 1024 * 1024};
    constexpr std::size_t kAadLen = 32;

    for (const auto& desc : catalog) {
        if (!desc.compare_pair) {
            continue;
        }

        // Базовый ориентир без аутентификации (CTR)
        auto* ctr_bm = benchmark::RegisterBenchmark(
            "AEAD/CTR/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x5001ULL));
                const Bytes pt = make_deterministic_bytes(size, 0x5002ULL);
                const Block128 ctr = make_deterministic_block(0x5003ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, 1, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::ctr_crypt(*cipher, pt, ctr, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        // GCM Encrypt
        auto* gcm_enc_bm = benchmark::RegisterBenchmark(
            "AEAD/GCM_Enc/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x5011ULL));
                const Bytes pt = make_deterministic_bytes(size, 0x5012ULL);
                const Bytes iv = make_deterministic_bytes(12, 0x5013ULL);
                const Bytes aad = make_deterministic_bytes(kAadLen, 0x5014ULL);

                for ([[maybe_unused]] auto _ : state) {
                    auto res = modes::gcm_encrypt(*cipher, pt, iv, aad);
                    benchmark::DoNotOptimize(res.ciphertext.data());
                    benchmark::DoNotOptimize(res.tag.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        // GCM Decrypt + Verify
        auto* gcm_dec_bm = benchmark::RegisterBenchmark(
            "AEAD/GCM_Dec/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x5011ULL));
                const Bytes pt = make_deterministic_bytes(size, 0x5012ULL);
                const Bytes iv = make_deterministic_bytes(12, 0x5013ULL);
                const Bytes aad = make_deterministic_bytes(kAadLen, 0x5014ULL);
                const auto enc = modes::gcm_encrypt(*cipher, pt, iv, aad);

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::gcm_decrypt(*cipher, enc.ciphertext, iv, aad, enc.tag);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        // MGM Encrypt
        auto* mgm_enc_bm = benchmark::RegisterBenchmark(
            "AEAD/MGM_Enc/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x5021ULL));
                const Bytes pt = make_deterministic_bytes(size, 0x5022ULL);
                Bytes nonce = make_deterministic_bytes(kBlockSize, 0x5023ULL);
                nonce[0] &= 0x7fu;  // RFC 9058: MSB == 0
                const Bytes aad = make_deterministic_bytes(kAadLen, 0x5024ULL);

                for ([[maybe_unused]] auto _ : state) {
                    auto res = modes::mgm_encrypt(*cipher, pt, nonce, aad);
                    benchmark::DoNotOptimize(res.ciphertext.data());
                    benchmark::DoNotOptimize(res.tag.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        // MGM Decrypt + Verify
        auto* mgm_dec_bm = benchmark::RegisterBenchmark(
            "AEAD/MGM_Dec/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto size = static_cast<std::size_t>(state.range(0));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x5021ULL));
                const Bytes pt = make_deterministic_bytes(size, 0x5022ULL);
                Bytes nonce = make_deterministic_bytes(kBlockSize, 0x5023ULL);
                nonce[0] &= 0x7fu;
                const Bytes aad = make_deterministic_bytes(kAadLen, 0x5024ULL);
                const auto enc = modes::mgm_encrypt(*cipher, pt, nonce, aad);

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::mgm_decrypt(*cipher, enc.ciphertext, nonce, aad, enc.tag);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        for (auto* bm : {ctr_bm, gcm_enc_bm, gcm_dec_bm, mgm_enc_bm, mgm_dec_bm}) {
            for (std::int64_t sz : kSizes) {
                bm->Arg(sz);
            }
            bm->Unit(benchmark::kMicrosecond);
        }
    }
}

// ============================================================================
// 5. Многопоточное масштабирование (ECB, CBC-Dec, CTR) на 4 МБ (Wall-Clock)
// ============================================================================

void register_multithread_benchmarks(const std::vector<CipherDescriptor>& catalog) {
    constexpr std::int64_t kPayloadBytes = 4 * 1024 * 1024;  // 4 МБ
    constexpr std::array<std::int64_t, 4> kThreadCounts = {1, 2, 4, 8};

    for (const auto& desc : catalog) {
        if (!desc.compare_pair) {
            continue;
        }

        auto* ctr_mt = benchmark::RegisterBenchmark(
            "Multithread/CTR/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto threads = static_cast<std::size_t>(state.range(0));
                const auto size = static_cast<std::size_t>(state.range(1));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x6001ULL));
                const Bytes data = make_deterministic_bytes(size, 0x6002ULL);
                const Block128 ctr = make_deterministic_block(0x6003ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, threads, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::ctr_crypt(*cipher, data, ctr, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        auto* ecb_mt = benchmark::RegisterBenchmark(
            "Multithread/ECB_Enc/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto threads = static_cast<std::size_t>(state.range(0));
                const auto size = static_cast<std::size_t>(state.range(1));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x6004ULL));
                const Bytes data = make_deterministic_bytes(size, 0x6005ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, threads, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::ecb_encrypt(*cipher, data, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        auto* cbc_dec_mt = benchmark::RegisterBenchmark(
            "Multithread/CBC_Dec/" + desc.name,
            [factory = desc.factory](benchmark::State& state) {
                const auto threads = static_cast<std::size_t>(state.range(0));
                const auto size = static_cast<std::size_t>(state.range(1));
                auto cipher = factory();
                cipher->set_key(make_deterministic_bytes(cipher->key_size(), 0x6006ULL));
                const Bytes data = make_deterministic_bytes(size, 0x6007ULL);
                const Bytes iv = make_deterministic_bytes(kBlockSize, 0x6008ULL);
                const modes::ModeConfig cfg{modes::PaddingScheme::None, threads, kBlockSize};

                for ([[maybe_unused]] auto _ : state) {
                    Bytes out = modes::cbc_decrypt(*cipher, data, iv, cfg);
                    benchmark::DoNotOptimize(out.data());
                    benchmark::ClobberMemory();
                }
                state.SetBytesProcessed(
                    static_cast<std::int64_t>(state.iterations()) *
                    static_cast<std::int64_t>(size));
            });

        for (auto* bm : {ctr_mt, ecb_mt, cbc_dec_mt}) {
            for (std::int64_t t : kThreadCounts) {
                bm->Args({t, kPayloadBytes});
            }
            // UseRealTime обязателен, чтобы измерять реальное ускорение wall-clock, а не сумму CPU-времени потоков
            bm->UseRealTime()->Unit(benchmark::kMillisecond);
        }
    }
}

bool pin_to_macos_performance_cores() noexcept {
#if defined(__APPLE__)
    // Дочерние std::thread наследуют QoS-класс, что удерживает рабочий пул на P-ядрах Apple Silicon
    return pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) == 0;
#else
    return false;
#endif
}

}  // namespace

}  // namespace crypto_bench::bench

int main(int argc, char** argv) {
    const bool qos_pinned = crypto_bench::bench::pin_to_macos_performance_cores();

    const auto catalog = crypto_bench::bench::build_cipher_catalog();
    crypto_bench::bench::register_primitive_benchmarks(catalog);
    crypto_bench::bench::register_buffer_sweep_benchmarks(catalog);
    crypto_bench::bench::register_all_modes_benchmarks(catalog);
    crypto_bench::bench::register_aead_benchmarks(catalog);
    crypto_bench::bench::register_multithread_benchmarks(catalog);

    benchmark::Initialize(&argc, argv);
    if (benchmark::ReportUnrecognizedArguments(argc, argv)) {
        return 1;
    }

    benchmark::AddCustomContext("macos_pcore_qos_pinned", qos_pinned ? "true" : "false");
    benchmark::AddCustomContext(
        "arm64_aes_crypto",
        crypto_bench::aes::AesArmCrypto::is_supported() ? "true" : "false");
    benchmark::AddCustomContext(
        "arm64_pmull",
        crypto_bench::modes::gcm_pmull_supported() ? "true" : "false");
    benchmark::AddCustomContext(
        "kuznyechik_ct_neon",
        crypto_bench::kuznyechik::KuznyechikCt::uses_neon_simd() ? "true" : "false");

    benchmark::RunSpecifiedBenchmarks();
    benchmark::Shutdown();
    return 0;
}
