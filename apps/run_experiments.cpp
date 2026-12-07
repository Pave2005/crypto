#include "crypto_bench/aes/aes_arm_crypto.hpp"
#include "crypto_bench/aes/aes_ref.hpp"
#include "crypto_bench/aes/aes_ttable.hpp"
#include "crypto_bench/analysis/avalanche.hpp"
#include "crypto_bench/analysis/error_propagation.hpp"
#include "crypto_bench/analysis/sbox_metrics.hpp"
#include "crypto_bench/attacks/integral_attack.hpp"
#include "crypto_bench/attacks/mode_attacks.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_lsx.hpp"
#include "crypto_bench/kuznyechik/kuznyechik_ref.hpp"
#include "crypto_bench/modes/classic_modes.hpp"
#include "crypto_bench/modes/gcm.hpp"
#include "crypto_bench/modes/mgm.hpp"
#include "crypto_bench/types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace crypto_bench::apps {

namespace {

struct RunConfig {
    fs::path out_dir = "results";
    bool quick = false;

    // Параметры режима шифрования произвольного файла (для BMP-демо)
    bool encrypt_file_mode = false;
    fs::path input_file;
    fs::path output_file;
    std::string cipher_name = "aes256";
    std::string mode_name = "ecb";
};

std::unique_ptr<IBlockCipher> make_fast_aes(aes::AesKeySize size, ByteSpan key) {
    if (aes::AesArmCrypto::is_supported()) {
        return std::make_unique<aes::AesArmCrypto>(size, key);
    }
    return std::make_unique<aes::AesTTable>(size, key);
}

Bytes make_random_bytes(std::mt19937_64& rng, std::size_t len) {
    Bytes out(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<std::uint8_t>(rng() & 0xffu);
    }
    return out;
}

Bytes str_to_bytes(std::string_view s) {
    return Bytes(s.begin(), s.end());
}

std::string bytes_to_str(ByteSpan b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

std::ofstream open_text_file(const fs::path& path) {
    std::ofstream out(path);
    if (!out) {
        throw std::runtime_error("Failed to open output file: " + path.string());
    }
    return out;
}

void write_binary_file(const fs::path& path, ByteSpan data) {
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        throw std::runtime_error("Failed to open binary output file: " + path.string());
    }
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
}

Bytes read_binary_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        throw std::runtime_error("Failed to open input file: " + path.string());
    }
    const auto sz = in.tellg();
    in.seekg(0, std::ios::beg);
    Bytes buf(static_cast<std::size_t>(sz));
    if (sz > 0) {
        in.read(reinterpret_cast<char*>(buf.data()), sz);
    }
    return buf;
}

// ============================================================================
// 1. Анализ S-блоков (DDT, LAT, ANF, SAC 8x8 + гистограммы значений DDT/LAT)
// ============================================================================

void write_sbox_entry_json(
    std::ostream& os,
    std::string_view name,
    const analysis::Sbox256& sbox,
    bool trailing_comma) {
    const auto m = analysis::analyze_sbox(sbox);
    const auto ddt = analysis::compute_ddt(sbox);
    const auto lat = analysis::compute_lat(sbox);

    std::map<std::uint16_t, std::size_t> ddt_hist;
    for (std::size_t dx = 1; dx < 256; ++dx) {
        for (std::size_t dy = 0; dy < 256; ++dy) {
            ++ddt_hist[ddt[dx][dy]];
        }
    }

    std::map<std::int32_t, std::size_t> lat_abs_hist;
    for (std::size_t a = 0; a < 256; ++a) {
        for (std::size_t b = 1; b < 256; ++b) {
            ++lat_abs_hist[std::abs(static_cast<std::int32_t>(lat[a][b]))];
        }
    }

    os << "  \"" << name << "\": {\n";
    os << "    \"is_bijective\": " << (m.is_bijective ? "true" : "false") << ",\n";
    os << "    \"fixed_points\": " << m.fixed_points << ",\n";
    os << "    \"opposite_fixed_points\": " << m.opposite_fixed_points << ",\n";
    os << "    \"differential_uniformity\": " << m.differential_uniformity << ",\n";
    os << "    \"max_diff_prob\": " << std::fixed << std::setprecision(8) << m.max_diff_prob << ",\n";
    os << "    \"ddt_nonzero_entries\": " << m.ddt_nonzero_entries << ",\n";
    os << "    \"max_walsh\": " << m.max_walsh << ",\n";
    os << "    \"max_lat_abs\": " << m.max_lat_abs << ",\n";
    os << "    \"max_linear_bias\": " << std::fixed << std::setprecision(8) << m.max_linear_bias << ",\n";
    os << "    \"nonlinearity\": " << m.nonlinearity << ",\n";
    os << "    \"min_algebraic_degree\": " << static_cast<unsigned>(m.min_algebraic_degree) << ",\n";
    os << "    \"max_algebraic_degree\": " << static_cast<unsigned>(m.max_algebraic_degree) << ",\n";

    os << "    \"coord_degrees\": [";
    for (std::size_t i = 0; i < 8; ++i) {
        os << static_cast<unsigned>(m.coord_degrees[i]) << (i + 1 < 8 ? ", " : "");
    }
    os << "],\n";

    os << "    \"sac_mean\": " << std::fixed << std::setprecision(6) << m.sac_mean << ",\n";
    os << "    \"sac_max_deviation\": " << std::fixed << std::setprecision(6) << m.sac_max_deviation << ",\n";

    os << "    \"ddt_histogram\": {";
    for (auto it = ddt_hist.begin(); it != ddt_hist.end(); ++it) {
        if (it != ddt_hist.begin()) os << ", ";
        os << "\"" << it->first << "\": " << it->second;
    }
    os << "},\n";

    os << "    \"lat_abs_histogram\": {";
    for (auto it = lat_abs_hist.begin(); it != lat_abs_hist.end(); ++it) {
        if (it != lat_abs_hist.begin()) os << ", ";
        os << "\"" << it->first << "\": " << it->second;
    }
    os << "},\n";

    os << "    \"sac_matrix\": [\n";
    for (std::size_t r = 0; r < 8; ++r) {
        os << "      [";
        for (std::size_t c = 0; c < 8; ++c) {
            os << std::fixed << std::setprecision(6) << m.sac_matrix[r][c]
               << (c + 1 < 8 ? ", " : "");
        }
        os << "]" << (r + 1 < 8 ? ",\n" : "\n");
    }
    os << "    ]\n";
    os << "  }" << (trailing_comma ? ",\n" : "\n");
}

void export_sbox_metrics(const fs::path& out_dir) {
    auto os = open_text_file(out_dir / "sbox_metrics.json");
    os << "{\n";
    write_sbox_entry_json(os, "AES", aes::kSbox, true);
    write_sbox_entry_json(os, "AES_Inv", aes::kInvSbox, true);
    write_sbox_entry_json(os, "Kuznyechik", kuznyechik::kPi, true);
    write_sbox_entry_json(os, "Kuznyechik_Inv", kuznyechik::kInvPi, false);
    os << "}\n";
}

// ============================================================================
// 2. Пороундовый лавинный эффект, матрицы SAC (128x128) и BIC
// ============================================================================

void write_avalanche_rows(
    std::ostream& os,
    std::string_view cipher_label,
    const std::vector<analysis::AvalancheRoundStats>& stats) {
    for (const auto& s : stats) {
        os << cipher_label << "," << s.round << "," << s.trials << ","
           << std::fixed << std::setprecision(6)
           << s.mean_bits << "," << s.mean_ratio << "," << s.std_dev_bits << ","
           << s.min_bits << "," << s.max_bits << "\n";
    }
}

void export_sac_matrix_csv(const fs::path& path, const analysis::SacResult& sac) {
    auto os = open_text_file(path);
    os << std::fixed << std::setprecision(6);
    for (std::size_t i = 0; i < analysis::kBlockBits; ++i) {
        for (std::size_t j = 0; j < analysis::kBlockBits; ++j) {
            os << sac.matrix[i][j] << (j + 1 < analysis::kBlockBits ? "," : "");
        }
        os << "\n";
    }
}

void export_avalanche_sac_bic(const fs::path& out_dir, bool quick) {
    const Bytes key16 = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes key32 = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    auto aes128 = make_fast_aes(aes::AesKeySize::Bits128, key16);
    auto aes256 = make_fast_aes(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    const std::size_t pt_trials = quick ? 1'000 : 10'000;
    const std::size_t key_trials = quick ? 300 : 2'000;
    const std::size_t sac_trials = quick ? 128 : 512;
    const std::size_t bic_trials = quick ? 1'024 : 4'096;

    // Plaintext avalanche (r = 1..R_max)
    {
        auto os = open_text_file(out_dir / "avalanche_plaintext.csv");
        os << "cipher,round,trials,mean_bits,mean_ratio,std_dev_bits,min_bits,max_bits\n";
        write_avalanche_rows(os, "AES-128",
                             analysis::measure_plaintext_avalanche(*aes128, pt_trials, false, 0xA101ULL));
        write_avalanche_rows(os, "AES-256",
                             analysis::measure_plaintext_avalanche(*aes256, pt_trials, false, 0xA102ULL));
        write_avalanche_rows(os, "Kuznyechik",
                             analysis::measure_plaintext_avalanche(kuz, pt_trials, false, 0xA103ULL));
    }

    // Key avalanche (r = 1..R_max)
    {
        auto aes128_k = make_fast_aes(aes::AesKeySize::Bits128, key16);
        auto aes256_k = make_fast_aes(aes::AesKeySize::Bits256, key32);
        kuznyechik::KuznyechikLsx kuz_k(key32);

        auto os = open_text_file(out_dir / "avalanche_key.csv");
        os << "cipher,round,trials,mean_bits,mean_ratio,std_dev_bits,min_bits,max_bits\n";
        write_avalanche_rows(os, "AES-128",
                             analysis::measure_key_avalanche(*aes128_k, key_trials, false, 0xA201ULL));
        write_avalanche_rows(os, "AES-256",
                             analysis::measure_key_avalanche(*aes256_k, key_trials, false, 0xA202ULL));
        write_avalanche_rows(os, "Kuznyechik",
                             analysis::measure_key_avalanche(kuz_k, key_trials, false, 0xA203ULL));
    }

    // Матрицы SAC 128x128: раунд 1, раунд 2 и полный шифр для AES-256 и Кузнечика
    {
        auto summary = open_text_file(out_dir / "sac_summary.csv");
        summary << "cipher,round,trials_per_bit,mean_prob,max_deviation,rmse_from_half,matrix_file\n";
        summary << std::fixed << std::setprecision(6);

        struct SacJob {
            const IBlockCipher* cipher;
            std::string label;
            std::string slug;
            std::size_t round;
            std::uint64_t seed;
        };

        const std::vector<SacJob> jobs = {
            {aes256.get(), "AES-256", "aes256", 1, 0x5AC1ULL},
            {aes256.get(), "AES-256", "aes256", 2, 0x5AC2ULL},
            {aes256.get(), "AES-256", "aes256", 14, 0x5AC3ULL},
            {&kuz, "Kuznyechik", "kuznyechik", 1, 0x5AC4ULL},
            {&kuz, "Kuznyechik", "kuznyechik", 2, 0x5AC5ULL},
            {&kuz, "Kuznyechik", "kuznyechik", 9, 0x5AC6ULL}
        };

        for (const auto& job : jobs) {
            const auto res = analysis::measure_sac_matrix(
                *job.cipher, job.round, sac_trials, false, job.seed);
            const std::string fname = "sac_" + job.slug + "_r" + std::to_string(job.round) + ".csv";
            export_sac_matrix_csv(out_dir / fname, res);
            summary << job.label << "," << res.round << "," << res.trials_per_bit << ","
                    << res.mean_prob << "," << res.max_deviation << "," << res.rmse_from_half
                    << "," << fname << "\n";
        }
    }

    // BIC (независимость пар выходных бит): r = 1, 2, полный шифр
    {
        auto os = open_text_file(out_dir / "bic_summary.csv");
        os << "cipher,round,trials,active_output_bits,evaluated_pairs,mean_abs_corr,max_abs_corr,rms_corr\n";
        os << std::fixed << std::setprecision(6);

        auto record_bic = [&](std::string_view label, const IBlockCipher& c,
                              std::size_t round, std::uint64_t seed) {
            const auto b = analysis::measure_bic(c, round, bic_trials, 0, false, seed);
            os << label << "," << b.round << "," << b.trials << ","
               << b.active_output_bits << "," << b.evaluated_pairs << ","
               << b.mean_abs_corr << "," << b.max_abs_corr << "," << b.rms_corr << "\n";
        };

        record_bic("AES-128", *aes128, 1, 0xB101ULL);
        record_bic("AES-128", *aes128, 2, 0xB102ULL);
        record_bic("AES-128", *aes128, 10, 0xB103ULL);

        record_bic("AES-256", *aes256, 1, 0xB201ULL);
        record_bic("AES-256", *aes256, 2, 0xB202ULL);
        record_bic("AES-256", *aes256, 14, 0xB203ULL);

        record_bic("Kuznyechik", kuz, 1, 0xB301ULL);
        record_bic("Kuznyechik", kuz, 2, 0xB302ULL);
        record_bic("Kuznyechik", kuz, 9, 0xB303ULL);
    }
}

// ============================================================================
// 3. Распространение ошибок и детектирование искажений в AEAD
// ============================================================================

void export_error_propagation(const fs::path& out_dir, bool quick) {
    const Bytes key32 = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    auto aes256 = make_fast_aes(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    const std::size_t trials = quick ? 100 : 500;
    const analysis::ErrorPropagationConfig cfg_iv16{
        .num_blocks = 8,
        .target_block = 2,
        .num_trials = trials,
        .iv_blocks = 1,
        .seed = 0xE770'1000ULL
    };

    auto ep_os = open_text_file(out_dir / "error_propagation.csv");
    ep_os << "cipher,mode,iv_blocks,target_block,block_index,is_aead,auth_rejections,"
          << "trials,mean_flipped_bits,min_flipped_bits,max_flipped_bits\n";
    ep_os << std::fixed << std::setprecision(4);

    auto write_reports = [&](std::string_view label,
                             const std::vector<analysis::ErrorPropagationResult>& list) {
        for (const auto& rep : list) {
            for (const auto& blk : rep.per_block) {
                ep_os << label << "," << rep.mode_name << "," << rep.iv_blocks << ","
                      << rep.target_block << "," << blk.block_index << ","
                      << (rep.is_aead ? 1 : 0) << "," << rep.auth_rejections << ","
                      << rep.trials << "," << blk.mean_flipped_bits << ","
                      << blk.min_flipped_bits << "," << blk.max_flipped_bits << "\n";
            }
        }
    };

    write_reports("AES-256", analysis::measure_all_modes_error_propagation(*aes256, cfg_iv16));
    write_reports("Kuznyechik", analysis::measure_all_modes_error_propagation(kuz, cfg_iv16));

    // Дополнительно: 32-байтный сдвиговый регистр ГОСТ Р 34.13-2015 (m = 2n) для CBC и CFB
    const analysis::ErrorPropagationConfig cfg_iv32{
        .num_blocks = 8,
        .target_block = 2,
        .num_trials = trials,
        .iv_blocks = 2,
        .seed = 0xE770'2000ULL
    };
    write_reports("Kuznyechik", {
        analysis::measure_error_propagation(kuz, analysis::CipherMode::Cbc, cfg_iv32),
        analysis::measure_error_propagation(kuz, analysis::CipherMode::Cfb, cfg_iv32)
    });

    // Детектирование искажения каждого поля AEAD (CT / Tag / AAD / IV)
    auto aead_os = open_text_file(out_dir / "aead_tamper.csv");
    aead_os << "cipher,mode,trials,ct_flip_rejected,tag_flip_rejected,aad_flip_rejected,iv_flip_rejected\n";
    for (const auto& [label, cipher_ptr] :
         std::vector<std::pair<std::string_view, const IBlockCipher*>>{
             {"AES-256", aes256.get()}, {"Kuznyechik", &kuz}}) {
        for (auto mode : {analysis::CipherMode::Gcm, analysis::CipherMode::Mgm}) {
            const auto rep = analysis::measure_aead_tamper_detection(*cipher_ptr, mode, trials, 128, 32);
            aead_os << label << "," << rep.mode_name << "," << rep.trials << ","
                    << rep.ct_flip_rejected << "," << rep.tag_flip_rejected << ","
                    << rep.aad_flip_rejected << "," << rep.iv_flip_rejected << "\n";
        }
    }
}

// ============================================================================
// 4. Сводка PoC-атак на режимы и парной интегральной (Square) атаки
// ============================================================================

void export_attacks_summary(const fs::path& out_dir, bool quick) {
    const Bytes key16 = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes key32 = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");

    auto aes128 = make_fast_aes(aes::AesKeySize::Bits128, key16);
    auto aes256 = make_fast_aes(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    auto os = open_text_file(out_dir / "attacks_summary.json");
    os << "{\n";

    // --- 4.1 PoC-атаки на режимы работы (AES-256 и Кузнечик) ---
    os << "  \"mode_attacks\": {\n";
    const Bytes iv = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Block128 ctr_iv = hex_to_block("1234567890abcdef0000000000000001");
    const Bytes p1 = str_to_bytes("PUBLIC_HEADER: transfer_limit=1000; currency=RUB; status=OK");
    const Bytes p2 = str_to_bytes("SECRET_TOKEN: api_key=9f8e7d6c5b4a3210; role=administrator");
    const Bytes cbc_msg = str_to_bytes("user=pavel_0001;comment=padding;role=guest;ok=1;");
    const Bytes oracle_msg = str_to_bytes("Confidential payload for CBC Padding Oracle PoC!");
    const modes::ModeConfig pkcs7_cfg{modes::PaddingScheme::Pkcs7, 1, kBlockSize};

    const std::vector<std::pair<std::string_view, const IBlockCipher*>> pair = {
        {"AES-256", aes256.get()},
        {"Kuznyechik", &kuz}
    };

    for (std::size_t idx = 0; idx < pair.size(); ++idx) {
        const auto [label, c] = pair[idx];

        const Bytes c1 = modes::ctr_crypt(*c, p1, ctr_iv);
        const Bytes c2 = modes::ctr_crypt(*c, p2, ctr_iv);
        const auto ctr_res = attacks::ctr_nonce_reuse_attack(p1, c1, c2);
        const bool ctr_ok = (ctr_res.recovered_plaintext == p2);

        const Bytes cbc_ct = modes::cbc_encrypt(*c, cbc_msg, iv, pkcs7_cfg);
        const auto bf_res = attacks::cbc_bit_flip_attack(
            iv, cbc_ct, 37, str_to_bytes("guest"), str_to_bytes("admin"));
        const Bytes bf_dec = modes::cbc_decrypt(
            *c, bf_res.modified_ciphertext, bf_res.modified_iv, pkcs7_cfg);
        const bool bf_ok = (bytes_to_str(bf_dec).substr(32, 16) == "role=admin;ok=1;");

        const Bytes oracle_ct = modes::cbc_encrypt(*c, oracle_msg, iv, pkcs7_cfg);
        const auto oracle = attacks::make_cbc_padding_oracle(*c);
        const auto po_t0 = std::chrono::steady_clock::now();
        const auto po_res = attacks::cbc_padding_oracle_attack(iv, oracle_ct, oracle);
        const auto po_t1 = std::chrono::steady_clock::now();
        const double po_ms = std::chrono::duration<double, std::milli>(po_t1 - po_t0).count();
        const bool po_ok = (po_res.recovered_plaintext == oracle_msg);

        os << "    \"" << label << "\": {\n";
        os << "      \"ctr_nonce_reuse_recovered\": " << (ctr_ok ? "true" : "false") << ",\n";
        os << "      \"cbc_bit_flip_succeeded\": " << (bf_ok ? "true" : "false") << ",\n";
        os << "      \"cbc_padding_oracle\": {\n";
        os << "        \"recovered\": " << (po_ok ? "true" : "false") << ",\n";
        os << "        \"plaintext_bytes\": " << oracle_msg.size() << ",\n";
        os << "        \"ciphertext_blocks\": " << po_res.block_queries.size() << ",\n";
        os << "        \"total_queries\": " << po_res.total_queries << ",\n";
        os << "        \"queries_per_byte\": " << std::fixed << std::setprecision(2)
           << (static_cast<double>(po_res.total_queries) /
               static_cast<double>(po_res.block_queries.size() * kBlockSize)) << ",\n";
        os << "        \"elapsed_ms\": " << std::fixed << std::setprecision(3) << po_ms << "\n";
        os << "      }\n";
        os << "    }" << (idx + 1 < pair.size() ? ",\n" : "\n");
    }
    os << "  },\n";

    // --- 4.2 Глубина интегрального отличителя (AES: 3 раунда vs Кузнечик: 2 раунда) ---
    os << "  \"integral_distinguisher\": {\n";
    os << "    \"AES-128\": [\n";
    for (std::size_t r = 1; r <= 4; ++r) {
        const bool omit_lin = (r == 4);
        const auto chk = attacks::check_integral_balance(*aes128, r, omit_lin, 0, 0xD100ULL + r);
        os << "      {\"round\": " << r << ", \"balanced_bytes\": " << chk.balanced_bytes
           << ", \"all_balanced\": " << (chk.all_balanced ? "true" : "false") << "}"
           << (r < 4 ? ",\n" : "\n");
    }
    os << "    ],\n";
    os << "    \"Kuznyechik\": [\n";
    for (std::size_t r = 1; r <= 3; ++r) {
        const auto chk = attacks::check_integral_balance(kuz, r, false, 0, 0xD200ULL + r);
        os << "      {\"round\": " << r << ", \"balanced_bytes\": " << chk.balanced_bytes
           << ", \"all_balanced\": " << (chk.all_balanced ? "true" : "false") << "}"
           << (r < 3 ? ",\n" : "\n");
    }
    os << "    ]\n";
    os << "  },\n";

    // --- 4.3 Парная Square-атака на серии случайных ключей ---
    const std::size_t sq_trials = quick ? 5 : 20;
    std::mt19937_64 rng(0x5041'2026ULL);

    std::size_t aes_ok = 0;
    std::size_t aes_sets_sum = 0, aes_sets_min = 999, aes_sets_max = 0;
    std::size_t aes_pt_sum = 0, aes_sbox_sum = 0;
    double aes_ms_sum = 0.0;

    for (std::size_t t = 0; t < sq_trials; ++t) {
        const Bytes key = make_random_bytes(rng, 16);
        auto c = make_fast_aes(aes::AesKeySize::Bits128, key);
        const auto t0 = std::chrono::steady_clock::now();
        const auto res = attacks::square_attack_aes128_4r(*c, 8, 0xF100ULL + t);
        const auto t1 = std::chrono::steady_clock::now();

        if (res.success && res.recovered_master_key == key) {
            ++aes_ok;
        }
        aes_sets_sum += res.lambda_sets_used;
        aes_sets_min = std::min(aes_sets_min, res.lambda_sets_used);
        aes_sets_max = std::max(aes_sets_max, res.lambda_sets_used);
        aes_pt_sum += res.chosen_plaintexts;
        aes_sbox_sum += res.sbox_evals;
        aes_ms_sum += std::chrono::duration<double, std::milli>(t1 - t0).count();
    }

    std::size_t kuz_ok = 0;
    std::size_t kuz_sets_sum = 0, kuz_sets_min = 999, kuz_sets_max = 0;
    std::size_t kuz_pt_sum = 0, kuz_sbox_sum = 0;
    double kuz_ms_sum = 0.0;

    for (std::size_t t = 0; t < sq_trials; ++t) {
        const Bytes key = make_random_bytes(rng, 32);
        kuznyechik::KuznyechikRef ref(key);
        kuznyechik::KuznyechikLsx c(key);
        const auto t0 = std::chrono::steady_clock::now();
        const auto res = attacks::square_attack_kuznyechik_3r(c, 8, 0xF200ULL + t);
        const auto t1 = std::chrono::steady_clock::now();

        if (res.success && res.recovered_k4 == ref.round_keys()[3]) {
            ++kuz_ok;
        }
        kuz_sets_sum += res.lambda_sets_used;
        kuz_sets_min = std::min(kuz_sets_min, res.lambda_sets_used);
        kuz_sets_max = std::max(kuz_sets_max, res.lambda_sets_used);
        kuz_pt_sum += res.chosen_plaintexts;
        kuz_sbox_sum += res.sbox_evals;
        kuz_ms_sum += std::chrono::duration<double, std::milli>(t1 - t0).count();
    }

    const double d_trials = static_cast<double>(sq_trials);
    os << "  \"square_attacks\": {\n";
    os << "    \"AES-128-4r\": {\n";
    os << "      \"trials\": " << sq_trials << ",\n";
    os << "      \"successes\": " << aes_ok << ",\n";
    os << "      \"mean_lambda_sets\": " << std::fixed << std::setprecision(2)
       << (static_cast<double>(aes_sets_sum) / d_trials) << ",\n";
    os << "      \"min_lambda_sets\": " << aes_sets_min << ",\n";
    os << "      \"max_lambda_sets\": " << aes_sets_max << ",\n";
    os << "      \"mean_chosen_plaintexts\": " << std::fixed << std::setprecision(1)
       << (static_cast<double>(aes_pt_sum) / d_trials) << ",\n";
    os << "      \"mean_sbox_evals\": " << std::fixed << std::setprecision(1)
       << (static_cast<double>(aes_sbox_sum) / d_trials) << ",\n";
    os << "      \"mean_elapsed_ms\": " << std::fixed << std::setprecision(3)
       << (aes_ms_sum / d_trials) << "\n";
    os << "    },\n";
    os << "    \"Kuznyechik-3r\": {\n";
    os << "      \"trials\": " << sq_trials << ",\n";
    os << "      \"successes\": " << kuz_ok << ",\n";
    os << "      \"mean_lambda_sets\": " << std::fixed << std::setprecision(2)
       << (static_cast<double>(kuz_sets_sum) / d_trials) << ",\n";
    os << "      \"min_lambda_sets\": " << kuz_sets_min << ",\n";
    os << "      \"max_lambda_sets\": " << kuz_sets_max << ",\n";
    os << "      \"mean_chosen_plaintexts\": " << std::fixed << std::setprecision(1)
       << (static_cast<double>(kuz_pt_sum) / d_trials) << ",\n";
    os << "      \"mean_sbox_evals\": " << std::fixed << std::setprecision(1)
       << (static_cast<double>(kuz_sbox_sum) / d_trials) << ",\n";
    os << "      \"mean_elapsed_ms\": " << std::fixed << std::setprecision(3)
       << (kuz_ms_sum / d_trials) << "\n";
    os << "    }\n";
    os << "  }\n";
    os << "}\n";
}

// ============================================================================
// 5. Генерация потоков шифртекста на вырожденных входах для NIST SP 800-22
// ============================================================================

void export_nist_streams(const fs::path& out_dir, bool quick) {
    const fs::path streams_dir = out_dir / "nist_streams";
    fs::create_directories(streams_dir);

    // 131 072 байта = 1 048 576 бит (стандартная длина 1 Мбит для NIST SP 800-22)
    const std::size_t stream_bytes = quick ? (16 * 1024) : (128 * 1024);

    // 3 типа вырожденных входных данных:
    //   1) all_zeros   — полностью нулевой буфер (выявляет утечку повторов в ECB)
    //   2) counter     — инкрементный 64-битный счетчик по 16-байтным блокам (тестирует сам примитив в ECB)
    //   3) low_entropy — повторяющийся короткий паттерн с 1 активным битом на блок
    Bytes zeros_in(stream_bytes, 0x00u);

    Bytes counter_in(stream_bytes, 0x00u);
    for (std::size_t blk = 0; blk < stream_bytes / kBlockSize; ++blk) {
        const std::uint64_t v = static_cast<std::uint64_t>(blk);
        for (std::size_t b = 0; b < 8; ++b) {
            counter_in[blk * kBlockSize + 8 + b] =
                static_cast<std::uint8_t>((v >> (56 - 8 * b)) & 0xffu);
        }
    }

    Bytes low_ent_in(stream_bytes, 0x00u);
    for (std::size_t blk = 0; blk < stream_bytes / kBlockSize; ++blk) {
        low_ent_in[blk * kBlockSize + (blk % kBlockSize)] =
            static_cast<std::uint8_t>(1u << (blk % 8));
    }

    const std::vector<std::pair<std::string, const Bytes*>> inputs = {
        {"all_zeros", &zeros_in},
        {"counter", &counter_in},
        {"low_entropy", &low_ent_in}
    };

    const Bytes key32 = hex_to_bytes(
        "603deb1015ca71be2b73aef0857d7781"
        "1f352c073b6108d72d9810a30914dff4");
    const Bytes iv16 = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Bytes gcm_iv = hex_to_bytes("cafebabefacedbaddecaf888");
    const Bytes mgm_nonce = hex_to_bytes("1122334455667700ffeeddccbbaa9988");
    const Block128 ctr_iv = hex_to_block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const Bytes aad = str_to_bytes("nist_sp800_22_aad_header");
    const modes::ModeConfig no_pad{modes::PaddingScheme::None, 1, kBlockSize};

    auto aes256 = make_fast_aes(aes::AesKeySize::Bits256, key32);
    kuznyechik::KuznyechikLsx kuz(key32);

    const std::vector<std::pair<std::string, const IBlockCipher*>> ciphers = {
        {"aes256", aes256.get()},
        {"kuznyechik", &kuz}
    };

    const std::array<std::string_view, 7> mode_names = {
        "ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "mgm"
    };

    auto manifest = open_text_file(streams_dir / "manifest.csv");
    manifest << "filename,cipher,mode,input_type,size_bytes\n";

    for (const auto& [c_slug, cipher] : ciphers) {
        for (const auto mode_name : mode_names) {
            for (const auto& [in_slug, in_buf] : inputs) {
                Bytes ct;
                if (mode_name == "ecb") {
                    ct = modes::ecb_encrypt(*cipher, *in_buf, no_pad);
                } else if (mode_name == "cbc") {
                    ct = modes::cbc_encrypt(*cipher, *in_buf, iv16, no_pad);
                } else if (mode_name == "cfb") {
                    ct = modes::cfb_encrypt(*cipher, *in_buf, iv16, no_pad);
                } else if (mode_name == "ofb") {
                    ct = modes::ofb_crypt(*cipher, *in_buf, iv16, no_pad);
                } else if (mode_name == "ctr") {
                    ct = modes::ctr_crypt(*cipher, *in_buf, ctr_iv, no_pad);
                } else if (mode_name == "gcm") {
                    ct = modes::gcm_encrypt(*cipher, *in_buf, gcm_iv, aad).ciphertext;
                } else if (mode_name == "mgm") {
                    ct = modes::mgm_encrypt(*cipher, *in_buf, mgm_nonce, aad).ciphertext;
                }

                const std::string fname =
                    c_slug + "_" + std::string(mode_name) + "_" + in_slug + ".bin";
                write_binary_file(streams_dir / fname, ct);
                manifest << fname << "," << c_slug << "," << mode_name << ","
                         << in_slug << "," << ct.size() << "\n";
            }
        }
    }
}

// ============================================================================
// 6. Режим шифрования сырого файла (для ecb_bmp_demo.py)
// ============================================================================

void run_encrypt_file_mode(const RunConfig& cfg) {
    const Bytes key32 = hex_to_bytes(
        "8899aabbccddeeff0011223344556677"
        "fedcba98765432100123456789abcdef");
    const Bytes iv16 = hex_to_bytes("000102030405060708090a0b0c0d0e0f");
    const Block128 ctr_iv = hex_to_block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    std::unique_ptr<IBlockCipher> cipher;
    if (cfg.cipher_name == "aes256") {
        cipher = make_fast_aes(aes::AesKeySize::Bits256, key32);
    } else if (cfg.cipher_name == "kuznyechik") {
        cipher = std::make_unique<kuznyechik::KuznyechikLsx>(key32);
    } else {
        throw std::invalid_argument("Unsupported --cipher (use aes256 or kuznyechik)");
    }

    const Bytes data = read_binary_file(cfg.input_file);
    const modes::PaddingScheme pad = (data.size() % kBlockSize == 0)
        ? modes::PaddingScheme::None
        : modes::PaddingScheme::Pkcs7;
    const modes::ModeConfig mode_cfg{pad, 1, kBlockSize};

    Bytes out;
    if (cfg.mode_name == "ecb") {
        out = modes::ecb_encrypt(*cipher, data, mode_cfg);
    } else if (cfg.mode_name == "cbc") {
        out = modes::cbc_encrypt(*cipher, data, iv16, mode_cfg);
    } else if (cfg.mode_name == "ctr") {
        out = modes::ctr_crypt(*cipher, data, ctr_iv, mode_cfg);
    } else {
        throw std::invalid_argument("Unsupported --mode (use ecb, cbc, or ctr)");
    }

    write_binary_file(cfg.output_file, out);
}

RunConfig parse_args(int argc, char** argv) {
    RunConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto next_val = [&](std::string_view flag) -> std::string {
            if (i + 1 >= argc) {
                throw std::invalid_argument("Missing value for " + std::string(flag));
            }
            return argv[++i];
        };

        if (arg == "--out-dir") {
            cfg.out_dir = next_val(arg);
        } else if (arg == "--quick") {
            cfg.quick = true;
        } else if (arg == "--encrypt-file") {
            cfg.encrypt_file_mode = true;
            cfg.input_file = next_val(arg);
        } else if (arg == "--output-file") {
            cfg.output_file = next_val(arg);
        } else if (arg == "--cipher") {
            cfg.cipher_name = next_val(arg);
        } else if (arg == "--mode") {
            cfg.mode_name = next_val(arg);
        } else if (arg == "--help" || arg == "-h") {
            std::cout
                << "Usage:\n"
                << "  crypto_bench_experiments [--out-dir results] [--quick]\n"
                << "  crypto_bench_experiments --encrypt-file IN --output-file OUT "
                   "--cipher aes256|kuznyechik --mode ecb|cbc|ctr\n";
            std::exit(0);
        } else {
            throw std::invalid_argument("Unknown argument: " + std::string(arg));
        }
    }
    return cfg;
}

}  // namespace

}  // namespace crypto_bench::apps

int main(int argc, char** argv) {
    try {
        const auto cfg = crypto_bench::apps::parse_args(argc, argv);
        if (cfg.encrypt_file_mode) {
            if (cfg.output_file.empty()) {
                throw std::invalid_argument("--output-file is required with --encrypt-file");
            }
            crypto_bench::apps::run_encrypt_file_mode(cfg);
            return 0;
        }

        const auto t_start = std::chrono::steady_clock::now();
        fs::create_directories(cfg.out_dir);

        std::cout << "[1/5] Exporting S-box metrics (DDT, LAT, ANF, SAC)...\n";
        crypto_bench::apps::export_sbox_metrics(cfg.out_dir);

        std::cout << "[2/5] Exporting Avalanche, SAC (128x128), and BIC...\n";
        crypto_bench::apps::export_avalanche_sac_bic(cfg.out_dir, cfg.quick);

        std::cout << "[3/5] Exporting Error Propagation and AEAD tamper reports...\n";
        crypto_bench::apps::export_error_propagation(cfg.out_dir, cfg.quick);

        std::cout << "[4/5] Exporting Mode PoC and Integral (Square) attacks...\n";
        crypto_bench::apps::export_attacks_summary(cfg.out_dir, cfg.quick);

        std::cout << "[5/5] Generating ciphertext streams for NIST SP 800-22...\n";
        crypto_bench::apps::export_nist_streams(cfg.out_dir, cfg.quick);

        const auto t_end = std::chrono::steady_clock::now();
        const double sec = std::chrono::duration<double>(t_end - t_start).count();
        std::cout << "Done in " << std::fixed << std::setprecision(2) << sec
                  << " s. Output directory: " << fs::absolute(cfg.out_dir) << "\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
