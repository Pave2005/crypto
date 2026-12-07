#!/usr/bin/env python3
"""Генерация графиков, тепловых карт и сводных таблиц для отчета по данным из results/."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

sns.set_theme(style="whitegrid", context="notebook")

MIB = 1024.0 * 1024.0


def load_benchmarks_df(path: Path) -> pd.DataFrame:
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries = raw.get("benchmarks", [])

    # При --benchmark_repetitions выбираем median (устойчив к выбросам); иначе raw iteration
    has_median = any(e.get("aggregate_name") == "median" for e in entries)
    selected = (
        [e for e in entries if e.get("aggregate_name") == "median"]
        if has_median
        else [e for e in entries if e.get("run_type") == "iteration"]
    )

    cv_map = {
        e.get("run_name", e["name"]): float(e.get("real_time", 0.0))
        for e in entries
        if e.get("aggregate_name") == "cv"
    }

    rows = []
    for e in selected:
        run_name = str(e.get("run_name", e["name"]))
        clean_name = run_name.removesuffix("/real_time")
        parts = clean_name.split("/")
        time_unit = e.get("time_unit", "ns")
        real_time = float(e.get("real_time", 0.0))
        scale_to_ns = {"ns": 1.0, "us": 1e3, "ms": 1e6, "s": 1e9}.get(time_unit, 1.0)
        bps = float(e.get("bytes_per_second", 0.0))

        rows.append(
            {
                "run_name": run_name,
                "group": parts[0] if len(parts) > 0 else "",
                "parts": parts,
                "time_ns": real_time * scale_to_ns,
                "mib_per_s": bps / MIB,
                "cv_pct": cv_map.get(run_name, float("nan")) * 100.0,
            }
        )
    return pd.DataFrame(rows)


def plot_primitives(bm: pd.DataFrame, fig_dir: Path) -> pd.DataFrame:
    order = [
        "AES-128-Ref",
        "AES-256-Ref",
        "Kuznyechik-Ref",
        "AES-128-TTable",
        "AES-256-TTable",
        "Kuznyechik-LSX",
        "AES-128-ARMv8",
        "AES-256-ARMv8",
        "Kuznyechik-CT",
    ]
    ks = bm[bm["group"] == "KeySchedule"].copy()
    ks["cipher"] = ks["parts"].apply(lambda p: p[1])
    ks = ks.set_index("cipher").reindex([c for c in order if c in set(ks["cipher"])]).reset_index()

    blk = bm[bm["group"].isin(["BlockEnc", "BatchEnc256"])].copy()
    blk["cipher"] = blk["parts"].apply(lambda p: p[1])
    blk["kind"] = blk["group"].map({"BlockEnc": "1 блок (16 Б)", "BatchEnc256": "Пакет 256 блоков (4 КБ)"})

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 5.6), dpi=200)

    colors = ["#4c72b0" if "AES" in c else "#dd8452" for c in ks["cipher"]]
    bars = ax1.barh(ks["cipher"], ks["time_ns"], color=colors)
    ax1.set_xscale("log")
    ax1.invert_yaxis()
    ax1.set_xlabel("Время Key Schedule, нс (лог. шкала)")
    ax1.set_title("Стоимость развертывания ключей (Key Schedule)", fontweight="bold")
    for bar, val in zip(bars, ks["time_ns"]):
        ax1.text(val * 1.08, bar.get_y() + bar.get_height() / 2, f"{val:.1f} нс", va="center", fontsize=8.5)
    ax1.set_xlim(right=float(ks["time_ns"].max()) * 2.4)

    piv = blk.pivot(index="cipher", columns="kind", values="mib_per_s").reindex(ks["cipher"])
    y = np.arange(len(piv.index))
    h = 0.38
    ax2.barh(y - h / 2, piv["1 блок (16 Б)"], height=h, label="1 блок (16 Б)", color="#4c72b0")
    ax2.barh(y + h / 2, piv["Пакет 256 блоков (4 КБ)"], height=h, label="Пакет 256 блоков (4 КБ)", color="#55a868")
    ax2.set_yticks(y)
    ax2.set_yticklabels(piv.index)
    ax2.invert_yaxis()
    ax2.set_xscale("log")
    ax2.set_xlabel("Пропускная способность, MiB/s (лог. шкала)")
    ax2.set_title("Шифрование: одиночный блок vs пакет (SIMD-конвейер)", fontweight="bold")
    ax2.legend(loc="lower right")

    plt.tight_layout()
    fig.savefig(fig_dir / "fig01_key_schedule_and_primitives.png", dpi=220)
    plt.close(fig)

    summary = piv.copy()
    summary.insert(0, "KeySchedule_ns", ks.set_index("cipher")["time_ns"])
    return summary.reset_index()


def plot_buffer_sweep(bm: pd.DataFrame, fig_dir: Path) -> None:
    sub = bm[bm["group"] == "BufferSweep"].copy()
    if sub.empty:
        return
    sub["mode"] = sub["parts"].apply(lambda p: p[1])
    sub["cipher"] = sub["parts"].apply(lambda p: p[2])
    sub["size_bytes"] = sub["parts"].apply(lambda p: int(p[3]))

    fig, axes = plt.subplots(1, 2, figsize=(14.5, 5.4), dpi=200, sharey=False)
    for ax, mode, title in zip(
        axes,
        ["CTR", "CBC_Enc"],
        ["Режим CTR (параллелизуемый поток)", "Режим CBC Encrypt (последовательная цепочка)"],
    ):
        df_m = sub[sub["mode"] == mode]
        for cipher, grp in df_m.groupby("cipher"):
            grp = grp.sort_values("size_bytes")
            ax.plot(grp["size_bytes"], grp["mib_per_s"], marker="o", linewidth=2, label=cipher)
        ax.set_xscale("log", base=2)
        ax.axvline(64 * 1024, color="gray", linestyle="--", linewidth=1, alpha=0.8)
        ax.text(64 * 1024 * 1.12, ax.get_ylim()[1] * 0.08, "L1d (64 КБ)", fontsize=8.5, color="gray")
        ax.axvline(4 * 1024 * 1024, color="dimgray", linestyle=":", linewidth=1.2, alpha=0.8)
        ax.text(4 * 1024 * 1024 * 0.35, ax.get_ylim()[1] * 0.16, "L2 (4 МБ)", fontsize=8.5, color="dimgray")
        ax.set_xlabel("Размер буфера, байт")
        ax.set_ylabel("Пропускная способность, MiB/s")
        ax.set_title(title, fontweight="bold")
        ax.legend(fontsize=8.5)

    plt.tight_layout()
    fig.savefig(fig_dir / "fig02_buffer_sweep.png", dpi=220)
    plt.close(fig)


def plot_modes_and_aead(bm: pd.DataFrame, fig_dir: Path) -> pd.DataFrame:
    modes_df = bm[bm["group"] == "Modes"].copy()
    aead_df = bm[bm["group"] == "AEAD"].copy()

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.5, 5.8), dpi=200)

    if not modes_df.empty:
        modes_df["mode"] = modes_df["parts"].apply(lambda p: p[1])
        modes_df["cipher"] = modes_df["parts"].apply(lambda p: p[2])
        modes_df["size"] = modes_df["parts"].apply(lambda p: int(p[3]))
        m1 = modes_df[modes_df["size"] == 1048576]
        sns.barplot(data=m1, x="mode", y="mib_per_s", hue="cipher", ax=ax1)
        ax1.set_title("Классические режимы работы (буфер 1 МБ)", fontweight="bold")
        ax1.set_xlabel("Режим")
        ax1.set_ylabel("Пропускная способность, MiB/s")
        ax1.tick_params(axis="x", rotation=25)
        ax1.legend(title="Шифр", fontsize=8.5)

    aead_table = pd.DataFrame()
    if not aead_df.empty:
        aead_df["mode"] = aead_df["parts"].apply(lambda p: p[1])
        aead_df["cipher"] = aead_df["parts"].apply(lambda p: p[2])
        aead_df["size"] = aead_df["parts"].apply(lambda p: int(p[3]))
        a64 = aead_df[aead_df["size"] == 65536]
        mode_order = ["CTR", "GCM_Enc", "GCM_Dec", "MGM_Enc", "MGM_Dec"]
        sns.barplot(data=a64, x="cipher", y="mib_per_s", hue="mode", hue_order=mode_order, ax=ax2)
        ax2.set_title("Накладные расходы AEAD: CTR vs GCM vs MGM (64 КБ)", fontweight="bold")
        ax2.set_xlabel("Реализация шифра")
        ax2.set_ylabel("Пропускная способность, MiB/s")
        ax2.tick_params(axis="x", rotation=15)
        ax2.legend(title="Режим", fontsize=8.5)

        aead_table = (
            aead_df[aead_df["size"].isin([65536, 1048576])]
            .pivot_table(index=["size", "cipher"], columns="mode", values="mib_per_s")
            .reindex(columns=mode_order)
            .reset_index()
        )

    plt.tight_layout()
    fig.savefig(fig_dir / "fig03_modes_and_aead.png", dpi=220)
    plt.close(fig)
    return aead_table


def plot_multithread(bm: pd.DataFrame, fig_dir: Path) -> None:
    sub = bm[bm["group"] == "Multithread"].copy()
    if sub.empty:
        return
    sub["mode"] = sub["parts"].apply(lambda p: p[1])
    sub["cipher"] = sub["parts"].apply(lambda p: p[2])
    sub["threads"] = sub["parts"].apply(lambda p: int(p[3]))

    ctr = sub[sub["mode"] == "CTR"].copy()
    base = ctr[ctr["threads"] == 1].set_index("cipher")["mib_per_s"]
    ctr["speedup"] = ctr.apply(lambda r: r["mib_per_s"] / base[r["cipher"]], axis=1)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.2), dpi=200)
    for cipher, grp in ctr.groupby("cipher"):
        grp = grp.sort_values("threads")
        ax1.plot(grp["threads"], grp["mib_per_s"], marker="o", linewidth=2, label=cipher)
        ax2.plot(grp["threads"], grp["speedup"], marker="s", linewidth=2, label=cipher)

    ax1.set_xticks([1, 2, 4, 8])
    ax1.set_xlabel("Число потоков")
    ax1.set_ylabel("Пропускная способность, MiB/s (Wall-Clock)")
    ax1.set_title("Многопоточный CTR (буфер 4 МБ): скорость", fontweight="bold")
    ax1.legend()

    ax2.plot([1, 2, 4, 8], [1, 2, 4, 8], linestyle="--", color="gray", label="Идеал (линейное)")
    ax2.set_xticks([1, 2, 4, 8])
    ax2.set_xlabel("Число потоков")
    ax2.set_ylabel("Ускорение S(p)")
    ax2.set_title("Многопоточный CTR (буфер 4 МБ): масштабирование", fontweight="bold")
    ax2.legend()

    plt.tight_layout()
    fig.savefig(fig_dir / "fig04_multithread_scaling.png", dpi=220)
    plt.close(fig)


def plot_avalanche(results_dir: Path, fig_dir: Path) -> None:
    pt_df = pd.read_csv(results_dir / "avalanche_plaintext.csv")
    key_df = pd.read_csv(results_dir / "avalanche_key.csv")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.2), dpi=200, sharey=True)
    for ax, df, title in [
        (ax1, pt_df, "Лавинный эффект по открытому тексту (1 бит)"),
        (ax2, key_df, "Лавинный эффект по ключу (1 бит)"),
    ]:
        for cipher, grp in df.groupby("cipher"):
            grp = grp.sort_values("round")
            ax.errorbar(
                grp["round"],
                grp["mean_bits"],
                yerr=grp["std_dev_bits"],
                marker="o",
                capsize=3,
                linewidth=2,
                label=cipher,
            )
        ax.axhline(64.0, color="black", linestyle="--", linewidth=1.2, label="Идеал (64 бита = 50%)")
        ax.set_xlabel("Номер раунда")
        ax.set_ylabel("Расстояние Хэмминга, бит (среднее ± СКО)")
        ax.set_title(title, fontweight="bold")
        ax.set_xticks(range(1, 15))
        ax.set_ylim(0, 82)
        ax.legend(loc="lower right")

    plt.tight_layout()
    fig.savefig(fig_dir / "fig05_avalanche_rounds.png", dpi=220)
    plt.close(fig)


def plot_sac_heatmaps(results_dir: Path, fig_dir: Path) -> None:
    summary = pd.read_csv(results_dir / "sac_summary.csv")
    specs = [
        ("AES-256", 1),
        ("AES-256", 2),
        ("AES-256", 14),
        ("Kuznyechik", 1),
        ("Kuznyechik", 2),
        ("Kuznyechik", 9),
    ]

    fig, axes = plt.subplots(2, 3, figsize=(14.5, 9.2), dpi=200)
    for ax, (cipher, rnd) in zip(axes.flat, specs):
        row = summary[(summary["cipher"] == cipher) & (summary["round"] == rnd)].iloc[0]
        mat = np.loadtxt(results_dir / str(row["matrix_file"]), delimiter=",")
        im = ax.imshow(mat, cmap="coolwarm", vmin=0.0, vmax=1.0, aspect="equal")
        ax.set_title(
            f"{cipher} — Раунд {rnd}\n(mean={row['mean_prob']:.3f}, RMSE={row['rmse_from_half']:.3f})",
            fontsize=10.5,
            fontweight="bold",
        )
        ax.set_xlabel("Выходной бит")
        ax.set_ylabel("Входной бит")
        ax.set_xticks([0, 32, 64, 96, 127])
        ax.set_yticks([0, 32, 64, 96, 127])

    cbar = fig.colorbar(im, ax=axes.ravel().tolist(), shrink=0.82, pad=0.02)
    cbar.set_label("Вероятность инверсии выходного бита P(i -> j)")
    fig.suptitle("Матрицы строгого лавинного критерия SAC (128×128)", fontsize=13.5, fontweight="bold", y=0.98)
    fig.savefig(fig_dir / "fig06_sac_heatmaps.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def plot_sbox_distributions(results_dir: Path, fig_dir: Path) -> dict:
    sbox = json.loads((results_dir / "sbox_metrics.json").read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.0), dpi=200)

    # DDT гистограмма (ненулевые значения)
    ddt_keys = sorted(
        {int(k) for name in ("AES", "Kuznyechik") for k in sbox[name]["ddt_histogram"] if int(k) > 0}
    )
    x = np.arange(len(ddt_keys))
    w = 0.38
    aes_ddt = [sbox["AES"]["ddt_histogram"].get(str(k), 0) for k in ddt_keys]
    kuz_ddt = [sbox["Kuznyechik"]["ddt_histogram"].get(str(k), 0) for k in ddt_keys]
    ax1.bar(x - w / 2, aes_ddt, width=w, label="AES (max DDT = 4)", color="#4c72b0")
    ax1.bar(x + w / 2, kuz_ddt, width=w, label="Кузнечик (max DDT = 8)", color="#dd8452")
    ax1.set_xticks(x)
    ax1.set_xticklabels([str(k) for k in ddt_keys])
    ax1.set_yscale("log")
    ax1.set_xlabel("Значение ячейки DDT (при Δx ≠ 0)")
    ax1.set_ylabel("Число ячеек (лог. шкала)")
    ax1.set_title("Распределение ненулевых значений DDT", fontweight="bold")
    ax1.legend()

    # |LAT| гистограмма
    lat_keys = sorted(
        {int(k) for name in ("AES", "Kuznyechik") for k in sbox[name]["lat_abs_histogram"]}
    )
    x2 = np.arange(len(lat_keys))
    aes_lat = [sbox["AES"]["lat_abs_histogram"].get(str(k), 0) for k in lat_keys]
    kuz_lat = [sbox["Kuznyechik"]["lat_abs_histogram"].get(str(k), 0) for k in lat_keys]
    ax2.bar(x2 - w / 2, aes_lat, width=w, label="AES (max |LAT|=16, NL=112)", color="#4c72b0")
    ax2.bar(x2 + w / 2, kuz_lat, width=w, label="Кузнечик (max |LAT|=28, NL=100)", color="#dd8452")
    ax2.set_xticks(x2)
    ax2.set_xticklabels([str(k) for k in lat_keys])
    ax2.set_yscale("log")
    ax2.set_xlabel("|LAT[a][b]| (при b ≠ 0)")
    ax2.set_ylabel("Число ячеек (лог. шкала)")
    ax2.set_title("Спектр линейных аппроксимаций |LAT|", fontweight="bold")
    ax2.legend()

    plt.tight_layout()
    fig.savefig(fig_dir / "fig07_sbox_ddt_lat.png", dpi=220)
    plt.close(fig)
    return sbox


def plot_error_propagation(results_dir: Path, fig_dir: Path) -> None:
    df = pd.read_csv(results_dir / "error_propagation.csv")
    kuz = df[df["cipher"] == "Kuznyechik"].copy()
    kuz["label"] = kuz.apply(
        lambda r: f"{r['mode']} (IV={int(r['iv_blocks'])*16}Б)"
        if r["iv_blocks"] > 1
        else f"{r['mode']}{' (отказ)' if r['is_aead'] == 1 else ''}",
        axis=1,
    )
    order = [
        "ECB",
        "CBC",
        "CBC (IV=32Б)",
        "CFB",
        "CFB (IV=32Б)",
        "OFB",
        "CTR",
        "GCM (отказ)",
        "MGM (отказ)",
    ]
    piv = kuz.pivot(index="label", columns="block_index", values="mean_flipped_bits").reindex(order)

    fig, ax = plt.subplots(figsize=(10.5, 5.4), dpi=200)
    sns.heatmap(
        piv,
        annot=True,
        fmt=".1f",
        cmap="YlOrRd",
        vmin=0.0,
        vmax=70.0,
        linewidths=0.5,
        ax=ax,
        cbar_kws={"label": "Среднее число искаженных бит в блоке открытого текста"},
    )
    ax.set_xlabel("Индекс блока открытого текста (искажен 1 бит в блоке $C_2$)")
    ax.set_ylabel("Режим работы")
    ax.set_title("Распространение одиночной битовой ошибки шифртекста по блокам", fontweight="bold")
    plt.tight_layout()
    fig.savefig(fig_dir / "fig08_error_propagation.png", dpi=220)
    plt.close(fig)


def plot_nist_results(results_dir: Path, fig_dir: Path) -> pd.DataFrame | None:
    nist_path = results_dir / "nist_sp800_22.csv"
    if not nist_path.exists():
        print("Skipping NIST plot (run scripts/nist_stats.py first).")
        return None

    df = pd.read_csv(nist_path)
    df["row_label"] = df["cipher"].str.upper() + " / " + df["mode"].str.upper()
    piv_pass = df.pivot(index="row_label", columns="input_type", values="passed_tests")[
        ["all_zeros", "low_entropy", "counter"]
    ]
    piv_pass.columns = ["Все нули", "Малая энтропия", "Счетчик"]

    fig, ax = plt.subplots(figsize=(8.2, 6.8), dpi=200)
    sns.heatmap(
        piv_pass,
        annot=True,
        fmt="d",
        cmap="RdYlGn",
        vmin=0,
        vmax=6,
        linewidths=0.6,
        ax=ax,
        cbar_kws={"label": "Пройдено тестов NIST SP 800-22 (из 6, α = 0.01)"},
    )
    ax.set_xlabel("Тип вырожденного входного потока (1 Мбит)")
    ax.set_ylabel("Шифр / Режим работы")
    ax.set_title("Результаты батареи статистических тестов NIST SP 800-22", fontweight="bold")
    plt.tight_layout()
    fig.savefig(fig_dir / "fig09_nist_sp800_22.png", dpi=220)
    plt.close(fig)
    return df


def write_markdown_tables(
    results_dir: Path,
    prim_summary: pd.DataFrame,
    aead_table: pd.DataFrame,
    sbox: dict,
    nist_df: pd.DataFrame | None,
) -> None:
    tables_dir = results_dir / "tables"
    tables_dir.mkdir(parents=True, exist_ok=True)

    attacks = json.loads((results_dir / "attacks_summary.json").read_text(encoding="utf-8"))
    bic = pd.read_csv(results_dir / "bic_summary.csv")
    sac = pd.read_csv(results_dir / "sac_summary.csv")

    lines: list[str] = ["# Сводные таблицы экспериментальных результатов\n"]

    lines.append("## 1. Производительность примитивов (Key Schedule, 1 блок, 256 блоков)\n")
    lines.append(prim_summary.to_markdown(index=False, floatfmt=".2f") + "\n")

    if not aead_table.empty:
        lines.append("## 2. Накладные расходы AEAD: CTR vs GCM vs MGM (MiB/s)\n")
        lines.append(aead_table.to_markdown(index=False, floatfmt=".2f") + "\n")

    sbox_rows = []
    for name in ("AES", "Kuznyechik"):
        m = sbox[name]
        sbox_rows.append(
            {
                "S-box": name,
                "Биекция": m["is_bijective"],
                "Неподв. точки": m["fixed_points"],
                "max DDT (δ)": m["differential_uniformity"],
                "max |LAT|": m["max_lat_abs"],
                "Нелинейность (NL)": m["nonlinearity"],
                "Алг. степень (min/max)": f"{m['min_algebraic_degree']}/{m['max_algebraic_degree']}",
                "SAC mean": round(m["sac_mean"], 4),
            }
        )
    lines.append("## 3. Криптографические свойства S-блоков\n")
    lines.append(pd.DataFrame(sbox_rows).to_markdown(index=False) + "\n")

    lines.append("## 4. Сводка SAC (128×128)\n")
    lines.append(sac.drop(columns=["matrix_file"]).to_markdown(index=False, floatfmt=".4f") + "\n")

    lines.append("## 5. Сводка BIC (корреляция пар выходных бит)\n")
    lines.append(bic.to_markdown(index=False, floatfmt=".4f") + "\n")

    sq_rows = []
    for label, d in attacks["square_attacks"].items():
        sq_rows.append(
            {
                "Атака": label,
                "Успех": f"{d['successes']}/{d['trials']}",
                "Среднее число Λ-множеств": d["mean_lambda_sets"],
                "Выбранных текстов (средн.)": d["mean_chosen_plaintexts"],
                "Вызовов S^-1 (средн.)": d["mean_sbox_evals"],
                "Среднее время, мс": d["mean_elapsed_ms"],
            }
        )
    lines.append("## 6. Парная интегральная (Square) атака на усеченные шифры\n")
    lines.append(pd.DataFrame(sq_rows).to_markdown(index=False) + "\n")

    po_rows = []
    for label, d in attacks["mode_attacks"].items():
        po = d["cbc_padding_oracle"]
        po_rows.append(
            {
                "Шифр": label,
                "CTR Nonce Reuse": d["ctr_nonce_reuse_recovered"],
                "CBC Bit-Flipping": d["cbc_bit_flip_succeeded"],
                "CBC Padding Oracle": po["recovered"],
                "Запросов оракула (всего / на байт)": f"{po['total_queries']} ({po['queries_per_byte']}/Б)",
                "Время Padding Oracle, мс": po["elapsed_ms"],
            }
        )
    lines.append("## 7. PoC-атаки на ошибки использования режимов\n")
    lines.append(pd.DataFrame(po_rows).to_markdown(index=False) + "\n")

    if nist_df is not None:
        lines.append("## 8. Статистические тесты NIST SP 800-22 (α = 0.01)\n")
        cols = [
            "cipher",
            "mode",
            "input_type",
            "p_monobit",
            "p_block_freq",
            "p_runs",
            "p_longest_run",
            "p_approx_entropy",
            "p_cusum_min",
            "passed_tests",
        ]
        lines.append(nist_df[cols].to_markdown(index=False, floatfmt=".4f") + "\n")

    out_md = tables_dir / "summary_tables.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(f"Saved Markdown summary tables to {out_md}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate report figures and summary tables")
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    args = parser.parse_args()

    fig_dir = args.results_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    bm = load_benchmarks_df(args.results_dir / "benchmarks.json")
    prim_summary = plot_primitives(bm, fig_dir)
    plot_buffer_sweep(bm, fig_dir)
    aead_table = plot_modes_and_aead(bm, fig_dir)
    plot_multithread(bm, fig_dir)
    plot_avalanche(args.results_dir, fig_dir)
    plot_sac_heatmaps(args.results_dir, fig_dir)
    sbox = plot_sbox_distributions(args.results_dir, fig_dir)
    plot_error_propagation(args.results_dir, fig_dir)
    nist_df = plot_nist_results(args.results_dir, fig_dir)
    write_markdown_tables(args.results_dir, prim_summary, aead_table, sbox, nist_df)

    print(f"All figures saved to {fig_dir}")


if __name__ == "__main__":
    main()
