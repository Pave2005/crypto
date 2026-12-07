#!/usr/bin/env python3
"""Запуск 6 статистических тестов NIST SP 800-22 Rev. 1a на потоках шифртекстов."""

from __future__ import annotations

import argparse
import math
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.special import erfc, gammaincc, ndtr

ALPHA = 0.01


def load_bits(path: Path) -> np.ndarray:
    raw = np.fromfile(path, dtype=np.uint8)
    return np.unpackbits(raw)


def test_monobit(bits: np.ndarray) -> float:
    n = bits.size
    if n == 0:
        return 0.0
    s_n = int(2 * int(bits.sum()) - n)
    s_obs = abs(s_n) / math.sqrt(n)
    return float(erfc(s_obs / math.sqrt(2.0)))


def test_block_frequency(bits: np.ndarray, block_size: int = 128) -> float:
    n = bits.size
    num_blocks = n // block_size
    if num_blocks == 0:
        return 0.0
    blocks = bits[: num_blocks * block_size].reshape(num_blocks, block_size)
    proportions = blocks.mean(axis=1)
    chi2 = 4.0 * block_size * float(np.sum((proportions - 0.5) ** 2))
    return float(gammaincc(num_blocks / 2.0, chi2 / 2.0))


def test_runs(bits: np.ndarray) -> float:
    n = bits.size
    if n < 2:
        return 0.0
    pi = float(bits.mean())
    if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
        return 0.0
    v_obs = int(np.count_nonzero(bits[:-1] != bits[1:])) + 1
    denom = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    if denom == 0.0:
        return 0.0
    return float(erfc(abs(v_obs - 2.0 * n * pi * (1.0 - pi)) / denom))


def _max_run_of_ones_per_row(blocks: np.ndarray) -> np.ndarray:
    """Точный расчет максимальной серии единиц в каждой строке булевой матрицы."""
    num_blocks, m = blocks.shape
    out = np.zeros(num_blocks, dtype=np.int32)
    for i in range(num_blocks):
        row = blocks[i]
        if not row.any():
            continue
        padded = np.empty(m + 2, dtype=np.int8)
        padded[0] = 0
        padded[1:-1] = row
        padded[-1] = 0
        diff = np.diff(padded)
        starts = np.flatnonzero(diff == 1)
        ends = np.flatnonzero(diff == -1)
        out[i] = int(np.max(ends - starts))
    return out


def test_longest_run_of_ones(bits: np.ndarray) -> float:
    n = bits.size
    if n < 128:
        return 0.0

    if n < 6272:
        m, k = 8, 3
        v_min = 1
        probs = np.array([0.2148, 0.3672, 0.2305, 0.1875])
    elif n < 750_000:
        m, k = 128, 5
        v_min = 4
        probs = np.array([0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124])
    else:
        m, k = 10_000, 6
        v_min = 10
        probs = np.array([0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727])

    num_blocks = n // m
    blocks = bits[: num_blocks * m].reshape(num_blocks, m)
    max_runs = _max_run_of_ones_per_row(blocks)

    clipped = np.clip(max_runs - v_min, 0, k)
    counts = np.bincount(clipped, minlength=k + 1).astype(np.float64)
    expected = num_blocks * probs
    chi2 = float(np.sum(((counts - expected) ** 2) / expected))
    return float(gammaincc(k / 2.0, chi2 / 2.0))


def _phi_entropy(bits: np.ndarray, m: int) -> float:
    n = bits.size
    if m == 0:
        return 0.0
    ext = np.concatenate([bits, bits[: m - 1]]).astype(np.int32)
    vals = np.zeros(n, dtype=np.int32)
    for j in range(m):
        vals = (vals << 1) | ext[j : j + n]
    counts = np.bincount(vals, minlength=1 << m)
    nz = counts[counts > 0].astype(np.float64) / float(n)
    return float(np.sum(nz * np.log(nz)))


def test_approximate_entropy(bits: np.ndarray, m: int = 10) -> float:
    n = bits.size
    if n < 1024:
        return 0.0
    max_m = max(2, int(math.floor(math.log2(n))) - 6)
    m_eff = min(m, max_m)
    phi_m = _phi_entropy(bits, m_eff)
    phi_m1 = _phi_entropy(bits, m_eff + 1)
    ap_en = phi_m - phi_m1
    chi2 = 2.0 * n * (math.log(2.0) - ap_en)
    return float(gammaincc(float(1 << (m_eff - 1)), max(0.0, chi2) / 2.0))


def test_cumulative_sums(bits: np.ndarray, backward: bool = False) -> float:
    n = bits.size
    if n == 0:
        return 0.0
    seq = bits[::-1] if backward else bits
    x = np.where(seq == 1, 1, -1)
    z = int(np.max(np.abs(np.cumsum(x))))
    if z == 0:
        return 1.0

    sqrt_n = math.sqrt(n)

    k1_start = int(math.floor((-n / z + 1.0) / 4.0))
    k1_end = int(math.floor((n / z - 1.0) / 4.0))
    sum1 = 0.0
    for k in range(k1_start, k1_end + 1):
        sum1 += float(ndtr((4 * k + 1) * z / sqrt_n) - ndtr((4 * k - 1) * z / sqrt_n))

    k2_start = int(math.floor((-n / z - 3.0) / 4.0))
    k2_end = int(math.floor((n / z - 1.0) / 4.0))
    sum2 = 0.0
    for k in range(k2_start, k2_end + 1):
        sum2 += float(ndtr((4 * k + 3) * z / sqrt_n) - ndtr((4 * k + 1) * z / sqrt_n))

    p = 1.0 - sum1 + sum2
    return float(min(1.0, max(0.0, p)))


def run_suite(results_dir: Path) -> pd.DataFrame:
    streams_dir = results_dir / "nist_streams"
    manifest_path = streams_dir / "manifest.csv"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    manifest = pd.read_csv(manifest_path)
    rows: list[dict[str, object]] = []

    for rec in manifest.itertuples(index=False):
        bin_path = streams_dir / str(rec.filename)
        bits = load_bits(bin_path)

        p_monobit = test_monobit(bits)
        p_block = test_block_frequency(bits, 128)
        p_runs = test_runs(bits)
        p_longest = test_longest_run_of_ones(bits)
        p_apen = test_approximate_entropy(bits, 10)
        p_cusum_fwd = test_cumulative_sums(bits, backward=False)
        p_cusum_bwd = test_cumulative_sums(bits, backward=True)
        p_cusum = min(p_cusum_fwd, p_cusum_bwd)

        pvals = [p_monobit, p_block, p_runs, p_longest, p_apen, p_cusum]
        passed_count = sum(1 for p in pvals if p >= ALPHA)

        rows.append(
            {
                "cipher": rec.cipher,
                "mode": rec.mode,
                "input_type": rec.input_type,
                "bits": int(bits.size),
                "p_monobit": p_monobit,
                "p_block_freq": p_block,
                "p_runs": p_runs,
                "p_longest_run": p_longest,
                "p_approx_entropy": p_apen,
                "p_cusum_fwd": p_cusum_fwd,
                "p_cusum_bwd": p_cusum_bwd,
                "p_cusum_min": p_cusum,
                "passed_tests": passed_count,
                "total_tests": len(pvals),
                "all_passed": passed_count == len(pvals),
            }
        )

    df = pd.DataFrame(rows)
    out_csv = results_dir / "nist_sp800_22.csv"
    df.to_csv(out_csv, index=False, float_format="%.6f")
    return df


def main() -> None:
    parser = argparse.ArgumentParser(description="NIST SP 800-22 statistical test suite runner")
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    args = parser.parse_args()

    df = run_suite(args.results_dir)
    print(f"Saved {len(df)} rows to {args.results_dir / 'nist_sp800_22.csv'}")
    summary = (
        df.groupby(["cipher", "mode", "input_type"])[["passed_tests", "total_tests", "all_passed"]]
        .first()
        .reset_index()
    )
    failed = summary[~summary["all_passed"]]
    print(f"Streams passing all 6 tests (alpha={ALPHA}): {int(df['all_passed'].sum())}/{len(df)}")
    if not failed.empty:
        print("\nStreams with failed tests (expected for ECB on all_zeros/low_entropy):")
        print(failed.to_string(index=False))


if __name__ == "__main__":
    main()
