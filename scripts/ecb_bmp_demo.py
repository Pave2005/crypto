#!/usr/bin/env python3
"""Визуальная демонстрация утечки структуры изображения в ECB vs CBC/CTR."""

from __future__ import annotations

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def make_synthetic_pattern(width: int = 256, height: int = 256) -> np.ndarray:
    """Создает контрастное RGB-изображение с четкими однородными областями."""
    img = np.full((height, width, 3), 245, dtype=np.uint8)
    yy, xx = np.ogrid[:height, :width]
    cx, cy = width / 2.0, height / 2.0
    r2 = (xx - cx) ** 2 + (yy - cy) ** 2

    # Внешний и внутренний круги (силуэт щита/мишени)
    img[r2 <= 104**2] = (24, 48, 86)
    img[r2 <= 82**2] = (240, 244, 248)
    img[r2 <= 56**2] = (196, 48, 43)
    img[r2 <= 28**2] = (250, 204, 21)

    # Контрастная полоса и боковые маркеры
    img[118:138, 16 : width - 16] = (15, 23, 42)
    img[123:133, 32 : width - 32] = (255, 255, 255)
    img[18:46, 18:72] = (16, 122, 87)
    img[height - 46 : height - 18, width - 72 : width - 18] = (16, 122, 87)
    return img


def write_bmp24(path: Path, rgb: np.ndarray) -> None:
    height, width, channels = rgb.shape
    if channels != 3:
        raise ValueError("Expected RGB image with 3 channels")
    row_bytes = width * 3
    row_pad = (4 - (row_bytes % 4)) % 4
    stride = row_bytes + row_pad
    pixel_size = stride * height
    file_size = 54 + pixel_size

    header = struct.pack(
        "<2sIHHI", b"BM", file_size, 0, 0, 54
    ) + struct.pack(
        "<IIIHHIIIIII",
        40,
        width,
        height,
        1,
        24,
        0,
        pixel_size,
        2835,
        2835,
        0,
        0,
    )

    bgr_bottom_up = rgb[::-1, :, ::-1]
    buf = np.zeros((height, stride), dtype=np.uint8)
    buf[:, :row_bytes] = bgr_bottom_up.reshape(height, row_bytes)
    path.write_bytes(header + buf.tobytes())


def read_bmp24(path: Path) -> tuple[bytes, bytes, np.ndarray]:
    data = path.read_bytes()
    if data[:2] != b"BM":
        raise ValueError(f"Not a valid BMP file: {path}")
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    width, height = struct.unpack_from("<ii", data, 18)
    bpp = struct.unpack_from("<H", data, 28)[0]
    compression = struct.unpack_from("<I", data, 30)[0]
    if bpp != 24 or compression != 0:
        raise ValueError("Only uncompressed 24-bit BMP images are supported")

    abs_h = abs(height)
    row_bytes = width * 3
    stride = (row_bytes + 3) & ~3
    header = data[:pixel_offset]
    pixel_bytes = data[pixel_offset : pixel_offset + stride * abs_h]

    arr = np.frombuffer(pixel_bytes, dtype=np.uint8).reshape(abs_h, stride)[:, :row_bytes]
    bgr = arr.reshape(abs_h, width, 3)
    rgb = bgr[:, :, ::-1]
    if height > 0:
        rgb = rgb[::-1, :, :]
    return header, pixel_bytes, rgb.copy()


def encrypt_pixels(
    exe: Path,
    pixel_bytes: bytes,
    cipher: str,
    mode: str,
) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        in_path = Path(tmp) / "pixels.raw"
        out_path = Path(tmp) / "pixels.enc"
        in_path.write_bytes(pixel_bytes)
        subprocess.run(
            [
                str(exe),
                "--encrypt-file",
                str(in_path),
                "--output-file",
                str(out_path),
                "--cipher",
                cipher,
                "--mode",
                mode,
            ],
            check=True,
        )
        return out_path.read_bytes()[: len(pixel_bytes)]


def main() -> None:
    parser = argparse.ArgumentParser(description="ECB vs CBC/CTR visual BMP leakage demo")
    parser.add_argument(
        "--exe",
        type=Path,
        default=Path("build/apps/crypto_bench_experiments"),
        help="Path to crypto_bench_experiments binary",
    )
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional uncompressed 24-bit BMP input (otherwise a synthetic 256x256 BMP is created)",
    )
    args = parser.parse_args()

    if not args.exe.exists():
        raise FileNotFoundError(f"Executable not found: {args.exe}")

    demo_dir = args.results_dir / "bmp_demo"
    fig_dir = args.results_dir / "figures"
    demo_dir.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    src_bmp = args.input if args.input is not None else (demo_dir / "original.bmp")
    if args.input is None:
        write_bmp24(src_bmp, make_synthetic_pattern(256, 256))

    header, pixel_bytes, orig_rgb = read_bmp24(src_bmp)

    ciphers = [("aes256", "AES-256"), ("kuznyechik", "Kuznyechik")]
    modes = [("ecb", "ECB"), ("cbc", "CBC"), ("ctr", "CTR")]

    fig, axes = plt.subplots(2, 4, figsize=(13, 6.8), dpi=200)
    for row_idx, (c_slug, c_label) in enumerate(ciphers):
        ax0 = axes[row_idx, 0]
        ax0.imshow(orig_rgb)
        ax0.set_title(f"{c_label}: Original", fontsize=11, fontweight="bold")
        ax0.axis("off")

        for col_idx, (m_slug, m_label) in enumerate(modes, start=1):
            enc_pixels = encrypt_pixels(args.exe, pixel_bytes, c_slug, m_slug)
            out_bmp = demo_dir / f"{c_slug}_{m_slug}.bmp"
            out_bmp.write_bytes(header + enc_pixels)
            _, _, enc_rgb = read_bmp24(out_bmp)

            ax = axes[row_idx, col_idx]
            ax.imshow(enc_rgb)
            ax.set_title(f"{c_label} — {m_label}", fontsize=11)
            ax.axis("off")

    fig.suptitle(
        "Утечка структуры открытого текста в режиме ECB против CBC и CTR",
        fontsize=13,
        fontweight="bold",
        y=0.98,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.95])
    out_png = fig_dir / "fig_ecb_bmp_demo.png"
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print(f"Saved BMP files to {demo_dir} and figure to {out_png}")


if __name__ == "__main__":
    main()
