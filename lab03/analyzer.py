"""
Модуль аналізу змін зображення після LSB-стеганографії (Етап 4)
та генерації тестового зображення-контейнера.

Обчислює:
- зміни розміру файлів на диску;
- кількість модифікованих каналів і пікселів;
- максимальне відхилення яскравості каналу;
- метрики візуальної якості MAE, MSE та PSNR (дБ);
- генерує підсилену карту різниць (diff) та візуалізацію молодшої бітової площини (LSB-plane).
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw


def create_sample_cover_image(
    output_path: str | Path, width: int = 640, height: int = 480
) -> Path:
    """
    Створює якісне тестове RGB-зображення (пейзаж із градієнтами та фігурами)
    для демонстрації стеганографії, якщо користувач не вказав власний файл.
    """
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    raw = bytearray(width * height * 3)
    horizon_y = int(height * 0.62)

    for y in range(height):
        for x in range(width):
            idx = (y * width + x) * 3
            if y < horizon_y:
                # Градієнт вечірнього неба
                t = y / max(1, horizon_y - 1)
                r = int(28 + 185 * (t ** 1.4))
                g = int(52 + 120 * (t ** 1.2))
                b = int(125 + 65 * (1.0 - t) + 30 * math.sin(x * 0.015))
            else:
                # Градієнт водної поверхні з легкими хвилями
                t = (y - horizon_y) / max(1, height - horizon_y - 1)
                wave = int(10 * math.sin(x * 0.06 + y * 0.25))
                r = int(35 + 45 * (1.0 - t) + wave)
                g = int(75 + 55 * (1.0 - t) + wave)
                b = int(115 + 65 * (1.0 - t) + wave)

            raw[idx] = max(0, min(255, r))
            raw[idx + 1] = max(0, min(255, g))
            raw[idx + 2] = max(0, min(255, b))

    img = Image.frombytes("RGB", (width, height), bytes(raw))
    draw = ImageDraw.Draw(img)

    # Сонце над горизонтом
    sun_cx, sun_cy, sun_r = int(width * 0.72), int(horizon_y * 0.68), int(min(width, height) * 0.11)
    draw.ellipse(
        (sun_cx - sun_r, sun_cy - sun_r, sun_cx + sun_r, sun_cy + sun_r),
        fill=(255, 224, 130),
    )

    # Силуети гір
    draw.polygon(
        [
            (0, horizon_y),
            (int(width * 0.18), int(horizon_y * 0.56)),
            (int(width * 0.38), horizon_y),
        ],
        fill=(48, 56, 84),
    )
    draw.polygon(
        [
            (int(width * 0.24), horizon_y),
            (int(width * 0.48), int(horizon_y * 0.44)),
            (int(width * 0.70), horizon_y),
        ],
        fill=(38, 44, 70),
    )
    draw.polygon(
        [
            (int(width * 0.56), horizon_y),
            (int(width * 0.84), int(horizon_y * 0.62)),
            (width, horizon_y),
        ],
        fill=(55, 62, 92),
    )

    # Легкі відблиски сонця на воді
    for row in range(horizon_y + 6, height - 12, 10):
        spread = int(18 + (row - horizon_y) * 0.35)
        draw.line(
            [(sun_cx - spread, row), (sun_cx + spread, row)],
            fill=(245, 210, 135),
            width=2,
        )

    img.save(out_path, format="PNG")
    return out_path


def analyze_images(
    original_path: str | Path,
    stego_path: str | Path,
    diff_image_path: str | Path | None = None,
    lsb_comparison_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Порівнює оригінальне та стегозображення за розміром файлу,
    попіксельними змінами та метриками візуальної якості (MAE, MSE, PSNR).
    """
    orig_p = Path(original_path)
    stego_p = Path(stego_path)

    if not orig_p.exists():
        raise FileNotFoundError(f"Оригінальне зображення не знайдено: {orig_p}")
    if not stego_p.exists():
        raise FileNotFoundError(f"Стегозображення не знайдено: {stego_p}")

    orig_file_size = orig_p.stat().st_size
    stego_file_size = stego_p.stat().st_size
    size_diff_bytes = stego_file_size - orig_file_size
    size_diff_pct = (size_diff_bytes / orig_file_size * 100.0) if orig_file_size else 0.0

    with Image.open(orig_p) as img_o, Image.open(stego_p) as img_s:
        orig_format = img_o.format or orig_p.suffix.lstrip(".").upper()
        stego_format = img_s.format or stego_p.suffix.lstrip(".").upper()
        orig_mode = img_o.mode
        stego_mode = img_s.mode

        rgb_o = img_o.convert("RGB")
        rgb_s = img_s.convert("RGB")

        if rgb_o.size != rgb_s.size:
            raise ValueError(
                f"Розміри зображень не збігаються: {rgb_o.size} vs {rgb_s.size}."
            )

        width, height = rgb_o.size
        bytes_o = rgb_o.tobytes()
        bytes_s = rgb_s.tobytes()

    total_pixels = width * height
    total_channels = len(bytes_o)

    changed_channels = 0
    changed_pixels = 0
    max_channel_diff = 0
    abs_diff_sum = 0
    sq_diff_sum = 0

    diff_buffer = bytearray(total_channels) if diff_image_path else None

    for pixel_idx in range(total_pixels):
        base = pixel_idx * 3
        pixel_modified = False
        for c in range(3):
            idx = base + c
            d = abs(bytes_o[idx] - bytes_s[idx])
            if d > 0:
                changed_channels += 1
                pixel_modified = True
                if d > max_channel_diff:
                    max_channel_diff = d
                abs_diff_sum += d
                sq_diff_sum += d * d
                if diff_buffer is not None:
                    # Підсилюємо різницю (1 -> 255), щоб змінені канали стали видимими
                    diff_buffer[idx] = min(255, d * 255)
        if pixel_modified:
            changed_pixels += 1

    mae = abs_diff_sum / total_channels if total_channels else 0.0
    mse = sq_diff_sum / total_channels if total_channels else 0.0
    psnr_db = float("inf") if mse == 0.0 else 10.0 * math.log10((255.0 ** 2) / mse)

    saved_diff_path: str | None = None
    if diff_image_path and diff_buffer is not None:
        dp = Path(diff_image_path)
        dp.parent.mkdir(parents=True, exist_ok=True)
        diff_img = Image.frombytes("RGB", (width, height), bytes(diff_buffer))
        diff_img.save(dp, format="PNG")
        saved_diff_path = str(dp)

    saved_lsb_path: str | None = None
    if lsb_comparison_path:
        lp = Path(lsb_comparison_path)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lsb_o = bytes((b & 1) * 255 for b in bytes_o)
        lsb_s = bytes((b & 1) * 255 for b in bytes_s)
        img_lsb_o = Image.frombytes("RGB", (width, height), lsb_o)
        img_lsb_s = Image.frombytes("RGB", (width, height), lsb_s)

        gap = 8
        combined = Image.new("RGB", (width * 2 + gap, height), color=(180, 30, 30))
        combined.paste(img_lsb_o, (0, 0))
        combined.paste(img_lsb_s, (width + gap, 0))
        combined.save(lp, format="PNG")
        saved_lsb_path = str(lp)

    return {
        "original_path": str(orig_p),
        "stego_path": str(stego_p),
        "dimensions": (width, height),
        "original_format": orig_format,
        "stego_format": stego_format,
        "original_mode": orig_mode,
        "stego_mode": stego_mode,
        "original_file_bytes": orig_file_size,
        "stego_file_bytes": stego_file_size,
        "file_size_diff_bytes": size_diff_bytes,
        "file_size_diff_percent": size_diff_pct,
        "total_pixels": total_pixels,
        "total_channels": total_channels,
        "changed_pixels": changed_pixels,
        "changed_pixels_percent": (changed_pixels / total_pixels * 100.0) if total_pixels else 0.0,
        "changed_channels": changed_channels,
        "changed_channels_percent": (changed_channels / total_channels * 100.0) if total_channels else 0.0,
        "max_channel_diff": max_channel_diff,
        "mae": mae,
        "mse": mse,
        "psnr_db": psnr_db,
        "diff_image_path": saved_diff_path,
        "lsb_comparison_path": saved_lsb_path,
    }


def print_analysis_report(report: dict[str, Any]) -> None:
    """Виводить форматований звіт аналізу змін зображення у консоль."""
    w, h = report["dimensions"]
    psnr_str = "∞ (ідентичні)" if math.isinf(report["psnr_db"]) else f"{report['psnr_db']:.2f} дБ"
    sign = "+" if report["file_size_diff_bytes"] >= 0 else ""

    print("  1. Параметри файлів та розмір на диску:")
    print(f"     • Роздільна здатність     : {w} x {h} пікселів ({report['total_pixels']:,} пікселів)")
    print(
        f"     • Формат / колірна модель : {report['original_format']} ({report['original_mode']}) -> "
        f"{report['stego_format']} ({report['stego_mode']})"
    )
    print(
        f"     • Розмір оригіналу        : {report['original_file_bytes']:,} байт "
        f"({report['original_file_bytes'] / 1024:.2f} КБ)"
    )
    print(
        f"     • Розмір стегозображення  : {report['stego_file_bytes']:,} байт "
        f"({report['stego_file_bytes'] / 1024:.2f} КБ)"
    )
    print(
        f"     • Різниця розміру файлу   : {sign}{report['file_size_diff_bytes']:,} байт "
        f"({sign}{report['file_size_diff_percent']:.2f}%)"
    )

    print("\n  2. Попіксельні та візуальні відмінності:")
    print(
        f"     • Змінено пікселів        : {report['changed_pixels']:,} із {report['total_pixels']:,} "
        f"({report['changed_pixels_percent']:.4f}%)"
    )
    print(
        f"     • Змінено RGB-каналів     : {report['changed_channels']:,} із {report['total_channels']:,} "
        f"({report['changed_channels_percent']:.4f}%)"
    )
    print(
        f"     • Макс. зміна яскравості  : ±{report['max_channel_diff']} із 255 "
        f"({report['max_channel_diff'] / 255 * 100:.2f}% діапазону)"
    )
    print(f"     • MAE (сер. абс. похибка) : {report['mae']:.6f}")
    print(f"     • MSE (сер. квадр. пох.)  : {report['mse']:.6f}")
    print(f"     • PSNR (якість сигналу)   : {psnr_str}")

    print("\n  3. Інтерпретація результатів:")
    if report["max_channel_diff"] <= 1:
        print(
            "     • Кожен змінений канал відрізняється щонайбільше на ±1 рівень яскравості з 255 —\n"
            "       людське око не здатне розрізнити таку зміну без спеціального аналізу."
        )
    if report["psnr_db"] >= 50.0:
        print(
            "     • Значення PSNR > 50 дБ (поріг візуальної непомітності ~35–40 дБ) підтверджує\n"
            "       високу візуальну ідентичність оригіналу та стегозображення."
        )
    print(
        "     • Невелика зміна розміру PNG-файлу пояснюється роботою алгоритму стиснення DEFLATE:\n"
        "       зміна молодших бітів трохи підвищує локальну ентропію у верхніх рядках зображення."
    )

    if report["diff_image_path"]:
        print(f"\n  4. Збережено підсилену карту різниць (x255): {report['diff_image_path']}")
    if report["lsb_comparison_path"]:
        print(f"     Збережено порівняння LSB-площин (оригінал | стего): {report['lsb_comparison_path']}")
