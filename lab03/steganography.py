"""
Модуль LSB-стеганографії (Least Significant Bit) для приховування тексту в зображеннях.

Логіку приховування та витягування реалізовано самостійно без використання
сторонніх бібліотек стеганографії. Бібліотека Pillow (PIL) використовується
виключно для читання та збереження файлів зображень.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PIL import Image

# 4-байтова сигнатура для ідентифікації наявності прихованих даних
MAGIC_HEADER = b"STEG"
# 4 байти (uint32, big-endian) для збереження довжини повідомлення в байтах
LENGTH_FIELD_BYTES = 4
HEADER_BYTES = len(MAGIC_HEADER) + LENGTH_FIELD_BYTES  # 8 байтів = 64 біти

LOSSLESS_FORMATS = {".png": "PNG", ".bmp": "BMP", ".tif": "TIFF", ".tiff": "TIFF"}


def bytes_to_bits(data: bytes) -> list[int]:
    """Конвертує послідовність байтів у список бітів (від старшого до молодшого)."""
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    """Конвертує список бітів (кратний 8) назад у байти."""
    if len(bits) % 8 != 0:
        raise ValueError("Кількість бітів має бути кратною 8.")

    result = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = 0
        for bit in bits[i : i + 8]:
            byte_val = (byte_val << 1) | (bit & 1)
        result.append(byte_val)
    return bytes(result)


def text_to_bits(text: str, encoding: str = "utf-8") -> str:
    """Конвертує текстовий рядок у двійковий рядок ('0' та '1') з підтримкою UTF-8."""
    data = text.encode(encoding)
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_text(bit_string: str, encoding: str = "utf-8") -> str:
    """Конвертує двійковий рядок ('0' та '1') назад у текст UTF-8."""
    cleaned = bit_string.replace(" ", "")
    if len(cleaned) % 8 != 0:
        raise ValueError("Довжина двійкового рядка має бути кратною 8.")
    bits = [int(ch) for ch in cleaned]
    return bits_to_bytes(bits).decode(encoding)


def calculate_capacity(image_path: str | Path) -> dict[str, int]:
    """Обчислює максимальну стеганографічну ємність RGB-зображення (1 біт на канал)."""
    path = Path(image_path)
    with Image.open(path) as img:
        width, height = img.size

    total_pixels = width * height
    total_channels = total_pixels * 3  # R, G, B
    header_bits = HEADER_BYTES * 8
    max_payload_bits = max(0, total_channels - header_bits)
    max_payload_bytes = max_payload_bits // 8

    return {
        "width": width,
        "height": height,
        "total_pixels": total_pixels,
        "total_channels": total_channels,
        "header_bits": header_bits,
        "max_payload_bits": max_payload_bits,
        "max_payload_bytes": max_payload_bytes,
    }


def _resolve_output_format(output_path: Path) -> str:
    """Повертає формат збереження без втрат (PNG/BMP/TIFF)."""
    suffix = output_path.suffix.lower()
    if suffix in LOSSLESS_FORMATS:
        return LOSSLESS_FORMATS[suffix]
    raise ValueError(
        f"Непідтримуваний або стисливий із втратами формат '{suffix}'. "
        "Для LSB-стеганографії використовуйте формати без втрат: .png, .bmp або .tiff."
    )


def hide_message(
    input_image_path: str | Path,
    output_image_path: str | Path,
    message: str,
    verbose: bool = False,
) -> dict[str, Any]:
    """
    Приховує текстове повідомлення в зображенні методом заміни молодших бітів (LSB).

    Структура прихованого пакета:
        [4 байти сигнатури 'STEG'] + [4 байти довжини N (uint32 big-endian)] + [N байтів UTF-8]

    Повертає словник із детальною статистикою вбудовування.
    """
    in_path = Path(input_image_path)
    out_path = Path(output_image_path)
    out_format = _resolve_output_format(out_path)

    if not in_path.exists():
        raise FileNotFoundError(f"Вхідне зображення не знайдено: {in_path}")

    # 1. Конвертуємо текст у UTF-8 байти та формуємо заголовок + корисне навантаження
    message_bytes = message.encode("utf-8")
    length_prefix = len(message_bytes).to_bytes(LENGTH_FIELD_BYTES, byteorder="big")
    packet = MAGIC_HEADER + length_prefix + message_bytes
    payload_bits = bytes_to_bits(packet)

    # 2. Відкриваємо зображення та зчитуємо RGB-канали пікселів
    with Image.open(in_path) as img:
        rgb_img = img.convert("RGB")
        width, height = rgb_img.size
        original_bytes = rgb_img.tobytes()

    total_channels = len(original_bytes)  # width * height * 3
    if len(payload_bits) > total_channels:
        max_bytes = (total_channels - HEADER_BYTES * 8) // 8
        raise ValueError(
            f"Повідомлення занадто велике для цього зображення! "
            f"Потрібно {len(payload_bits)} біт ({len(message_bytes)} байт тексту), "
            f"доступно {total_channels} біт (макс. {max_bytes} байт тексту)."
        )

    # 3. Замінюємо молодший біт (LSB) кожного каналу на відповідний біт повідомлення
    modified_bytes = bytearray(original_bytes)
    channels_changed = 0
    sample_changes: list[dict[str, Any]] = []
    channel_names = ("R", "G", "B")

    for idx, bit in enumerate(payload_bits):
        old_val = modified_bytes[idx]
        # Обнуляємо молодший біт маскою 0b11111110 (0xFE) і записуємо потрібний біт
        new_val = (old_val & 0xFE) | bit
        modified_bytes[idx] = new_val

        if old_val != new_val:
            channels_changed += 1

        if idx < 12:
            pixel_idx = idx // 3
            sample_changes.append(
                {
                    "pixel_index": pixel_idx,
                    "coords": (pixel_idx % width, pixel_idx // width),
                    "channel": channel_names[idx % 3],
                    "bit_embedded": bit,
                    "old_value": old_val,
                    "new_value": new_val,
                    "old_bin": f"{old_val:08b}",
                    "new_bin": f"{new_val:08b}",
                    "changed": old_val != new_val,
                }
            )

    # 4. Зберігаємо модифіковане зображення у форматі без втрат
    out_path.parent.mkdir(parents=True, exist_ok=True)
    stego_img = Image.frombytes("RGB", (width, height), bytes(modified_bytes))
    stego_img.save(out_path, format=out_format)

    pixels_touched = (len(payload_bits) + 2) // 3
    capacity_used_pct = (len(payload_bits) / total_channels) * 100.0

    if verbose:
        print(f"  [hide_message] Вхідне зображення : {in_path} ({width}x{height}, RGB)")
        print(f"  [hide_message] Довжина тексту    : {len(message)} символів ({len(message_bytes)} байт UTF-8)")
        print(
            f"  [hide_message] Пакет (з заголов.): {len(packet)} байт = {len(payload_bits)} біт "
            f"({capacity_used_pct:.4f}% ємності)"
        )
        print(f"  [hide_message] Задіяно пікселів  : {pixels_touched} із {width * height}")
        print(f"  [hide_message] Реально змінено   : {channels_changed} із {len(payload_bits)} каналів")
        print("  [hide_message] Приклад перших 6 модифікованих каналів (заголовок 'STEG'):")
        for s in sample_changes[:6]:
            mark = "змінено" if s["changed"] else "без змін (біт збігся)"
            print(
                f"    Піксель {s['coords']} [{s['channel']}]: "
                f"{s['old_value']:3d} ({s['old_bin']}) -> біт {s['bit_embedded']} -> "
                f"{s['new_value']:3d} ({s['new_bin']}) [{mark}]"
            )
        print(f"  [hide_message] Збережено стего   : {out_path}")

    return {
        "input_path": str(in_path),
        "output_path": str(out_path),
        "image_size": (width, height),
        "message_chars": len(message),
        "message_bytes": len(message_bytes),
        "header_bytes": HEADER_BYTES,
        "total_bits_embedded": len(payload_bits),
        "capacity_bits": total_channels,
        "capacity_used_percent": capacity_used_pct,
        "channels_checked": len(payload_bits),
        "channels_changed": channels_changed,
        "pixels_touched": pixels_touched,
        "sample_changes": sample_changes,
    }


def extract_message(stego_image_path: str | Path, verbose: bool = False) -> str:
    """
    Витягує приховане текстове повідомлення зі стегозображення (зворотний LSB-процес).
    """
    path = Path(stego_image_path)
    if not path.exists():
        raise FileNotFoundError(f"Стегозображення не знайдено: {path}")

    with Image.open(path) as img:
        rgb_img = img.convert("RGB")
        pixel_bytes = rgb_img.tobytes()

    header_bits_count = HEADER_BYTES * 8
    if len(pixel_bytes) < header_bits_count:
        raise ValueError("Зображення занадто мале, щоб містити заголовок стегоконтейнера.")

    # 1. Зчитуємо молодші біти заголовка (64 біти = 8 байтів)
    header_bits = [pixel_bytes[i] & 1 for i in range(header_bits_count)]
    header_data = bits_to_bytes(header_bits)

    magic = header_data[: len(MAGIC_HEADER)]
    if magic != MAGIC_HEADER:
        raise ValueError(
            f"Сигнатуру '{MAGIC_HEADER.decode('ascii')}' не знайдено. "
            "Ймовірно, зображення не містить прихованого повідомлення або було перезбережено з втратами."
        )

    message_length = int.from_bytes(
        header_data[len(MAGIC_HEADER) : HEADER_BYTES], byteorder="big"
    )
    payload_bits_count = message_length * 8
    end_offset = header_bits_count + payload_bits_count

    if end_offset > len(pixel_bytes):
        raise ValueError(
            f"Пошкоджений заголовок: вказана довжина ({message_length} байт) "
            "перевищує розмір зображення."
        )

    # 2. Зчитуємо молодші біти корисного навантаження
    message_bits = [pixel_bytes[i] & 1 for i in range(header_bits_count, end_offset)]
    message_bytes = bits_to_bytes(message_bits)
    message = message_bytes.decode("utf-8")

    if verbose:
        print(f"  [extract_message] Файл стегоконтейнера : {path}")
        print(f"  [extract_message] Сигнатура підтвердж. : {magic.decode('ascii')}")
        print(f"  [extract_message] Прочитана довжина    : {message_length} байт ({payload_bits_count} біт)")
        print(f"  [extract_message] Декодовано символів  : {len(message)}")

    return message
