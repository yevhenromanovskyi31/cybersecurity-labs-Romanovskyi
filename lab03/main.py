from __future__ import annotations

import argparse
import sys
from pathlib import Path

from analyzer import analyze_images, create_sample_cover_image, print_analysis_report
from steganography import (
    HEADER_BYTES,
    bits_to_text,
    calculate_capacity,
    extract_message,
    hide_message,
    text_to_bits,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_COVER_PATH = BASE_DIR / "assets" / "cover_original.jpg"
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"


def _configure_console_utf8() -> None:

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def _print_banner(title: str) -> None:
    line = "=" * 78
    print(f"\n{line}")
    print(f"  {title}")
    print(line)

def run_stage_1_algorithm() -> None:
    _print_banner("ЕТАП 1: ПОКРОКОВИЙ АЛГОРИТМ LSB-СТЕГАНОГРАФІЇ")

    steps = [
        "1. Конвертувати текстове повідомлення у байти UTF-8 та двійковий потік бітів.\n"
        "   Додати службовий заголовок: 4 байти сигнатури 'STEG' + 4 байти довжини (uint32).",
        "2. Відкрити зображення-контейнер та прочитати RGB-канали кожного пікселя\n"
        "   (кожен піксель має 3 канали R, G, B по 8 бітів => 3 біти повідомлення на піксель).",
        "3. Перевірити ємність контейнера: кількість бітів пакета <= width * height * 3.",
        "4. Замінити молодший біт (LSB, біт 0) кожного каналу відповідним бітом повідомлення:\n"
        "   new_channel = (old_channel & 0b11111110) | message_bit\n"
        "   Це змінює яскравість каналу максимум на ±1 із 255 (непомітно для ока).",
        "5. Зберегти модифіковане зображення у форматі без втрат (PNG/BMP), оскільки\n"
        "   стиснення з втратами (JPEG) руйнує молодші біти.",
        "6. Зворотний процес (витягування): зчитати молодші біти (channel & 1),\n"
        "   перевірити сигнатуру 'STEG', прочитати довжину N, зібрати N*8 бітів у байти UTF-8.",
    ]
    for step in steps:
        print(f"  {step}")

    sample_char = "A"
    char_bits = text_to_bits(sample_char)
    sample_pixels = [(120, 200, 155), (121, 198, 154), (119, 201, 156)]

    print(f"\n  --- Наочний мікро-приклад: вбудовування символу '{sample_char}' ---")
    print(f"  Символ '{sample_char}' -> код UTF-8: {ord(sample_char)} -> двійково: {char_bits} (8 біт)")
    print(f"  Вихідні 3 пікселі (9 каналів, використаємо перші 8): {sample_pixels}")

    flat_channels = [val for px in sample_pixels for val in px]
    modified_channels = list(flat_channels)
    channel_names = ["R", "G", "B"]

    for i, bit_ch in enumerate(char_bits):
        bit = int(bit_ch)
        old_val = flat_channels[i]
        new_val = (old_val & 0xFE) | bit
        modified_channels[i] = new_val
        px_num = i // 3
        ch_name = channel_names[i % 3]
        print(
            f"    Крок {i + 1}: Піксель #{px_num} [{ch_name}] "
            f"{old_val:3d} ({old_val:08b}) & 11111110 | {bit} = {new_val:3d} ({new_val:08b})"
        )

    modified_pixels = [
        tuple(modified_channels[i : i + 3]) for i in range(0, 9, 3)
    ]
    print(f"  Модифіковані пікселі : {modified_pixels}")

    extracted_bits = "".join(str(modified_channels[i] & 1) for i in range(8))
    extracted_char = bits_to_text(extracted_bits)
    print(f"  Зворотне витягування : молодші біти = {extracted_bits} -> символ '{extracted_char}'")
    assert extracted_char == sample_char

def run_stage_2_functions(cover_path: Path, output_dir: Path) -> None:
    _print_banner("ЕТАП 2: РЕАЛІЗАЦІЯ ТА ПЕРЕВІРКА hide_message() І extract_message()")

    cap = calculate_capacity(cover_path)
    print(
        f"  Контейнер: {cover_path.name} ({cap['width']}x{cap['height']} RGB)\n"
        f"  Усього каналів (біт): {cap['total_channels']:,} | "
        f"Службовий заголовок: {HEADER_BYTES} байт ({cap['header_bits']} біт)\n"
        f"  Макс. корисна ємність: {cap['max_payload_bytes']:,} байт UTF-8\n"
    )

    test_message = "Тест LSB-стеганографії: Привіт, Криптографіє! 2026 @#$%"
    stego_test_path = output_dir / "stego_stage2_test.png"

    print("  1) Виклик hide_message():")
    hide_message(cover_path, stego_test_path, test_message, verbose=True)

    print("\n  2) Виклик extract_message():")
    extracted = extract_message(stego_test_path, verbose=True)

    print(f"\n  Оригінальне повідомлення : {test_message}")
    print(f"  Витягнуте повідомлення   : {extracted}")
    print(f"  Перевірка цілісності     : {'УСПІХ (100% збіг)' if extracted == test_message else 'ПОМИЛКА'}")
    assert extracted == test_message

    print("\n  3) Перевірка захисту від перевищення ємності контейнера:")
    oversized = "X" * (cap["max_payload_bytes"] + 10)
    try:
        hide_message(cover_path, output_dir / "should_not_exist.png", oversized)
    except ValueError as err:
        print(f"     Коректно перехоплено ValueError: {err}")

def build_default_personal_data() -> str:
    return (
        "=== ПЕРСОНАЛЬНІ ДАНІ (ДЕМОНСТРАЦІЯ СТЕГАНОГРАФІЇ) ===\n"
        "ПІБ: Коваленко Олександр Сергійович\n"
        "Дата народження: 14.05.2004\n"
        "Навчальний заклад: Національний технічний університет\n"
        "Факультет / Група: Кібербезпека, група КБ-31\n"
        "Email: o.kovalenko@student.edu.ua\n"
        "Лабораторна робота: №3 — LSB-стеганографія у зображеннях\n"
        "Кодова фраза: Безпека через приховування та криптографію!"
    )


def prompt_personal_data() -> str:
    print("\n  Введіть персональні дані (натисніть Enter, щоб залишити значення за замовчуванням):")
    full_name = input("  ПІБ [Коваленко Олександр Сергійович]: ").strip() or "Коваленко Олександр Сергійович"
    birth_date = input("  Дата народження [14.05.2004]: ").strip() or "14.05.2004"
    group = input("  Група [КБ-31]: ").strip() or "КБ-31"
    email = input("  Email [o.kovalenko@student.edu.ua]: ").strip() or "o.kovalenko@student.edu.ua"
    note = input("  Секретна фраза [Безпека даних понад усе!]: ").strip() or "Безпека даних понад усе!"

    return (
        "=== ПЕРСОНАЛЬНІ ДАНІ ===\n"
        f"ПІБ: {full_name}\n"
        f"Дата народження: {birth_date}\n"
        f"Група: {group}\n"
        f"Email: {email}\n"
        f"Секретна фраза: {note}"
    )


def run_stage_3_personal_data(
    cover_path: Path, output_dir: Path, personal_message: str
) -> Path:
    _print_banner("ЕТАП 3: ПРИХОВУВАННЯ ТА ВИТЯГУВАННЯ ПЕРСОНАЛЬНИХ ДАНИХ")

    stego_personal_path = output_dir / "stego_personal_data.png"

    print("  Вхідні персональні дані для приховування:")
    for line in personal_message.splitlines():
        print(f"    | {line}")

    print("\n  Виконуємо приховування (hide_message):")
    stats = hide_message(cover_path, stego_personal_path, personal_message, verbose=True)

    print("\n  Виконуємо зворотне витягування (extract_message):")
    recovered = extract_message(stego_personal_path, verbose=True)

    print("\n  Відновлені персональні дані зі стегозображення:")
    for line in recovered.splitlines():
        print(f"    | {line}")

    is_exact = recovered == personal_message
    print(
        f"\n  Результат перевірки: {'УСПІХ — дані відновлено без жодної втрати!' if is_exact else 'ПОМИЛКА'}"
    )
    print(
        f"  Використано ємності: {stats['capacity_used_percent']:.4f}% "
        f"({stats['total_bits_embedded']} біт із {stats['capacity_bits']:,})"
    )
    assert is_exact
    return stego_personal_path

def run_stage_4_analysis(cover_path: Path, stego_path: Path, output_dir: Path) -> None:
    _print_banner("ЕТАП 4: АНАЛІЗ ЗМІН У ЗОБРАЖЕННІ (РОЗМІР ТА ВІЗУАЛЬНІ ВІДМІННОСТІ)")

    diff_path = output_dir / "diff_amplified.png"
    lsb_path = output_dir / "lsb_plane_comparison.png"

    report = analyze_images(
        original_path=cover_path,
        stego_path=stego_path,
        diff_image_path=diff_path,
        lsb_comparison_path=lsb_path,
    )
    print_analysis_report(report)


def ensure_cover_image(custom_input: str | None) -> Path:
    if custom_input:
        path = Path(custom_input)
        if not path.exists():
            raise FileNotFoundError(f"Вказане зображення не знайдено: {path}")
        return path

    if not DEFAULT_COVER_PATH.exists():
        create_sample_cover_image(DEFAULT_COVER_PATH, width=640, height=480)
    return DEFAULT_COVER_PATH


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Програма LSB-стеганографії для приховування тексту в зображеннях."
    )
    parser.add_argument(
        "--input",
        "-i",
        help="Шлях до власного зображення-контейнера (за замовчуванням створюється assets/cover_original.png).",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Запитати персональні дані інтерактивно в консолі.",
    )
    parser.add_argument(
        "--message",
        "-m",
        help="Власний текст персональних даних для Етапу 3.",
    )

    subparsers = parser.add_subparsers(dest="command")

    hide_cmd = subparsers.add_parser("hide", help="Приховати повідомлення в зображенні.")
    hide_cmd.add_argument("-i", "--input", required=True, help="Вхідне зображення.")
    hide_cmd.add_argument("-o", "--output", required=True, help="Вихідне PNG/BMP стегозображення.")
    hide_cmd.add_argument("-m", "--message", required=True, help="Текст для приховування.")

    extract_cmd = subparsers.add_parser("extract", help="Витягти повідомлення зі стегозображення.")
    extract_cmd.add_argument("-i", "--input", required=True, help="Стегозображення.")

    analyze_cmd = subparsers.add_parser("analyze", help="Порівняти оригінал і стегозображення.")
    analyze_cmd.add_argument("--original", required=True, help="Оригінальне зображення.")
    analyze_cmd.add_argument("--stego", required=True, help="Стегозображення.")
    analyze_cmd.add_argument("--diff", default=str(DEFAULT_OUTPUT_DIR / "diff_amplified.png"))
    analyze_cmd.add_argument("--lsb", default=str(DEFAULT_OUTPUT_DIR / "lsb_plane_comparison.png"))

    return parser.parse_args()


def main() -> None:
    _configure_console_utf8()
    args = parse_args()

    if args.command == "hide":
        hide_message(args.input, args.output, args.message, verbose=True)
        return

    if args.command == "extract":
        msg = extract_message(args.input, verbose=True)
        print("\nВитягнуте повідомлення:")
        print(msg)
        return

    if args.command == "analyze":
        report = analyze_images(
            args.original,
            args.stego,
            diff_image_path=args.diff,
            lsb_comparison_path=args.lsb,
        )
        print_analysis_report(report)
        return

    cover_path = ensure_cover_image(args.input)
    DEFAULT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    run_stage_1_algorithm()
    run_stage_2_functions(cover_path, DEFAULT_OUTPUT_DIR)

    if args.message:
        personal_data = args.message
    elif args.interactive:
        personal_data = prompt_personal_data()
    else:
        personal_data = build_default_personal_data()

    stego_personal_path = run_stage_3_personal_data(
        cover_path, DEFAULT_OUTPUT_DIR, personal_data
    )
    run_stage_4_analysis(cover_path, stego_personal_path, DEFAULT_OUTPUT_DIR)


if __name__ == "__main__":
    main()
