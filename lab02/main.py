from collections import Counter
import math

UK_LOWER = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"
UK_UPPER = UK_LOWER.upper()
RU_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
RU_UPPER = RU_LOWER.upper()
EN_LOWER = "abcdefghijklmnopqrstuvwxyz"
EN_UPPER = EN_LOWER.upper()

UK_ONLY = set("ґєії")
RU_ONLY = set("ёъыэ")


def select_alphabets(text: str) -> tuple[str, ...]:
    lowered = text.lower()
    use_ru = any(ch in RU_ONLY for ch in lowered) and not any(ch in UK_ONLY for ch in lowered)
    if use_ru:
        return (RU_LOWER, RU_UPPER, EN_LOWER, EN_UPPER)
    return (UK_LOWER, UK_UPPER, EN_LOWER, EN_UPPER)


def shift_char(ch: str, shift: int, alphabets: tuple[str, ...]) -> str:
    for alphabet in alphabets:
        idx = alphabet.find(ch)
        if idx != -1:
            return alphabet[(idx + shift) % len(alphabet)]
    return ch


def caesar_encrypt(text: str, shift: int) -> str:
    alphabets = select_alphabets(text)
    return "".join(shift_char(ch, shift, alphabets) for ch in text)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


def extract_key_shifts(key: str, cyrillic_lower: str = UK_LOWER) -> list[int]:
    shifts: list[int] = []
    for ch in key.lower():
        if ch in cyrillic_lower:
            shifts.append(cyrillic_lower.index(ch))
        elif ch in EN_LOWER:
            shifts.append(EN_LOWER.index(ch))
        elif ch in UK_LOWER:
            shifts.append(UK_LOWER.index(ch))
        elif ch in RU_LOWER:
            shifts.append(RU_LOWER.index(ch))
    return shifts


def vigenere_encrypt(text: str, key: str) -> str:
    alphabets = select_alphabets(text)
    shifts = extract_key_shifts(key, cyrillic_lower=alphabets[0])
    if not shifts:
        raise ValueError("Ключ для шифру Віженера має містити щонайменше одну літеру.")

    result: list[str] = []
    key_index = 0
    for ch in text:
        if any(ch in alphabet for alphabet in alphabets):
            shift = shifts[key_index % len(shifts)]
            result.append(shift_char(ch, shift, alphabets))
            key_index += 1
        else:
            result.append(ch)
    return "".join(result)


def vigenere_decrypt(text: str, key: str) -> str:
    alphabets = select_alphabets(text)
    shifts = extract_key_shifts(key, cyrillic_lower=alphabets[0])
    if not shifts:
        raise ValueError("Ключ для шифру Віженера має містити щонайменше одну літеру.")

    result: list[str] = []
    key_index = 0
    for ch in text:
        if any(ch in alphabet for alphabet in alphabets):
            shift = shifts[key_index % len(shifts)]
            result.append(shift_char(ch, -shift, alphabets))
            key_index += 1
        else:
            result.append(ch)
    return "".join(result)


def detect_alphabet_size(text: str) -> int:
    cyrillic_lower = select_alphabets(text)[0]
    cyr_count = sum(1 for ch in text.lower() if ch in cyrillic_lower)
    en_count = sum(1 for ch in text.lower() if ch in EN_LOWER)
    if cyr_count == 0 and en_count > 0:
        return len(EN_LOWER)
    return len(cyrillic_lower)


def minimal_period(seq: list[int]) -> int:
    n = len(seq)
    for period in range(1, n + 1):
        if n % period == 0 and all(seq[i] == seq[i % period] for i in range(n)):
            return period
    return n


def letter_entropy(text: str) -> float:
    alphabets = select_alphabets(text)
    letters = [ch.lower() for ch in text if any(ch in a for a in alphabets)]
    if not letters:
        return 0.0
    total = len(letters)
    counts = Counter(letters)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def evaluate_readability(
    original: str,
    encrypted: str,
    is_polyalphabetic: bool,
    effective_unique_shifts: int,
) -> str:
    alphabets = select_alphabets(original)
    orig_letters = [ch for ch in original if any(ch in a for a in alphabets)]
    enc_letters = [ch for ch in encrypted if any(ch in a for a in alphabets)]

    if not orig_letters:
        return "Не змінилася (немає літер)"

    same_count = sum(1 for a, b in zip(orig_letters, enc_letters) if a == b)
    same_ratio = same_count / len(orig_letters)

    if same_ratio == 1.0:
        return "Висока (текст не змінено)"
    if same_ratio >= 0.5:
        return f"Середня (збіг {same_ratio * 100:.0f}% літер)"
    if not is_polyalphabetic or effective_unique_shifts <= 1:
        return "Низька (частоти літер збережено)"
    return "Дуже низька (частоти приховано)"


def evaluate_caesar_complexity(shift: int, alphabet_size: int) -> str:
    if shift % alphabet_size == 0:
        return "Відсутня (нульовий зсув)"
    bits = math.log2(alphabet_size)
    return f"Дуже низька ({alphabet_size} вар., ~{bits:.1f} біт)"


def evaluate_vigenere_complexity(
    key: str,
    alphabet_size: int,
    cyrillic_lower: str = UK_LOWER,
) -> str:
    shifts = [s % alphabet_size for s in extract_key_shifts(key, cyrillic_lower)]
    if all(s == 0 for s in shifts):
        return "Відсутня (нульовий зсув)"

    period = minimal_period(shifts)
    unique_shifts = len(set(shifts))
    bits = period * math.log2(alphabet_size)

    if period == 1 or unique_shifts == 1:
        return f"Дуже низька (зводиться до Цезаря, ~{bits:.1f} біт)"
    if period <= 3:
        return f"Низька (довжина {period}, ~{bits:.1f} біт)"
    if period <= 6:
        return f"Середня (довжина {period}, ~{bits:.1f} біт)"
    if period <= 10:
        return f"Висока (довжина {period}, ~{bits:.1f} біт)"
    return f"Дуже висока (довжина {period}, ~{bits:.1f} біт)"


def format_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [
        max(len(headers[col]), *(len(row[col]) for row in rows))
        for col in range(len(headers))
    ]
    border = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def format_row(values: list[str]) -> str:
        return "| " + " | ".join(val.ljust(widths[i]) for i, val in enumerate(values)) + " |"

    lines = [border, format_row(headers), border]
    for row in rows:
        lines.append(format_row(row))
    lines.append(border)
    return "\n".join(lines)


def read_non_empty_text() -> str:
    while True:
        text = input("Введіть текст для шифрування: ")
        if text.strip():
            return text
        print("Помилка: текст не може бути порожнім. Спробуйте ще раз.")


def read_caesar_shift() -> int:
    while True:
        raw = input("Введіть зсув для шифру Цезаря (ціле число): ").strip()
        try:
            return int(raw)
        except ValueError:
            print("Помилка: введіть коректне ціле число (наприклад, 3 або -5).")


def read_vigenere_key() -> str:
    while True:
        key = input("Введіть ключ для шифру Віженера (слово з літер): ").strip()
        if extract_key_shifts(key):
            return key
        print("Помилка: ключ має містити щонайменше одну українську або англійську літеру.")

def main() -> None:
    print("=" * 60)
    print("   Порівняння алгоритмів шифрування: Цезар та Віженер")
    print("=" * 60)
    print()

    try:
        plaintext = read_non_empty_text()
        caesar_shift = read_caesar_shift()
        vigenere_key = read_vigenere_key()
    except (KeyboardInterrupt, EOFError):
        print("\nВведення перервано користувачем.")
        return

    caesar_result = caesar_encrypt(plaintext, caesar_shift)
    vigenere_result = vigenere_encrypt(plaintext, vigenere_key)
    cyrillic_lower = select_alphabets(plaintext)[0]
    alphabet_size = detect_alphabet_size(plaintext)
    vigenere_shifts = extract_key_shifts(vigenere_key, cyrillic_lower)
    vigenere_unique_shifts = len({s % alphabet_size for s in vigenere_shifts})

    print("\n" + "=" * 60)
    print("Результати шифрування")
    print("=" * 60)
    result_items = [
        ("Вихідний текст:", plaintext),
        (f"Шифр Цезаря (зсув = {caesar_shift}):", caesar_result),
        (f"Шифр Віженера (ключ = '{vigenere_key}'):", vigenere_result),
    ]
    label_width = max(len(label) for label, _ in result_items)
    for label, value in result_items:
        print(f"{label.ljust(label_width)} {value}")

    headers = [
        "Алгоритм",
        "Довжина результату",
        "Читабельність",
        "Складність ключа",
    ]
    rows = [
        [
            "Шифр Цезаря",
            f"{len(caesar_result)} симв.",
            evaluate_readability(
                plaintext,
                caesar_result,
                is_polyalphabetic=False,
                effective_unique_shifts=1 if caesar_shift % alphabet_size != 0 else 0,
            ),
            evaluate_caesar_complexity(caesar_shift, alphabet_size),
        ],
        [
            "Шифр Віженера",
            f"{len(vigenere_result)} симв.",
            evaluate_readability(
                plaintext,
                vigenere_result,
                is_polyalphabetic=True,
                effective_unique_shifts=vigenere_unique_shifts,
            ),
            evaluate_vigenere_complexity(vigenere_key, alphabet_size, cyrillic_lower),
        ],
    ]

    print("\nПорівняльна таблиця:")
    print(format_table(headers, rows))

    orig_entropy = letter_entropy(plaintext)
    caesar_entropy = letter_entropy(caesar_result)
    vigenere_entropy = letter_entropy(vigenere_result)
    print(
        f"\nДодатково — ентропія літер (біт/симв.): "
        f"вихідний = {orig_entropy:.2f}, "
        f"Цезар = {caesar_entropy:.2f}, "
        f"Віженер = {vigenere_entropy:.2f}."
    )

if __name__ == "__main__":
    main()
