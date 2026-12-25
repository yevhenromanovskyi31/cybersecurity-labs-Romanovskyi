"""
Точка входу системи цифрових підписів.

За замовчуванням запускає графічний інтерфейс (Tkinter).
Для запуску консольної демонстрації передайте прапорець --cli.
"""

from __future__ import annotations

import argparse

from crypto_engine import HASH_ALGORITHMS, SUPPORTED_KEY_BITS


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Спрощена система цифрових підписів із демонстрацією принципів асиметричного шифрування (RSA)."
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Запустити консольну демонстрацію замість графічного інтерфейсу.",
    )
    parser.add_argument("--surname", default="Петренко", help="Прізвище власника ключів (для --cli).")
    parser.add_argument("--birth", default="15031995", help="Дата народження (для --cli).")
    parser.add_argument("--secret", default="secret_word", help="Секретне слово (для --cli).")
    parser.add_argument(
        "--hash",
        dest="hash_algo",
        default="SHA-256",
        choices=list(HASH_ALGORITHMS.keys()),
        help="Алгоритм хешування.",
    )
    parser.add_argument(
        "--bits",
        type=int,
        default=512,
        choices=list(SUPPORTED_KEY_BITS),
        help="Розмір модуля RSA у бітах.",
    )
    parser.add_argument("--file", default=None, help="Шлях до файлу для підпису та перевірки у режимі --cli.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.cli:
        from cli_demo import run_cli_demo

        run_cli_demo(
            surname=args.surname,
            birth_date=args.birth,
            secret_word=args.secret,
            hash_algorithm=args.hash_algo,
            key_bits=args.bits,
            file_path=args.file,
        )
    else:
        from gui_app import run_gui

        run_gui()


if __name__ == "__main__":
    main()
