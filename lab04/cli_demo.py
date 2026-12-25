"""
Консольна (CLI) демонстрація спрощеної системи цифрових підписів (RSA).

Запуск:
    python main.py --cli
    python main.py --cli --hash SHA3-256 --bits 512
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from crypto_engine import (
    HASH_ALGORITHMS,
    generate_keypair_from_personal_data,
    run_tamper_demonstration,
    sign_file,
    verify_file,
)
from gui_app import SAMPLE_RESUME_TEXT


def _short_hex(value: str, keep: int = 24) -> str:
    if len(value) <= keep * 2 + 3:
        return value
    return f"{value[:keep]}...{value[-keep:]}"


def run_cli_demo(
    surname: str = "Петренко",
    birth_date: str = "15031995",
    secret_word: str = "secret_word",
    hash_algorithm: str = "SHA-256",
    key_bits: int = 512,
    file_path: Optional[str] = None,
) -> None:
    print("=" * 80)
    print("  СПРОЩЕНА СИСТЕМА ЦИФРОВИХ ПІДПИСІВ (АСИМЕТРИЧНЕ ШИФРУВАННЯ RSA)")
    print("=" * 80)

    print("\n[1] ГЕНЕРАЦІЯ ПАРИ КЛЮЧІВ З ПЕРСОНАЛЬНИХ ДАНИХ")
    kp = generate_keypair_from_personal_data(
        surname=surname,
        birth_date=birth_date,
        secret_word=secret_word,
        key_bits=key_bits,
        seed_hash_algorithm=hash_algorithm,
    )
    print(f"  Вхідні дані        : {kp.seed_string}")
    print(f"  Хеш зерна          : {kp.seed_hash_hex}")
    print(f"  Розмір модуля RSA  : {kp.key_bits} біт")
    print(f"  p ({kp.p.bit_length()} біт)      : 0x{_short_hex(f'{kp.p:x}', 16)}")
    print(f"  q ({kp.q.bit_length()} біт)      : 0x{_short_hex(f'{kp.q:x}', 16)}")
    print(f"  Модуль n = p * q   : 0x{_short_hex(f'{kp.n:x}', 18)}")
    print(f"  Публічний ключ e   : {kp.public_key.e}")
    print(f"  Приватний ключ d   : 0x{_short_hex(f'{kp.private_key.d:x}', 18)}")
    print(f"  Перевірка (e*d)%φ  : {(kp.public_key.e * kp.private_key.d) % kp.phi} (OK={kp.identity_check_passed})")

    if file_path:
        path = Path(file_path)
        print(f"\n[2] ПІДПИС ТА ПЕРЕВІРКА ФАЙЛУ: {path}")
        pkg = sign_file(path, kp.private_key, kp.public_key, hash_algorithm=hash_algorithm)
        print(f"  Алгоритм хешу      : {pkg.hash_algorithm}")
        print(f"  Хеш файлу          : {pkg.document_hash_hex}")
        print(f"  Підпис S = H^d%n   : {_short_hex(pkg.signature_hex, 20)}")
        ver = verify_file(path, pkg.signature_hex, kp.public_key, hash_algorithm=hash_algorithm)
        print(f"  Перевірка файлу    : {ver.status_label}")
        return

    print(f"\n[2] ПІДПИС ДОКУМЕНТА ТА ДЕМОНСТРАЦІЯ ВИЯВЛЕННЯ ПІДРОБОК ({hash_algorithm})")
    sig_pkg, scenarios = run_tamper_demonstration(SAMPLE_RESUME_TEXT, kp, hash_algorithm=hash_algorithm)
    print(f"  Документ           : {sig_pkg.document_name}")
    print(f"  Хеш документа (H)  : {sig_pkg.document_hash_hex}")
    print(f"  Підпис S = H^d%n   : {_short_hex(sig_pkg.signature_hex, 24)}")

    print("\n[3] РЕЗУЛЬТАТИ 5 СЦЕНАРІЇВ ПЕРЕВІРКИ ТА АТАК")
    print("-" * 80)
    for sc in scenarios:
        marker = "[OK]  " if sc.is_valid else "[FAIL]"
        print(f"{marker} {sc.name}")
        print(f"       Статус         : {sc.status_label} (різниця бітів: {sc.hash_avalanche_percent:.1f}%)")
        print(f"       Поточний хеш   : {_short_hex(sc.current_hash_hex, 20)}")
        print(f"       Розшифр. S^e%n : {_short_hex(sc.decrypted_hash_hex, 20)}")
        print(f"       Пояснення      : {sc.reason}")
        print("-" * 80)

    print("\nПідтримувані алгоритми хешування:", ", ".join(HASH_ALGORITHMS.keys()))
