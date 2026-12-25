"""Модульні тести для спрощеної системи цифрових підписів (RSA)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from crypto_engine import (
    HASH_ALGORITHMS,
    SUPPORTED_KEY_BITS,
    SignaturePackage,
    flip_one_char,
    generate_keypair_from_personal_data,
    is_probable_prime,
    run_tamper_demonstration,
    sign_file,
    sign_text,
    tamper_signature_hex,
    verify_file,
    verify_text,
)


class TestDigitalSignatureSystem(unittest.TestCase):
    def test_deterministic_key_generation_and_rsa_invariants(self) -> None:
        kp1 = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=512)
        kp2 = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=512)

        # Детермінованість: однакові персональні дані дають однакові ключі
        self.assertEqual(kp1.p, kp2.p)
        self.assertEqual(kp1.q, kp2.q)
        self.assertEqual(kp1.public_key.n, kp2.public_key.n)
        self.assertEqual(kp1.private_key.d, kp2.private_key.d)

        # Математичні інваріанти RSA
        self.assertNotEqual(kp1.p, kp1.q)
        self.assertTrue(is_probable_prime(kp1.p))
        self.assertTrue(is_probable_prime(kp1.q))
        self.assertEqual(kp1.n, kp1.p * kp1.q)
        self.assertEqual(kp1.phi, (kp1.p - 1) * (kp1.q - 1))
        self.assertTrue(kp1.identity_check_passed)
        self.assertEqual((kp1.public_key.e * kp1.private_key.d) % kp1.phi, 1)

    def test_different_personal_data_produce_different_keys(self) -> None:
        kp_a = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=256)
        kp_b = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word_2", key_bits=256)
        self.assertNotEqual(kp_a.n, kp_b.n)
        self.assertNotEqual(kp_a.private_key.d, kp_b.private_key.d)

    def test_all_hash_algorithms_and_key_sizes(self) -> None:
        doc = "Тестовий документ резюме Петренка 2026"
        for bits in SUPPORTED_KEY_BITS:
            kp = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=bits)
            for algo in HASH_ALGORITHMS:
                pkg = sign_text(doc, kp.private_key, kp.public_key, hash_algorithm=algo)
                ok = verify_text(doc, pkg.signature_hex, kp.public_key, hash_algorithm=algo)
                self.assertTrue(ok.is_valid, f"Failed valid check for bits={bits}, algo={algo}")
                self.assertEqual(ok.status_label, "Підпис ДІЙСНИЙ")

                # Перевірка виявлення зміни 1 символу
                tampered_doc = flip_one_char(doc)
                bad = verify_text(tampered_doc, pkg.signature_hex, kp.public_key, hash_algorithm=algo)
                self.assertFalse(bad.is_valid, f"Failed tamper detection for bits={bits}, algo={algo}")
                self.assertEqual(bad.status_label, "Підпис ПІДРОБЛЕНИЙ")

    def test_signature_forgery_and_wrong_key_detection(self) -> None:
        kp_owner = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=512)
        kp_other = generate_keypair_from_personal_data("Іваненко", "22081998", "other_secret", key_bits=512)
        doc = "Договір №42 на суму 10000 грн."

        pkg = sign_text(doc, kp_owner.private_key, kp_owner.public_key, hash_algorithm="SHA-256")

        # 1. Пошкоджений підпис (1 біт)
        corrupted_sig = tamper_signature_hex(pkg.signature_hex)
        res_sig = verify_text(doc, corrupted_sig, kp_owner.public_key, hash_algorithm="SHA-256")
        self.assertFalse(res_sig.is_valid)
        self.assertEqual(res_sig.status_label, "Підпис ПІДРОБЛЕНИЙ")

        # 2. Некоректний hex-формат
        res_fmt = verify_text(doc, "zzzz_not_hex", kp_owner.public_key, hash_algorithm="SHA-256")
        self.assertFalse(res_fmt.is_valid)

        # 3. Чужий публічний ключ
        res_key = verify_text(doc, pkg.signature_hex, kp_other.public_key, hash_algorithm="SHA-256")
        self.assertFalse(res_key.is_valid)
        self.assertEqual(res_key.status_label, "Підпис ПІДРОБЛЕНИЙ")

    def test_file_signing_verification_and_json_roundtrip(self) -> None:
        kp = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=512)
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "резюме_Петренко.pdf"
            file_path.write_bytes("%PDF-1.4\n% Fake PDF payload for Петренко\n%%EOF\n".encode("utf-8"))

            pkg = sign_file(file_path, kp.private_key, kp.public_key, hash_algorithm="SHA3-256")
            restored = SignaturePackage.from_json(pkg.to_json())

            self.assertEqual(restored.signature_hex, pkg.signature_hex)
            self.assertEqual(restored.public_key.n, kp.public_key.n)

            valid = verify_file(file_path, restored.signature_hex, restored.public_key, hash_algorithm=restored.hash_algorithm)
            self.assertTrue(valid.is_valid)

            # Змінюємо 1 байт у бінарному файлі
            original_bytes = bytearray(file_path.read_bytes())
            original_bytes[15] ^= 0x01
            file_path.write_bytes(bytes(original_bytes))

            invalid = verify_file(file_path, restored.signature_hex, restored.public_key, hash_algorithm=restored.hash_algorithm)
            self.assertFalse(invalid.is_valid)
            self.assertEqual(invalid.status_label, "Підпис ПІДРОБЛЕНИЙ")

    def test_tamper_demonstration_scenarios(self) -> None:
        kp = generate_keypair_from_personal_data("Петренко", "15031995", "secret_word", key_bits=512)
        _, scenarios = run_tamper_demonstration("Резюме Петренко, оклад 45000 грн.", kp, hash_algorithm="SHA-256")
        self.assertEqual(len(scenarios), 5)
        self.assertTrue(scenarios[0].is_valid)
        for tampered in scenarios[1:]:
            self.assertFalse(tampered.is_valid, f"Expected failure for {tampered.name}")
            self.assertEqual(tampered.status_label, "Підпис ПІДРОБЛЕНИЙ")


if __name__ == "__main__":
    unittest.main()
