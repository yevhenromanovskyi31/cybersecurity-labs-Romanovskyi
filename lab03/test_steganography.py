"""Модульні тести для перевірки LSB-стеганографії та модуля аналізу зображень."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from analyzer import analyze_images, create_sample_cover_image
from steganography import (
    bits_to_bytes,
    bits_to_text,
    bytes_to_bits,
    calculate_capacity,
    extract_message,
    hide_message,
    text_to_bits,
)


class TestSteganography(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.cover_path = create_sample_cover_image(self.base / "cover.png", width=80, height=60)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_bit_conversions_roundtrip(self) -> None:
        raw = b"\x00\x01\x7f\x80\xffSTEG"
        bits = bytes_to_bits(raw)
        self.assertEqual(len(bits), len(raw) * 8)
        self.assertEqual(bits_to_bytes(bits), raw)

        text = "Привіт, світ! 123 🔐"
        self.assertEqual(bits_to_text(text_to_bits(text)), text)

    def test_hide_and_extract_ukrainian_and_symbols(self) -> None:
        stego_path = self.base / "stego.png"
        secret = (
            "ПІБ: Коваленко Олександр\n"
            "Група: КБ-31 | Email: test@example.ua\n"
            "Символи: ї є ґ Ї Є Ґ — 🔐"
        )
        stats = hide_message(self.cover_path, stego_path, secret)
        recovered = extract_message(stego_path)

        self.assertEqual(recovered, secret)
        self.assertGreater(stats["total_bits_embedded"], 64)
        self.assertLessEqual(stats["channels_changed"], stats["channels_checked"])

    def test_hide_and_extract_empty_message(self) -> None:
        stego_path = self.base / "stego_empty.png"
        hide_message(self.cover_path, stego_path, "")
        self.assertEqual(extract_message(stego_path), "")

    def test_exact_capacity_boundary_and_overflow(self) -> None:
        cap = calculate_capacity(self.cover_path)
        max_msg = "A" * cap["max_payload_bytes"]
        stego_path = self.base / "stego_max.png"
        hide_message(self.cover_path, stego_path, max_msg)
        self.assertEqual(extract_message(stego_path), max_msg)

        overflow_msg = "A" * (cap["max_payload_bytes"] + 1)
        with self.assertRaises(ValueError):
            hide_message(self.cover_path, self.base / "overflow.png", overflow_msg)

    def test_reject_lossy_output_format(self) -> None:
        with self.assertRaises(ValueError):
            hide_message(self.cover_path, self.base / "stego.jpg", "secret")

    def test_extract_from_clean_image_fails(self) -> None:
        with self.assertRaises(ValueError):
            extract_message(self.cover_path)

    def test_analysis_metrics_and_visual_maps(self) -> None:
        stego_path = self.base / "stego_analyze.png"
        diff_path = self.base / "diff.png"
        lsb_path = self.base / "lsb.png"

        hide_message(self.cover_path, stego_path, "Секретне повідомлення для аналізу!")
        report = analyze_images(
            self.cover_path,
            stego_path,
            diff_image_path=diff_path,
            lsb_comparison_path=lsb_path,
        )

        self.assertEqual(report["dimensions"], (80, 60))
        self.assertLessEqual(report["max_channel_diff"], 1)
        self.assertGreater(report["psnr_db"], 50.0)
        self.assertTrue(diff_path.exists())
        self.assertTrue(lsb_path.exists())


if __name__ == "__main__":
    unittest.main()
