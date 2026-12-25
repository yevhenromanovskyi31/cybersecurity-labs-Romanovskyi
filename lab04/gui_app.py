"""
Графічний інтерфейс (Tkinter) для спрощеної системи цифрових підписів
із демонстрацією принципів асиметричного шифрування (RSA).
"""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Optional

from crypto_engine import (
    HASH_ALGORITHMS,
    SUPPORTED_KEY_BITS,
    KeyPair,
    PublicKey,
    SignaturePackage,
    flip_one_char,
    generate_keypair_from_personal_data,
    run_tamper_demonstration,
    sign_bytes,
    tamper_signature_hex,
    verify_bytes,
)

SAMPLE_RESUME_TEXT = """РЕЗЮМЕ
ПІБ: Петренко Олександр Іванович
Дата народження: 15.03.1995
Посада: Інженер з інформаційної безпеки
Очікувана заробітна плата: 45000 грн
Досвід роботи: 4 роки у сфері криптографічного захисту інформації.
Навички: Python, RSA, SHA-256, PKI, аудит безпеки.
Дата складання: 25.12.2026
"""


class DigitalSignatureApp(tk.Tk):
    """Головне вікно системи цифрових підписів."""

    BG = "#f4f6fa"
    CARD_BG = "#ffffff"
    ACCENT = "#1d4ed8"
    ACCENT_DARK = "#1e3a8a"
    TEXT = "#0f172a"
    MUTED = "#475569"
    SUCCESS_BG = "#dcfce7"
    SUCCESS_FG = "#166534"
    ERROR_BG = "#fee2e2"
    ERROR_FG = "#991b1b"
    BORDER = "#cbd5e1"

    def __init__(self) -> None:
        super().__init__()
        self.title("Система цифрових підписів — Асиметричне шифрування (RSA)")
        self.geometry("1120x780")
        self.minsize(960, 680)
        self.configure(bg=self.BG)

        # Стан застосунку
        self.current_keypair: Optional[KeyPair] = None
        self.current_signature: Optional[SignaturePackage] = None
        self.sign_file_path: Optional[Path] = None
        self.verify_file_path: Optional[Path] = None

        self._configure_styles()
        self._build_header()
        self._build_notebook()
        self._build_statusbar()

        # Автоматично генеруємо стартову пару ключів для демонстрації прикладу із завдання
        self._on_generate_keys(silent=True)

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        style.configure("TFrame", background=self.BG)
        style.configure("Card.TFrame", background=self.CARD_BG, relief="solid", borderwidth=1)
        style.configure("TLabel", background=self.BG, foreground=self.TEXT, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=self.CARD_BG, foreground=self.TEXT, font=("Segoe UI", 10))
        style.configure("CardMuted.TLabel", background=self.CARD_BG, foreground=self.MUTED, font=("Segoe UI", 9))
        style.configure("Section.TLabel", background=self.CARD_BG, foreground=self.ACCENT_DARK, font=("Segoe UI", 11, "bold"))
        style.configure("TLabelframe", background=self.CARD_BG, foreground=self.ACCENT_DARK, font=("Segoe UI", 10, "bold"))
        style.configure("TLabelframe.Label", background=self.CARD_BG, foreground=self.ACCENT_DARK, font=("Segoe UI", 10, "bold"))

        style.configure(
            "Accent.TButton",
            background=self.ACCENT,
            foreground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            padding=(12, 6),
        )
        style.map(
            "Accent.TButton",
            background=[("active", self.ACCENT_DARK), ("pressed", self.ACCENT_DARK)],
        )
        style.configure("TButton", font=("Segoe UI", 9), padding=(10, 5))
        style.configure("TNotebook", background=self.BG, borderwidth=0)
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 8))
        style.map(
            "TNotebook.Tab",
            background=[("selected", self.CARD_BG)],
            foreground=[("selected", self.ACCENT)],
        )

    def _build_header(self) -> None:
        header = tk.Frame(self, bg=self.ACCENT_DARK, height=64)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)

        title_lbl = tk.Label(
            header,
            text="Система цифрових підписів (RSA + Модульна арифметика)",
            bg=self.ACCENT_DARK,
            fg="#ffffff",
            font=("Segoe UI", 15, "bold"),
        )
        title_lbl.pack(side=tk.LEFT, padx=18, pady=(10, 0), anchor="w")

        self.header_key_badge = tk.Label(
            header,
            text="Ключі не згенеровано",
            bg="#1e40af",
            fg="#e2e8f0",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
        )
        self.header_key_badge.pack(side=tk.RIGHT, padx=18, pady=14)

    def _build_notebook(self) -> None:
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=14, pady=(12, 8))

        self.tab_keys = ttk.Frame(self.notebook)
        self.tab_sign = ttk.Frame(self.notebook)
        self.tab_verify = ttk.Frame(self.notebook)
        self.tab_tamper = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_keys, text="1. Генерація ключів")
        self.notebook.add(self.tab_sign, text="2. Підпис документа")
        self.notebook.add(self.tab_verify, text="3. Перевірка підпису")
        self.notebook.add(self.tab_tamper, text="4. Демонстрація підробок")

        self._build_keys_tab()
        self._build_sign_tab()
        self._build_verify_tab()
        self._build_tamper_tab()

    def _build_statusbar(self) -> None:
        self.status_var = tk.StringVar(value="Готово до роботи.")
        bar = tk.Label(
            self,
            textvariable=self.status_var,
            bg="#e2e8f0",
            fg=self.TEXT,
            anchor="w",
            font=("Segoe UI", 9),
            padx=14,
            pady=5,
        )
        bar.pack(fill=tk.X, side=tk.BOTTOM)

    def _set_status(self, message: str) -> None:
        self.status_var.set(message)

    # ------------------------------------------------------------------
    # Вкладка 1: Генерація ключів
    # ------------------------------------------------------------------
    def _build_keys_tab(self) -> None:
        container = ttk.Frame(self.tab_keys)
        container.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Ліва панель: введення персональних даних
        left = ttk.LabelFrame(container, text="Персональні дані та параметри RSA", padding=14)
        left.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))

        self.surname_var = tk.StringVar(value="Петренко")
        self.birth_var = tk.StringVar(value="15031995")
        self.secret_var = tk.StringVar(value="secret_word")
        self.key_bits_var = tk.IntVar(value=512)
        self.default_hash_var = tk.StringVar(value="SHA-256")
        self.show_secret_var = tk.BooleanVar(value=True)

        ttk.Label(left, text="Прізвище / Власник ключа:", style="Card.TLabel").pack(anchor="w")
        ttk.Entry(left, textvariable=self.surname_var, width=32, font=("Segoe UI", 10)).pack(fill=tk.X, pady=(2, 10))

        ttk.Label(left, text="Дата народження (наприклад, 15031995):", style="Card.TLabel").pack(anchor="w")
        ttk.Entry(left, textvariable=self.birth_var, width=32, font=("Segoe UI", 10)).pack(fill=tk.X, pady=(2, 10))

        ttk.Label(left, text="Секретне слово:", style="Card.TLabel").pack(anchor="w")
        self.secret_entry = ttk.Entry(left, textvariable=self.secret_var, width=32, font=("Segoe UI", 10))
        self.secret_entry.pack(fill=tk.X, pady=(2, 4))

        ttk.Checkbutton(
            left,
            text="Показувати секретне слово",
            variable=self.show_secret_var,
            command=self._toggle_secret_visibility,
        ).pack(anchor="w", pady=(0, 10))

        ttk.Label(left, text="Розмір модуля RSA (біт):", style="Card.TLabel").pack(anchor="w")
        bits_combo = ttk.Combobox(
            left,
            textvariable=self.key_bits_var,
            values=list(SUPPORTED_KEY_BITS),
            state="readonly",
            width=29,
        )
        bits_combo.pack(fill=tk.X, pady=(2, 10))

        ttk.Label(left, text="Алгоритм хешування за замовчуванням:", style="Card.TLabel").pack(anchor="w")
        hash_combo = ttk.Combobox(
            left,
            textvariable=self.default_hash_var,
            values=list(HASH_ALGORITHMS.keys()),
            state="readonly",
            width=29,
        )
        hash_combo.pack(fill=tk.X, pady=(2, 4))
        hash_combo.bind("<<ComboboxSelected>>", self._sync_hash_algorithm)

        self.hash_desc_lbl = ttk.Label(left, text=HASH_ALGORITHMS["SHA-256"][1], style="CardMuted.TLabel")
        self.hash_desc_lbl.pack(anchor="w", pady=(0, 14))

        ttk.Button(
            left,
            text="Згенерувати пару ключів",
            style="Accent.TButton",
            command=self._on_generate_keys,
        ).pack(fill=tk.X, pady=(0, 8))

        btn_row = ttk.Frame(left)
        btn_row.pack(fill=tk.X, pady=(4, 0))
        ttk.Button(btn_row, text="Експорт ключів (.json)", command=self._on_export_keys).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4)
        )
        ttk.Button(btn_row, text="Імпорт публічного ключа", command=self._on_import_public_key).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=(4, 0)
        )

        # Підказка про математику
        math_hint = (
            "Принцип асиметричної математики:\n"
            "• Seed = Hash(Прізвище | Дата | Секрет)\n"
            "• Прості числа p, q генеруються з Seed\n"
            "• n = p · q,  φ(n) = (p - 1)(q - 1)\n"
            "• Публічний ключ: (e, n)\n"
            "• Приватний ключ: (d, n), де e·d ≡ 1 (mod φ(n))\n"
            "• Підпис: S = H^d mod n\n"
            "• Перевірка: H' = S^e mod n == H mod n"
        )
        hint_box = tk.Label(
            left,
            text=math_hint,
            justify=tk.LEFT,
            bg="#eff6ff",
            fg="#1e3a8a",
            font=("Consolas", 9),
            padx=10,
            pady=10,
            relief="solid",
            bd=1,
        )
        hint_box.pack(fill=tk.X, pady=(16, 0))

        # Права панель: детальний математичний вивід згенерованої пари
        right = ttk.LabelFrame(container, text="Згенерована пара ключів та математичні параметри", padding=12)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.keys_output = scrolledtext.ScrolledText(
            right,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#0f172a",
            fg="#e2e8f0",
            insertbackground="#ffffff",
            relief="flat",
            padx=12,
            pady=10,
        )
        self.keys_output.pack(fill=tk.BOTH, expand=True)
        self.keys_output.tag_configure("heading", foreground="#38bdf8", font=("Consolas", 10, "bold"))
        self.keys_output.tag_configure("ok", foreground="#4ade80", font=("Consolas", 10, "bold"))
        self.keys_output.tag_configure("secret", foreground="#fbbf24")
        self.keys_output.tag_configure("public", foreground="#a7f3d0")

    def _toggle_secret_visibility(self) -> None:
        self.secret_entry.configure(show="" if self.show_secret_var.get() else "•")

    def _sync_hash_algorithm(self, _event=None) -> None:
        algo = self.default_hash_var.get()
        self.hash_desc_lbl.configure(text=HASH_ALGORITHMS[algo][1])
        if hasattr(self, "sign_hash_var"):
            self.sign_hash_var.set(algo)
        if hasattr(self, "verify_hash_var"):
            self.verify_hash_var.set(algo)
        if hasattr(self, "tamper_hash_var"):
            self.tamper_hash_var.set(algo)

    def _on_generate_keys(self, silent: bool = False) -> None:
        try:
            kp = generate_keypair_from_personal_data(
                surname=self.surname_var.get(),
                birth_date=self.birth_var.get(),
                secret_word=self.secret_var.get(),
                key_bits=int(self.key_bits_var.get()),
                seed_hash_algorithm=self.default_hash_var.get(),
            )
        except Exception as exc:
            if not silent:
                messagebox.showerror("Помилка генерації ключів", str(exc))
            return

        self.current_keypair = kp
        self.header_key_badge.configure(
            text=f"Активний ключ: {kp.public_key.owner} | RSA-{kp.key_bits} | e={kp.public_key.e}"
        )

        # Заповнюємо поля публічного ключа на вкладці перевірки
        self.verify_pub_e_var.set(str(kp.public_key.e))
        self.verify_pub_n_text.delete("1.0", tk.END)
        self.verify_pub_n_text.insert("1.0", hex(kp.public_key.n))

        # Відображаємо математичні кроки
        self.keys_output.configure(state=tk.NORMAL)
        self.keys_output.delete("1.0", tk.END)
        self.keys_output.insert(tk.END, "=== 1. ДЕТАЛІ ДЕТЕРМІНОВАНОГО ЗЕРНА (SEED) ===\n", "heading")
        self.keys_output.insert(tk.END, f"Вхідний рядок : {kp.seed_string}\n")
        self.keys_output.insert(tk.END, f"Хеш зерна     : {kp.seed_hash_hex}\n\n")

        self.keys_output.insert(tk.END, f"=== 2. ПРОСТІ ЧИСЛА ТА МОДУЛЬНА АРИФМЕТИКА (RSA-{kp.key_bits}) ===\n", "heading")
        self.keys_output.insert(tk.END, f"p ({kp.p.bit_length()} біт)  : 0x{kp.p:x}\n")
        self.keys_output.insert(tk.END, f"q ({kp.q.bit_length()} біт)  : 0x{kp.q:x}\n")
        self.keys_output.insert(tk.END, f"n = p · q ({kp.n.bit_length()} біт):\n  0x{kp.n:x}\n")
        self.keys_output.insert(tk.END, f"φ(n) = (p-1)(q-1):\n  0x{kp.phi:x}\n\n")

        self.keys_output.insert(tk.END, "=== 3. ПУБЛІЧНИЙ КЛЮЧ (можна передавати іншим) ===\n", "heading")
        self.keys_output.insert(tk.END, f"e (публічна експонента): {kp.public_key.e}\n", "public")
        self.keys_output.insert(tk.END, f"n (модуль)             : 0x{kp.public_key.n:x}\n\n", "public")

        self.keys_output.insert(tk.END, "=== 4. ПРИВАТНИЙ КЛЮЧ (зберігати в таємниці!) ===\n", "heading")
        self.keys_output.insert(tk.END, f"d = e^(-1) mod φ(n)    :\n  0x{kp.private_key.d:x}\n\n", "secret")

        check_text = "УСПІШНО (== 1)" if kp.identity_check_passed else "ПОМИЛКА"
        self.keys_output.insert(tk.END, "=== 5. ПЕРЕВІРКА МАТЕМАТИЧНОЇ ТОТОЖНОСТІ ===\n", "heading")
        self.keys_output.insert(tk.END, f"(e · d) mod φ(n) = {(kp.public_key.e * kp.private_key.d) % kp.phi}  ->  {check_text}\n", "ok")
        self.keys_output.configure(state=tk.DISABLED)

        self._set_status(
            f"Згенеровано пару ключів RSA-{kp.key_bits} для власника «{kp.public_key.owner}». "
            f"Тотожність e·d ≡ 1 (mod φ(n)) підтверджена."
        )

    def _on_export_keys(self) -> None:
        if not self.current_keypair:
            messagebox.showwarning("Немає ключів", "Спочатку згенеруйте пару ключів.")
            return
        path = filedialog.asksaveasfilename(
            title="Зберегти пару ключів у JSON",
            defaultextension=".json",
            initialfile=f"keys_{self.current_keypair.public_key.owner}.json",
            filetypes=[("JSON файли", "*.json"), ("Усі файли", "*.*")],
        )
        if not path:
            return
        Path(path).write_text(self.current_keypair.export_json(include_private=True), encoding="utf-8")
        self._set_status(f"Ключі експортовано у файл: {path}")

    def _on_import_public_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Виберіть файл ключів або підпису (.json)",
            filetypes=[("JSON файли", "*.json"), ("Усі файли", "*.*")],
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            pub_dict = data.get("public_key", data)
            pub = PublicKey.from_dict(pub_dict)
            self.verify_pub_e_var.set(str(pub.e))
            self.verify_pub_n_text.delete("1.0", tk.END)
            self.verify_pub_n_text.insert("1.0", hex(pub.n))
            self._set_status(f"Публічний ключ ({pub.owner or 'невідомий'}) імпортовано на вкладку перевірки.")
            self.notebook.select(self.tab_verify)
        except Exception as exc:
            messagebox.showerror("Помилка імпорту", f"Не вдалося прочитати публічний ключ:\n{exc}")

    # ------------------------------------------------------------------
    # Вкладка 2: Підпис документа
    # ------------------------------------------------------------------
    def _build_sign_tab(self) -> None:
        container = ttk.Frame(self.tab_sign)
        container.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Верхній блок: вибір джерела документа
        top_bar = ttk.LabelFrame(container, text="Джерело документа для підпису", padding=10)
        top_bar.pack(fill=tk.X, pady=(0, 8))

        self.sign_mode_var = tk.StringVar(value="text")
        self.sign_hash_var = tk.StringVar(value="SHA-256")
        self.sign_file_lbl_var = tk.StringVar(value="Файл не вибрано")

        ttk.Radiobutton(
            top_bar, text="Текстовий документ", variable=self.sign_mode_var, value="text", command=self._update_sign_mode
        ).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Radiobutton(
            top_bar, text="Файл з диска (.pdf, .txt, .docx тощо)", variable=self.sign_mode_var, value="file", command=self._update_sign_mode
        ).pack(side=tk.LEFT, padx=(0, 12))

        self.sign_choose_file_btn = ttk.Button(top_bar, text="Вибрати файл...", command=self._choose_sign_file)
        self.sign_choose_file_btn.pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(top_bar, text="Завантажити приклад резюме", command=self._load_sample_resume).pack(side=tk.LEFT, padx=(0, 14))

        ttk.Label(top_bar, text="Хеш:", style="Card.TLabel").pack(side=tk.LEFT, padx=(4, 4))
        ttk.Combobox(
            top_bar,
            textvariable=self.sign_hash_var,
            values=list(HASH_ALGORITHMS.keys()),
            state="readonly",
            width=12,
        ).pack(side=tk.LEFT)

        file_info_bar = ttk.Frame(container)
        file_info_bar.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(file_info_bar, textvariable=self.sign_file_lbl_var, foreground=self.MUTED).pack(side=tk.LEFT)

        # Основна область: текст документа та результат підпису
        paned = ttk.Panedwindow(container, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True)

        doc_frame = ttk.LabelFrame(paned, text="Вміст документа (для текстового режиму)", padding=8)
        self.sign_doc_text = scrolledtext.ScrolledText(doc_frame, height=10, font=("Consolas", 10), wrap=tk.WORD)
        self.sign_doc_text.pack(fill=tk.BOTH, expand=True)
        self.sign_doc_text.insert("1.0", SAMPLE_RESUME_TEXT)
        paned.add(doc_frame, weight=3)

        # Кнопки дій
        action_bar = ttk.Frame(container)
        action_bar.pack(fill=tk.X, pady=8)

        ttk.Button(
            action_bar,
            text="Підписати документ приватним ключем (S = H^d mod n)",
            style="Accent.TButton",
            command=self._on_sign_document,
        ).pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(
            action_bar,
            text="Передати на вкладку «Перевірка» →",
            command=self._send_to_verify_tab,
        ).pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(
            action_bar,
            text="Зберегти підпис (.sig.json)",
            command=self._on_save_signature,
        ).pack(side=tk.LEFT)

        res_frame = ttk.LabelFrame(paned, text="Результат створення цифрового підпису", padding=8)
        self.sign_result_text = scrolledtext.ScrolledText(
            res_frame, height=9, font=("Consolas", 10), wrap=tk.WORD, bg="#f8fafc"
        )
        self.sign_result_text.pack(fill=tk.BOTH, expand=True)
        paned.add(res_frame, weight=3)

        self._update_sign_mode()

    def _update_sign_mode(self) -> None:
        is_file = self.sign_mode_var.get() == "file"
        self.sign_choose_file_btn.configure(state=tk.NORMAL if is_file else tk.DISABLED)
        self.sign_doc_text.configure(state=tk.DISABLED if is_file else tk.NORMAL)

    def _load_sample_resume(self) -> None:
        self.sign_mode_var.set("text")
        self._update_sign_mode()
        self.sign_doc_text.delete("1.0", tk.END)
        self.sign_doc_text.insert("1.0", SAMPLE_RESUME_TEXT)
        self.sign_file_lbl_var.set("Завантажено вбудований приклад: резюме_Петренко.txt")

    def _choose_sign_file(self) -> None:
        path = filedialog.askopenfilename(title="Виберіть документ для підпису")
        if not path:
            return
        self.sign_file_path = Path(path)
        size = self.sign_file_path.stat().st_size
        self.sign_file_lbl_var.set(f"Вибрано файл: {self.sign_file_path.name} ({size:,} байт)")

    def _on_sign_document(self) -> None:
        if not self.current_keypair:
            messagebox.showwarning("Немає ключів", "Спочатку згенеруйте пару ключів на вкладці 1.")
            return

        algo = self.sign_hash_var.get()
        if self.sign_mode_var.get() == "file":
            if not self.sign_file_path or not self.sign_file_path.exists():
                messagebox.showwarning("Файл не вибрано", "Оберіть файл для підпису.")
                return
            data = self.sign_file_path.read_bytes()
            doc_name = self.sign_file_path.name
        else:
            text = self.sign_doc_text.get("1.0", "end-1c")
            data = text.encode("utf-8")
            doc_name = f"резюме_{self.current_keypair.public_key.owner}.txt"

        try:
            pkg = sign_bytes(
                data,
                private_key=self.current_keypair.private_key,
                public_key=self.current_keypair.public_key,
                hash_algorithm=algo,
                document_name=doc_name,
            )
        except Exception as exc:
            messagebox.showerror("Помилка підпису", str(exc))
            return

        self.current_signature = pkg

        self.sign_result_text.delete("1.0", tk.END)
        self.sign_result_text.insert(
            tk.END,
            f"Документ          : {pkg.document_name} ({len(data)} байт)\n"
            f"Підписувач        : {pkg.signer}\n"
            f"Час підпису       : {pkg.created_at}\n"
            f"Алгоритм хешу     : {pkg.hash_algorithm}\n"
            f"Хеш документа (H) : {pkg.document_hash_hex}\n"
            f"H mod n           : {pkg.hash_mod_n_hex}\n\n"
            f"Цифровий підпис S = (H mod n)^d mod n (HEX):\n"
            f"{pkg.signature_hex}\n",
        )
        self._set_status(f"Документ «{doc_name}» успішно підписано ({algo}, RSA-{pkg.public_key.key_bits}).")

    def _send_to_verify_tab(self) -> None:
        if not self.current_signature:
            messagebox.showinfo("Немає підпису", "Спочатку створіть цифровий підпис.")
            return

        pkg = self.current_signature
        self.verify_hash_var.set(pkg.hash_algorithm)
        self.verify_pub_e_var.set(str(pkg.public_key.e))
        self.verify_pub_n_text.delete("1.0", tk.END)
        self.verify_pub_n_text.insert("1.0", hex(pkg.public_key.n))

        self.verify_sig_text.delete("1.0", tk.END)
        self.verify_sig_text.insert("1.0", pkg.signature_hex)

        if self.sign_mode_var.get() == "file" and self.sign_file_path:
            self.verify_mode_var.set("file")
            self.verify_file_path = self.sign_file_path
            self.verify_file_lbl_var.set(f"Файл для перевірки: {self.verify_file_path.name}")
            self._update_verify_mode()
        else:
            self.verify_mode_var.set("text")
            self._update_verify_mode()
            self.verify_doc_text.delete("1.0", tk.END)
            self.verify_doc_text.insert("1.0", self.sign_doc_text.get("1.0", "end-1c"))

        self.notebook.select(self.tab_verify)
        self._set_status("Документ, підпис і публічний ключ передано на вкладку перевірки.")

    def _on_save_signature(self) -> None:
        if not self.current_signature:
            messagebox.showwarning("Немає підпису", "Спочатку підпишіть документ.")
            return
        path = filedialog.asksaveasfilename(
            title="Зберегти цифровий підпис",
            defaultextension=".sig.json",
            initialfile=f"{self.current_signature.document_name}.sig.json",
            filetypes=[("Файли підпису", "*.sig.json"), ("JSON файли", "*.json"), ("Усі файли", "*.*")],
        )
        if not path:
            return
        Path(path).write_text(self.current_signature.to_json(), encoding="utf-8")
        self._set_status(f"Цифровий підпис збережено у файл: {path}")

    # ------------------------------------------------------------------
    # Вкладка 3: Перевірка підпису
    # ------------------------------------------------------------------
    def _build_verify_tab(self) -> None:
        container = ttk.Frame(self.tab_verify)
        container.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Верхня панель налаштувань
        top = ttk.LabelFrame(container, text="Джерело документа та підпису", padding=10)
        top.pack(fill=tk.X, pady=(0, 8))

        self.verify_mode_var = tk.StringVar(value="text")
        self.verify_hash_var = tk.StringVar(value="SHA-256")
        self.verify_file_lbl_var = tk.StringVar(value="Файл не вибрано")

        ttk.Radiobutton(
            top, text="Текстовий документ", variable=self.verify_mode_var, value="text", command=self._update_verify_mode
        ).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Radiobutton(
            top, text="Файл з диска", variable=self.verify_mode_var, value="file", command=self._update_verify_mode
        ).pack(side=tk.LEFT, padx=(0, 10))

        self.verify_choose_file_btn = ttk.Button(top, text="Вибрати файл...", command=self._choose_verify_file)
        self.verify_choose_file_btn.pack(side=tk.LEFT, padx=(0, 8))

        ttk.Button(top, text="Завантажити .sig.json", command=self._on_load_signature_json).pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(top, text="Хеш:", style="Card.TLabel").pack(side=tk.LEFT, padx=(4, 4))
        ttk.Combobox(
            top,
            textvariable=self.verify_hash_var,
            values=list(HASH_ALGORITHMS.keys()),
            state="readonly",
            width=12,
        ).pack(side=tk.LEFT)

        ttk.Label(container, textvariable=self.verify_file_lbl_var, foreground=self.MUTED).pack(anchor="w", pady=(0, 4))

        # Середня секція: дві колонки (документ ліворуч, підпис + публічний ключ праворуч)
        mid = ttk.Frame(container)
        mid.pack(fill=tk.BOTH, expand=True)

        left_col = ttk.LabelFrame(mid, text="Документ для перевірки (можна змінити текст, щоб змоделювати підробку)", padding=8)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))

        self.verify_doc_text = scrolledtext.ScrolledText(left_col, height=11, font=("Consolas", 10), wrap=tk.WORD)
        self.verify_doc_text.pack(fill=tk.BOTH, expand=True)
        self.verify_doc_text.insert("1.0", SAMPLE_RESUME_TEXT)

        tamper_quick_row = ttk.Frame(left_col)
        tamper_quick_row.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(tamper_quick_row, text="Змінити 1 символ у тексті", command=self._quick_tamper_verify_doc).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(tamper_quick_row, text="Спотворити 1 біт підпису", command=self._quick_tamper_verify_sig).pack(
            side=tk.LEFT
        )

        right_col = ttk.LabelFrame(mid, text="Цифровий підпис та публічний ключ (e, n)", padding=8)
        right_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        ttk.Label(right_col, text="Цифровий підпис S (HEX):", style="Card.TLabel").pack(anchor="w")
        self.verify_sig_text = scrolledtext.ScrolledText(right_col, height=4, font=("Consolas", 9), wrap=tk.CHAR)
        self.verify_sig_text.pack(fill=tk.X, pady=(2, 8))

        e_row = ttk.Frame(right_col)
        e_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(e_row, text="Публічна експонента e:", style="Card.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.verify_pub_e_var = tk.StringVar(value="65537")
        ttk.Entry(e_row, textvariable=self.verify_pub_e_var, width=18, font=("Consolas", 10)).pack(side=tk.LEFT)

        ttk.Label(right_col, text="Публічний модуль n (HEX):", style="Card.TLabel").pack(anchor="w")
        self.verify_pub_n_text = scrolledtext.ScrolledText(right_col, height=4, font=("Consolas", 9), wrap=tk.CHAR)
        self.verify_pub_n_text.pack(fill=tk.X, pady=(2, 6))

        # Кнопка перевірки
        verify_btn_row = ttk.Frame(container)
        verify_btn_row.pack(fill=tk.X, pady=8)
        ttk.Button(
            verify_btn_row,
            text="Перевірити цифровий підпис (H' = S^e mod n == H mod n)",
            style="Accent.TButton",
            command=self._on_verify_signature,
        ).pack(side=tk.LEFT)

        # Банер результату
        self.verify_banner = tk.Label(
            container,
            text="Очікується перевірка підпису...",
            bg="#e2e8f0",
            fg=self.TEXT,
            font=("Segoe UI", 13, "bold"),
            pady=10,
            relief="solid",
            bd=1,
        )
        self.verify_banner.pack(fill=tk.X, pady=(0, 6))

        # Детальне порівняння хешів
        self.verify_details = scrolledtext.ScrolledText(
            container, height=7, font=("Consolas", 10), wrap=tk.WORD, bg="#f8fafc"
        )
        self.verify_details.pack(fill=tk.X)
        self._update_verify_mode()

    def _update_verify_mode(self) -> None:
        is_file = self.verify_mode_var.get() == "file"
        self.verify_choose_file_btn.configure(state=tk.NORMAL if is_file else tk.DISABLED)
        self.verify_doc_text.configure(state=tk.DISABLED if is_file else tk.NORMAL)

    def _choose_verify_file(self) -> None:
        path = filedialog.askopenfilename(title="Виберіть файл для перевірки підпису")
        if not path:
            return
        self.verify_file_path = Path(path)
        self.verify_file_lbl_var.set(f"Файл для перевірки: {self.verify_file_path.name}")

    def _on_load_signature_json(self) -> None:
        path = filedialog.askopenfilename(
            title="Виберіть файл цифрового підпису (.sig.json)",
            filetypes=[("Файли підпису", "*.sig.json"), ("JSON файли", "*.json"), ("Усі файли", "*.*")],
        )
        if not path:
            return
        try:
            pkg = SignaturePackage.from_json(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:
            messagebox.showerror("Помилка завантаження", f"Некоректний файл підпису:\n{exc}")
            return

        self.verify_hash_var.set(pkg.hash_algorithm)
        self.verify_sig_text.delete("1.0", tk.END)
        self.verify_sig_text.insert("1.0", pkg.signature_hex)
        self.verify_pub_e_var.set(str(pkg.public_key.e))
        self.verify_pub_n_text.delete("1.0", tk.END)
        self.verify_pub_n_text.insert("1.0", hex(pkg.public_key.n))
        self._set_status(f"Завантажено підпис для документа «{pkg.document_name}» (підписувач: {pkg.signer}).")

    def _quick_tamper_verify_doc(self) -> None:
        if self.verify_mode_var.get() != "text":
            messagebox.showinfo("Текстовий режим", "Швидка зміна символу доступна в текстовому режимі.")
            return
        current = self.verify_doc_text.get("1.0", "end-1c")
        modified = flip_one_char(current)
        self.verify_doc_text.delete("1.0", tk.END)
        self.verify_doc_text.insert("1.0", modified)
        self._set_status("У тексті документа змінено 1 символ. Натисніть «Перевірити цифровий підпис».")

    def _quick_tamper_verify_sig(self) -> None:
        sig = self.verify_sig_text.get("1.0", "end-1c").strip()
        if not sig:
            messagebox.showinfo("Немає підпису", "Поле підпису порожнє.")
            return
        modified = tamper_signature_hex(sig)
        self.verify_sig_text.delete("1.0", tk.END)
        self.verify_sig_text.insert("1.0", modified)
        self._set_status("У цифровому підписі інвертовано 1 біт. Натисніть «Перевірити цифровий підпис».")

    def _on_verify_signature(self) -> None:
        try:
            pub_e = int(self.verify_pub_e_var.get().strip(), 0)
            pub_n = int(self.verify_pub_n_text.get("1.0", "end-1c").strip(), 0)
            if pub_n <= 1 or pub_e <= 0:
                raise ValueError("Публічний ключ (e, n) має містити додатні цілі числа (n > 1).")
            public_key = PublicKey(e=pub_e, n=pub_n)
        except Exception as exc:
            messagebox.showerror("Помилка публічного ключа", f"Некоректні значення (e, n):\n{exc}")
            return

        if self.verify_mode_var.get() == "file":
            if not self.verify_file_path or not self.verify_file_path.exists():
                messagebox.showwarning("Файл не вибрано", "Оберіть файл для перевірки.")
                return
            data = self.verify_file_path.read_bytes()
        else:
            data = self.verify_doc_text.get("1.0", "end-1c").encode("utf-8")

        sig_hex = self.verify_sig_text.get("1.0", "end-1c").strip()
        algo = self.verify_hash_var.get()

        result = verify_bytes(data, signature_hex=sig_hex, public_key=public_key, hash_algorithm=algo)

        if result.is_valid:
            self.verify_banner.configure(
                text=f"✔  {result.status_label}  —  Документ автентичний та незмінений",
                bg=self.SUCCESS_BG,
                fg=self.SUCCESS_FG,
            )
        else:
            self.verify_banner.configure(
                text=f"✖  {result.status_label}  —  Виявлено зміну документа, підпису або невірний ключ!",
                bg=self.ERROR_BG,
                fg=self.ERROR_FG,
            )

        self.verify_details.delete("1.0", tk.END)
        self.verify_details.insert(
            tk.END,
            f"Вердикт                      : {result.status_label}\n"
            f"Пояснення                    : {result.reason}\n"
            f"Алгоритм хешування           : {result.hash_algorithm}\n"
            f"Хеш поточного документа (H)  : {result.current_hash_hex}\n"
            f"Очікуваний (H mod n)         : {result.expected_hash_mod_n_hex}\n"
            f"Розшифрований (S^e mod n)    : {result.decrypted_hash_hex}\n"
            f"Розбіжність (відстань Хеммінга): {result.bit_difference_count} із {result.total_compared_bits} бітів "
            f"({result.bit_difference_percent:.2f}%)\n",
        )
        self._set_status(f"Результат перевірки: {result.status_label}.")

    # ------------------------------------------------------------------
    # Вкладка 4: Лабораторія демонстрації підробок
    # ------------------------------------------------------------------
    def _build_tamper_tab(self) -> None:
        container = ttk.Frame(self.tab_tamper)
        container.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        ctrl = ttk.LabelFrame(container, text="Автоматична демонстрація виявлення підробок і лавинного ефекту", padding=10)
        ctrl.pack(fill=tk.X, pady=(0, 8))

        self.tamper_hash_var = tk.StringVar(value="SHA-256")

        ttk.Label(ctrl, text="Алгоритм хешування:", style="Card.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        ttk.Combobox(
            ctrl,
            textvariable=self.tamper_hash_var,
            values=list(HASH_ALGORITHMS.keys()),
            state="readonly",
            width=12,
        ).pack(side=tk.LEFT, padx=(0, 14))

        ttk.Button(
            ctrl,
            text="Запустити всі 5 сценаріїв перевірки та атак",
            style="Accent.TButton",
            command=self._on_run_tamper_lab,
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(
            ctrl,
            text="Використовує активну пару ключів і текст документа з вкладки 2.",
            style="CardMuted.TLabel",
        ).pack(side=tk.LEFT)

        # Таблиця сценаріїв
        table_frame = ttk.LabelFrame(container, text="Зведена таблиця сценаріїв", padding=8)
        table_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        cols = ("scenario", "status", "avalanche", "description")
        self.tamper_tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=6)
        self.tamper_tree.heading("scenario", text="Сценарій тестування")
        self.tamper_tree.heading("status", text="Результат перевірки")
        self.tamper_tree.heading("avalanche", text="Зміна бітів (%)")
        self.tamper_tree.heading("description", text="Опис модифікації / атаки")

        self.tamper_tree.column("scenario", width=240, anchor="w")
        self.tamper_tree.column("status", width=165, anchor="center")
        self.tamper_tree.column("avalanche", width=120, anchor="center")
        self.tamper_tree.column("description", width=480, anchor="w")

        self.tamper_tree.tag_configure("valid", background=self.SUCCESS_BG, foreground=self.SUCCESS_FG)
        self.tamper_tree.tag_configure("invalid", background=self.ERROR_BG, foreground=self.ERROR_FG)
        self.tamper_tree.pack(fill=tk.BOTH, expand=True)

        # Детальний журнал хешів
        log_frame = ttk.LabelFrame(container, text="Детальне порівняння хешів за сценаріями", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.tamper_report = scrolledtext.ScrolledText(
            log_frame, height=11, font=("Consolas", 9), wrap=tk.WORD, bg="#0f172a", fg="#e2e8f0"
        )
        self.tamper_report.pack(fill=tk.BOTH, expand=True)
        self.tamper_report.tag_configure("title", foreground="#38bdf8", font=("Consolas", 9, "bold"))
        self.tamper_report.tag_configure("ok", foreground="#4ade80", font=("Consolas", 9, "bold"))
        self.tamper_report.tag_configure("fail", foreground="#f87171", font=("Consolas", 9, "bold"))

    def _on_run_tamper_lab(self) -> None:
        if not self.current_keypair:
            messagebox.showwarning("Немає ключів", "Спочатку згенеруйте пару ключів на вкладці 1.")
            return

        doc_text = self.sign_doc_text.get("1.0", "end-1c")
        if not doc_text.strip():
            doc_text = SAMPLE_RESUME_TEXT
        algo = self.tamper_hash_var.get()

        sig_pkg, scenarios = run_tamper_demonstration(doc_text, self.current_keypair, hash_algorithm=algo)

        for row in self.tamper_tree.get_children():
            self.tamper_tree.delete(row)

        self.tamper_report.delete("1.0", tk.END)
        self.tamper_report.insert(
            tk.END,
            f"Підписувач: {sig_pkg.signer} | RSA-{sig_pkg.public_key.key_bits} | Алгоритм: {algo}\n"
            f"Оригінальний підпис S: {sig_pkg.signature_hex}\n"
            + "=" * 92 + "\n\n",
        )

        for sc in scenarios:
            tag = "valid" if sc.is_valid else "invalid"
            self.tamper_tree.insert(
                "",
                tk.END,
                values=(sc.name, sc.status_label, f"{sc.hash_avalanche_percent:.1f}%", sc.description),
                tags=(tag,),
            )

            self.tamper_report.insert(tk.END, f"{sc.name}\n", "title")
            self.tamper_report.insert(
                tk.END,
                f"  Статус              : {sc.status_label} (різниця бітів: {sc.hash_avalanche_percent:.2f}%)\n",
                "ok" if sc.is_valid else "fail",
            )
            self.tamper_report.insert(tk.END, f"  Оригінальний хеш    : {sc.original_hash_hex}\n")
            self.tamper_report.insert(tk.END, f"  Поточний хеш        : {sc.current_hash_hex}\n")
            self.tamper_report.insert(tk.END, f"  Розшифрований (S^e) : {sc.decrypted_hash_hex}\n")
            self.tamper_report.insert(tk.END, f"  Висновок            : {sc.reason}\n\n")

        self._set_status(f"Завершено демонстрацію 5 сценаріїв виявлення підробок ({algo}).")


def run_gui() -> None:
    app = DigitalSignatureApp()
    app.mainloop()
