"""
Ядро спрощеної системи цифрових підписів на основі асиметричної криптографії (RSA).

Реалізує:
- Детерміновану генерацію пари ключів RSA (приватний та публічний) із персональних даних
  (прізвище/ПІБ, дата народження, секретне слово) за допомогою модульної арифметики.
- Підтримку кількох алгоритмів хешування: SHA-256, SHA-512, SHA3-256, BLAKE2b, MD5.
- Створення цифрового підпису шляхом шифрування хешу документа приватним ключем:
      S = H^d mod n
- Перевірку цифрового підпису шляхом розшифрування публічним ключем:
      H' = S^e mod n, порівняння H' == (H mod n)
- Демонстрацію виявлення підробок, змін у документах та лавинного ефекту.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple


# Підтримувані алгоритми хешування
HASH_ALGORITHMS: Dict[str, Tuple[Callable[[bytes], bytes], str]] = {
    "SHA-256": (lambda data: hashlib.sha256(data).digest(), "256 біт (стандарт, рекомендовано)"),
    "SHA-512": (lambda data: hashlib.sha512(data).digest(), "512 біт (підвищена криптостійкість)"),
    "SHA3-256": (lambda data: hashlib.sha3_256(data).digest(), "256 біт (Keccak / SHA-3)"),
    "BLAKE2b": (lambda data: hashlib.blake2b(data, digest_size=32).digest(), "256 біт (висока швидкість)"),
    "MD5": (lambda data: hashlib.md5(data).digest(), "128 біт (застарілий, для демонстрації)"),
}

SUPPORTED_KEY_BITS = (256, 512, 1024)


# ---------------------------------------------------------------------------
# Математичні примітиви модульної арифметики та тестування простоти
# ---------------------------------------------------------------------------

def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Розширений алгоритм Евкліда: повертає (gcd, x, y) такі, що a*x + b*y = gcd."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def mod_inverse(e: int, phi: int) -> int:
    """Обчислює модульне обернене d = e^(-1) mod phi через розширений алгоритм Евкліда."""
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError(f"Модульне обернене не існує для e={e}, phi={phi} (НСД={g}).")
    return x % phi


# Малі прості для швидкого попереднього відсіювання
_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
    227, 229, 233, 239, 241, 251,
)


def _deterministic_bases(n: int, rounds: int = 32) -> List[int]:
    """Генерує детерміновані бази для тесту Міллера–Рабіна на основі n."""
    bases: List[int] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    seed = n.to_bytes((n.bit_length() + 7) // 8, "big")
    counter = 0
    while len(bases) < rounds:
        digest = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        candidate = 2 + (int.from_bytes(digest, "big") % (n - 3))
        if candidate not in bases:
            bases.append(candidate)
        counter += 1
    return [b for b in bases if 1 < b < n - 1]


def is_probable_prime(n: int, rounds: int = 32) -> bool:
    """Імовірнісний тест простоти Міллера–Рабіна з детермінованими базами."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Представляємо n - 1 = d * 2^s
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for a in _deterministic_bases(n, rounds=rounds):
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _derive_bits(seed: bytes, domain: bytes, num_bits: int) -> int:
    """Детерміновано розширює seed через SHA-256 у ціле число заданої бітової довжини."""
    num_bytes = (num_bits + 7) // 8
    chunks = bytearray()
    counter = 0
    while len(chunks) < num_bytes:
        h = hashlib.sha256(seed + domain + counter.to_bytes(4, "big")).digest()
        chunks.extend(h)
        counter += 1
    value = int.from_bytes(chunks[:num_bytes], "big")
    # Обрізаємо до точної кількості бітів та гарантуємо старший і молодший біт = 1 (непарне число потрібної довжини)
    extra_bits = num_bytes * 8 - num_bits
    value >>= extra_bits
    value |= (1 << (num_bits - 1)) | 1
    return value


def generate_deterministic_prime(seed: bytes, domain: bytes, bits: int) -> int:
    """Знаходить детерміноване просте число довжиною `bits` біт на основі `seed`."""
    if bits < 32:
        raise ValueError("Мінімальна довжина простого числа — 32 біти.")
    candidate = _derive_bits(seed, domain, bits)
    limit = 1 << bits
    while True:
        if is_probable_prime(candidate):
            return candidate
        candidate += 2
        if candidate >= limit:
            # Перезапуск у межах діапазону з двома старшими бітами
            candidate = (1 << (bits - 1)) | 1


# ---------------------------------------------------------------------------
# Моделі даних
# ---------------------------------------------------------------------------

@dataclass
class PersonalData:
    surname: str
    birth_date: str
    secret_word: str

    def combined_seed_string(self) -> str:
        return f"{self.surname.strip()}|{self.birth_date.strip()}|{self.secret_word}"


@dataclass
class PublicKey:
    e: int
    n: int
    owner: str = ""
    key_bits: int = 512

    def to_dict(self) -> dict:
        return {
            "type": "PUBLIC_KEY",
            "owner": self.owner,
            "key_bits": self.key_bits,
            "e": str(self.e),
            "n": hex(self.n),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PublicKey":
        return cls(
            e=int(str(data["e"]), 0),
            n=int(str(data["n"]), 0),
            owner=str(data.get("owner", "")),
            key_bits=int(data.get("key_bits", 512)),
        )


@dataclass
class PrivateKey:
    d: int
    n: int
    owner: str = ""
    key_bits: int = 512

    def to_dict(self) -> dict:
        return {
            "type": "PRIVATE_KEY",
            "owner": self.owner,
            "key_bits": self.key_bits,
            "d": hex(self.d),
            "n": hex(self.n),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PrivateKey":
        return cls(
            d=int(str(data["d"]), 0),
            n=int(str(data["n"]), 0),
            owner=str(data.get("owner", "")),
            key_bits=int(data.get("key_bits", 512)),
        )


@dataclass
class KeyPair:
    personal_data: PersonalData
    seed_string: str
    seed_hash_hex: str
    key_bits: int
    p: int
    q: int
    n: int
    phi: int
    public_key: PublicKey
    private_key: PrivateKey

    @property
    def identity_check_passed(self) -> bool:
        """Перевірка фундаментальної тотожності RSA: (e * d) mod phi(n) == 1."""
        return (self.public_key.e * self.private_key.d) % self.phi == 1

    def export_json(self, include_private: bool = True) -> str:
        payload = {
            "system": "Simplified RSA Digital Signature System",
            "owner": self.personal_data.surname.strip(),
            "key_bits": self.key_bits,
            "public_key": self.public_key.to_dict(),
        }
        if include_private:
            payload["private_key"] = self.private_key.to_dict()
        return json.dumps(payload, ensure_ascii=False, indent=2)


@dataclass
class DocumentHashInfo:
    algorithm: str
    digest_hex: str
    digest_int: int
    reduced_int: int
    was_reduced_mod_n: bool
    digest_bits: int


@dataclass
class SignaturePackage:
    document_name: str
    hash_algorithm: str
    document_hash_hex: str
    hash_mod_n_hex: str
    signature_int: int
    signature_hex: str
    signer: str
    public_key: PublicKey
    created_at: str

    def to_json(self) -> str:
        payload = {
            "document_name": self.document_name,
            "hash_algorithm": self.hash_algorithm,
            "document_hash_hex": self.document_hash_hex,
            "hash_mod_n_hex": self.hash_mod_n_hex,
            "signature_hex": self.signature_hex,
            "signer": self.signer,
            "created_at": self.created_at,
            "public_key": self.public_key.to_dict(),
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, raw_json: str) -> "SignaturePackage":
        data = json.loads(raw_json)
        sig_hex = str(data["signature_hex"])
        sig_int = int(sig_hex, 16)
        pub_key = PublicKey.from_dict(data["public_key"])
        return cls(
            document_name=str(data.get("document_name", "документ")),
            hash_algorithm=str(data["hash_algorithm"]),
            document_hash_hex=str(data.get("document_hash_hex", "")),
            hash_mod_n_hex=str(data.get("hash_mod_n_hex", "")),
            signature_int=sig_int,
            signature_hex=sig_hex,
            signer=str(data.get("signer", pub_key.owner)),
            public_key=pub_key,
            created_at=str(data.get("created_at", "")),
        )


@dataclass
class VerificationResult:
    is_valid: bool
    status_label: str  # "Підпис ДІЙСНИЙ" або "Підпис ПІДРОБЛЕНИЙ"
    reason: str
    hash_algorithm: str
    current_hash_hex: str
    expected_hash_mod_n_hex: str
    decrypted_hash_hex: str
    bit_difference_count: int
    bit_difference_percent: float
    total_compared_bits: int
    was_reduced_mod_n: bool


@dataclass
class TamperScenarioResult:
    name: str
    description: str
    is_valid: bool
    status_label: str
    original_hash_hex: str
    current_hash_hex: str
    decrypted_hash_hex: str
    hash_avalanche_percent: float
    reason: str


# ---------------------------------------------------------------------------
# Основні криптографічні функції
# ---------------------------------------------------------------------------

def compute_hash(data: bytes, algorithm: str = "SHA-256", modulus_n: Optional[int] = None) -> DocumentHashInfo:
    """Обчислює криптографічний хеш даних обраним алгоритмом."""
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError(f"Непідтримуваний алгоритм хешування: {algorithm}. Доступні: {list(HASH_ALGORITHMS)}")
    hash_fn, _ = HASH_ALGORITHMS[algorithm]
    digest_bytes = hash_fn(data)
    digest_hex = digest_bytes.hex()
    digest_int = int.from_bytes(digest_bytes, "big")
    digest_bits = len(digest_bytes) * 8

    if modulus_n is not None:
        reduced_int = digest_int % modulus_n
        was_reduced = digest_int >= modulus_n
    else:
        reduced_int = digest_int
        was_reduced = False

    return DocumentHashInfo(
        algorithm=algorithm,
        digest_hex=digest_hex,
        digest_int=digest_int,
        reduced_int=reduced_int,
        was_reduced_mod_n=was_reduced,
        digest_bits=digest_bits,
    )


def generate_keypair_from_personal_data(
    surname: str,
    birth_date: str,
    secret_word: str,
    key_bits: int = 512,
    seed_hash_algorithm: str = "SHA-256",
) -> KeyPair:
    """
    Детерміновано генерує пару ключів RSA на основі персональних даних.

    Етапи:
    1. Формування seed-рядка з персональних даних (прізвище + дата народження + секретне слово).
    2. Хешування seed-рядка для отримання криптографічного зерна.
    3. Детермінований пошук двох різних великих простих чисел p та q (по key_bits // 2 біт).
    4. Обчислення модуля n = p * q та функції Ейлера phi(n) = (p - 1) * (q - 1).
    5. Вибір публічної експоненти e (стандартно 65537 або наступне непарне взаємно просте з phi(n)).
    6. Обчислення приватної експоненти d = e^(-1) mod phi(n).
    """
    if not surname.strip() or not birth_date.strip() or not secret_word:
        raise ValueError("Усі поля персональних даних (прізвище, дата народження, секретне слово) мають бути заповнені.")
    if key_bits not in SUPPORTED_KEY_BITS:
        raise ValueError(f"Розмір ключа має бути одним із {SUPPORTED_KEY_BITS} біт.")

    personal = PersonalData(surname=surname.strip(), birth_date=birth_date.strip(), secret_word=secret_word)
    seed_string = personal.combined_seed_string()
    seed_info = compute_hash(seed_string.encode("utf-8"), algorithm=seed_hash_algorithm)
    seed_bytes = bytes.fromhex(seed_info.digest_hex)

    half_bits = key_bits // 2
    p = generate_deterministic_prime(seed_bytes, b":prime-p:", half_bits)
    q = generate_deterministic_prime(seed_bytes, b":prime-q:", half_bits)
    salt_idx = 0
    while p == q:
        salt_idx += 1
        q = generate_deterministic_prime(seed_bytes, f":prime-q-{salt_idx}:".encode("ascii"), half_bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    # Класична відкрита експонента RSA e = 65537 (число Ферма F4)
    e = 65537
    if e >= phi or math.gcd(e, phi) != 1:
        e = 3
        while math.gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    pub = PublicKey(e=e, n=n, owner=personal.surname, key_bits=key_bits)
    priv = PrivateKey(d=d, n=n, owner=personal.surname, key_bits=key_bits)

    return KeyPair(
        personal_data=personal,
        seed_string=seed_string,
        seed_hash_hex=seed_info.digest_hex,
        key_bits=key_bits,
        p=p,
        q=q,
        n=n,
        phi=phi,
        public_key=pub,
        private_key=priv,
    )


def sign_bytes(
    data: bytes,
    private_key: PrivateKey,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
    document_name: str = "document",
) -> SignaturePackage:
    """
    Створює цифровий підпис для довільних байтів документа:
    1. Обчислює хеш H = Hash(data) та зводить H_m = H mod n.
    2. Шифрує хеш приватним ключем: S = (H_m)^d mod n.
    """
    if private_key.n != public_key.n:
        raise ValueError("Приватний та публічний ключі мають різний модуль n.")

    hash_info = compute_hash(data, algorithm=hash_algorithm, modulus_n=private_key.n)
    signature_int = pow(hash_info.reduced_int, private_key.d, private_key.n)

    hex_width = (private_key.n.bit_length() + 3) // 4
    signature_hex = f"{signature_int:0{hex_width}x}"
    hash_mod_hex = f"{hash_info.reduced_int:0{hash_info.digest_bits // 4}x}"

    return SignaturePackage(
        document_name=document_name,
        hash_algorithm=hash_algorithm,
        document_hash_hex=hash_info.digest_hex,
        hash_mod_n_hex=hash_mod_hex,
        signature_int=signature_int,
        signature_hex=signature_hex,
        signer=private_key.owner or public_key.owner,
        public_key=public_key,
        created_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )


def sign_text(
    text: str,
    private_key: PrivateKey,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
    document_name: str = "текстовий_документ.txt",
) -> SignaturePackage:
    return sign_bytes(
        text.encode("utf-8"),
        private_key=private_key,
        public_key=public_key,
        hash_algorithm=hash_algorithm,
        document_name=document_name,
    )


def sign_file(
    file_path: str | Path,
    private_key: PrivateKey,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
) -> SignaturePackage:
    path = Path(file_path)
    data = path.read_bytes()
    return sign_bytes(
        data,
        private_key=private_key,
        public_key=public_key,
        hash_algorithm=hash_algorithm,
        document_name=path.name,
    )


def bit_difference(int_a: int, int_b: int, bit_width: int) -> Tuple[int, float]:
    """Обчислює відстань Хеммінга (кількість та відсоток різних бітів)."""
    xor_val = int_a ^ int_b
    diff_bits = xor_val.bit_count()
    effective_width = max(bit_width, int_a.bit_length(), int_b.bit_length(), 1)
    pct = (diff_bits / effective_width) * 100.0
    return diff_bits, pct


def verify_bytes(
    data: bytes,
    signature_hex: str,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
) -> VerificationResult:
    """
    Перевіряє цифровий підпис за допомогою публічного ключа (e, n):
    1. Обчислює хеш поточного документа H_curr = Hash(data) mod n.
    2. Розшифровує підпис публічним ключем: H_dec = S^e mod n.
    3. Порівнює H_dec == H_curr.
    """
    hash_info = compute_hash(data, algorithm=hash_algorithm, modulus_n=public_key.n)
    expected_int = hash_info.reduced_int
    expected_hex_width = max(hash_info.digest_bits // 4, len(f"{expected_int:x}"))
    expected_mod_hex = f"{expected_int:0{expected_hex_width}x}"

    cleaned_sig = signature_hex.strip().lower().removeprefix("0x")
    if not cleaned_sig:
        return VerificationResult(
            is_valid=False,
            status_label="Підпис ПІДРОБЛЕНИЙ",
            reason="Порожнє значення цифрового підпису.",
            hash_algorithm=hash_algorithm,
            current_hash_hex=hash_info.digest_hex,
            expected_hash_mod_n_hex=expected_mod_hex,
            decrypted_hash_hex="—",
            bit_difference_count=hash_info.digest_bits,
            bit_difference_percent=100.0,
            total_compared_bits=hash_info.digest_bits,
            was_reduced_mod_n=hash_info.was_reduced_mod_n,
        )

    try:
        signature_int = int(cleaned_sig, 16)
    except ValueError:
        return VerificationResult(
            is_valid=False,
            status_label="Підпис ПІДРОБЛЕНИЙ",
            reason="Некоректний шістнадцятковий формат підпису.",
            hash_algorithm=hash_algorithm,
            current_hash_hex=hash_info.digest_hex,
            expected_hash_mod_n_hex=expected_mod_hex,
            decrypted_hash_hex="ПОМИЛКА ФОРМАТУ",
            bit_difference_count=hash_info.digest_bits,
            bit_difference_percent=100.0,
            total_compared_bits=hash_info.digest_bits,
            was_reduced_mod_n=hash_info.was_reduced_mod_n,
        )

    if signature_int < 0 or signature_int >= public_key.n:
        return VerificationResult(
            is_valid=False,
            status_label="Підпис ПІДРОБЛЕНИЙ",
            reason="Значення підпису виходить за межі модуля n публічного ключа (S >= n або S < 0).",
            hash_algorithm=hash_algorithm,
            current_hash_hex=hash_info.digest_hex,
            expected_hash_mod_n_hex=expected_mod_hex,
            decrypted_hash_hex="ПОЗА МЕЖАМИ n",
            bit_difference_count=hash_info.digest_bits,
            bit_difference_percent=100.0,
            total_compared_bits=hash_info.digest_bits,
            was_reduced_mod_n=hash_info.was_reduced_mod_n,
        )

    # Розшифрування підпису публічним ключем: H' = S^e mod n
    decrypted_int = pow(signature_int, public_key.e, public_key.n)
    decrypted_hex = f"{decrypted_int:0{expected_hex_width}x}"

    diff_bits, diff_pct = bit_difference(expected_int, decrypted_int, hash_info.digest_bits)
    total_bits = max(hash_info.digest_bits, expected_int.bit_length(), decrypted_int.bit_length())

    if decrypted_int == expected_int:
        return VerificationResult(
            is_valid=True,
            status_label="Підпис ДІЙСНИЙ",
            reason="Розшифрований публічним ключем хеш (S^e mod n) повністю збігається з хешем поточного документа.",
            hash_algorithm=hash_algorithm,
            current_hash_hex=hash_info.digest_hex,
            expected_hash_mod_n_hex=expected_mod_hex,
            decrypted_hash_hex=decrypted_hex,
            bit_difference_count=0,
            bit_difference_percent=0.0,
            total_compared_bits=total_bits,
            was_reduced_mod_n=hash_info.was_reduced_mod_n,
        )

    return VerificationResult(
        is_valid=False,
        status_label="Підпис ПІДРОБЛЕНИЙ",
        reason=(
            f"Хеші НЕ збігаються (розбіжність у {diff_bits} із {total_bits} бітів, {diff_pct:.1f}%). "
            "Документ був змінений, підпис пошкоджено або використано невірний публічний ключ."
        ),
        hash_algorithm=hash_algorithm,
        current_hash_hex=hash_info.digest_hex,
        expected_hash_mod_n_hex=expected_mod_hex,
        decrypted_hash_hex=decrypted_hex,
        bit_difference_count=diff_bits,
        bit_difference_percent=diff_pct,
        total_compared_bits=total_bits,
        was_reduced_mod_n=hash_info.was_reduced_mod_n,
    )


def verify_text(
    text: str,
    signature_hex: str,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
) -> VerificationResult:
    return verify_bytes(
        text.encode("utf-8"),
        signature_hex=signature_hex,
        public_key=public_key,
        hash_algorithm=hash_algorithm,
    )


def verify_file(
    file_path: str | Path,
    signature_hex: str,
    public_key: PublicKey,
    hash_algorithm: str = "SHA-256",
) -> VerificationResult:
    data = Path(file_path).read_bytes()
    return verify_bytes(
        data,
        signature_hex=signature_hex,
        public_key=public_key,
        hash_algorithm=hash_algorithm,
    )


# ---------------------------------------------------------------------------
# Лабораторія демонстрації виявлення підробок
# ---------------------------------------------------------------------------

def flip_one_char(text: str) -> str:
    """Вносить мінімальну зміну (1 символ) у документ для демонстрації лавинного ефекту."""
    if not text:
        return " "
    # Якщо є цифра — змінюємо останню цифру (наприклад, суму або рік)
    chars = list(text)
    for i in range(len(chars) - 1, -1, -1):
        if chars[i].isdigit():
            chars[i] = str((int(chars[i]) + 1) % 10)
            return "".join(chars)
    # Інакше змінюємо останній символ
    last = chars[-1]
    chars[-1] = "X" if last != "X" else "Y"
    return "".join(chars)


def tamper_signature_hex(signature_hex: str) -> str:
    """Спотворює 1 біт (молодший hex-символ) у цифровому підписі."""
    cleaned = signature_hex.strip().lower()
    if not cleaned:
        return "01"
    last_nibble = int(cleaned[-1], 16)
    flipped_nibble = last_nibble ^ 0x1
    return cleaned[:-1] + f"{flipped_nibble:x}"


def run_tamper_demonstration(
    original_text: str,
    keypair: KeyPair,
    hash_algorithm: str = "SHA-256",
) -> Tuple[SignaturePackage, List[TamperScenarioResult]]:
    """
    Виконує серію з 5 демонстраційних сценаріїв:
    1. Оригінальний незмінений документ (має бути ДІЙСНИЙ).
    2. Зміна лише 1 символу в документі (лавинний ефект -> ПІДРОБЛЕНИЙ).
    3. Додавання непомітного пробілу в кінці документа (-> ПІДРОБЛЕНИЙ).
    4. Зміна 1 біта в самому цифровому підписі (-> ПІДРОБЛЕНИЙ).
    5. Перевірка чужим публічним ключем іншого користувача (-> ПІДРОБЛЕНИЙ).
    """
    sig_pkg = sign_text(
        original_text,
        private_key=keypair.private_key,
        public_key=keypair.public_key,
        hash_algorithm=hash_algorithm,
        document_name="резюме_Петренко.txt",
    )
    orig_hash_info = compute_hash(original_text.encode("utf-8"), algorithm=hash_algorithm)

    scenarios: List[TamperScenarioResult] = []

    def _hash_avalanche(modified_bytes: bytes) -> float:
        mod_info = compute_hash(modified_bytes, algorithm=hash_algorithm)
        _, pct = bit_difference(orig_hash_info.digest_int, mod_info.digest_int, orig_hash_info.digest_bits)
        return pct

    # Сценарій 1: Оригінал
    res1 = verify_text(original_text, sig_pkg.signature_hex, keypair.public_key, hash_algorithm)
    scenarios.append(
        TamperScenarioResult(
            name="1. Оригінальний документ",
            description="Документ, підпис і публічний ключ не змінювались.",
            is_valid=res1.is_valid,
            status_label=res1.status_label,
            original_hash_hex=orig_hash_info.digest_hex,
            current_hash_hex=res1.current_hash_hex,
            decrypted_hash_hex=res1.decrypted_hash_hex,
            hash_avalanche_percent=0.0,
            reason=res1.reason,
        )
    )

    # Сценарій 2: Зміна 1 символу
    tampered_1 = flip_one_char(original_text)
    res2 = verify_text(tampered_1, sig_pkg.signature_hex, keypair.public_key, hash_algorithm)
    scenarios.append(
        TamperScenarioResult(
            name="2. Зміна 1 символу в документі",
            description="У тексті документа змінено лише 1 символ (наприклад, цифру в сумі чи даті).",
            is_valid=res2.is_valid,
            status_label=res2.status_label,
            original_hash_hex=orig_hash_info.digest_hex,
            current_hash_hex=res2.current_hash_hex,
            decrypted_hash_hex=res2.decrypted_hash_hex,
            hash_avalanche_percent=_hash_avalanche(tampered_1.encode("utf-8")),
            reason=res2.reason,
        )
    )

    # Сценарій 3: Додавання пробілу в кінці
    tampered_space = original_text + " "
    res3 = verify_text(tampered_space, sig_pkg.signature_hex, keypair.public_key, hash_algorithm)
    scenarios.append(
        TamperScenarioResult(
            name="3. Непомітна зміна (+1 пробіл)",
            description="До кінця документа додано один непомітний пробіл.",
            is_valid=res3.is_valid,
            status_label=res3.status_label,
            original_hash_hex=orig_hash_info.digest_hex,
            current_hash_hex=res3.current_hash_hex,
            decrypted_hash_hex=res3.decrypted_hash_hex,
            hash_avalanche_percent=_hash_avalanche(tampered_space.encode("utf-8")),
            reason=res3.reason,
        )
    )

    # Сценарій 4: Пошкодження 1 біта підпису
    bad_sig = tamper_signature_hex(sig_pkg.signature_hex)
    res4 = verify_text(original_text, bad_sig, keypair.public_key, hash_algorithm)
    scenarios.append(
        TamperScenarioResult(
            name="4. Підробка підпису (зміна 1 біта)",
            description="Документ оригінальний, але в самому підписі інвертовано 1 біт.",
            is_valid=res4.is_valid,
            status_label=res4.status_label,
            original_hash_hex=orig_hash_info.digest_hex,
            current_hash_hex=res4.current_hash_hex,
            decrypted_hash_hex=res4.decrypted_hash_hex,
            hash_avalanche_percent=res4.bit_difference_percent,
            reason=res4.reason,
        )
    )

    # Сценарій 5: Чужий публічний ключ
    other_kp = generate_keypair_from_personal_data(
        surname="Іваненко",
        birth_date="22081998",
        secret_word="other_secret",
        key_bits=keypair.key_bits,
    )
    res5 = verify_text(original_text, sig_pkg.signature_hex, other_kp.public_key, hash_algorithm)
    scenarios.append(
        TamperScenarioResult(
            name="5. Перевірка чужим публічним ключем",
            description="Спроба перевірити підпис публічним ключем іншої особи (Іваненко).",
            is_valid=res5.is_valid,
            status_label=res5.status_label,
            original_hash_hex=orig_hash_info.digest_hex,
            current_hash_hex=res5.current_hash_hex,
            decrypted_hash_hex=res5.decrypted_hash_hex,
            hash_avalanche_percent=res5.bit_difference_percent,
            reason=res5.reason,
        )
    )

    return sig_pkg, scenarios
