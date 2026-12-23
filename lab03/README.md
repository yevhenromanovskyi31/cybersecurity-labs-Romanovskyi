# LSB-стеганографія: приховування тексту в зображеннях

Програма реалізує власний алгоритм стеганографії на основі заміни молодших бітів (**LSB — Least Significant Bit**) без використання сторонніх стеганографічних бібліотек. Бібліотека `Pillow` (`PIL`) використовується виключно для читання та збереження файлів зображень.

## Структура проєкту

- `steganography.py` — ядро LSB-стеганографії:
  - `bytes_to_bits()`, `bits_to_bytes()`, `text_to_bits()`, `bits_to_text()`
  - `calculate_capacity()` — розрахунок стеганографічної ємності зображення
  - `hide_message()` — вбудовування повідомлення (з 8-байтовим заголовком: сигнатура `STEG` + довжина `uint32`)
  - `extract_message()` — зворотне витягування та декодування UTF-8
- `analyzer.py` — аналіз змін у зображенні (розмір файлу, кількість змінених пікселів і каналів, максимальна зміна яскравості, MAE, MSE, PSNR у дБ, побудова підсиленої карти різниць і порівняння LSB-площин) та генератор тестового зображення-контейнера.
- `main.py` — демонстрація всіх 4 обов'язкових етапів + CLI-інтерфейс.
- `test_steganography.py` — модульні тести (`unittest`).

## Запуск

Активуйте віртуальне середовище (або запускайте напряму через `.venv\Scripts\python.exe`):

```powershell
# Повна демонстрація всіх 4 етапів
.\.venv\Scripts\python.exe main.py

# Інтерактивне введення власних персональних даних
.\.venv\Scripts\python.exe main.py --interactive

# Запуск зі своїм зображенням і повідомленням
.\.venv\Scripts\python.exe main.py --input path\to\photo.png --message "Мої персональні дані"

# Окремі команди CLI
.\.venv\Scripts\python.exe main.py hide -i assets\cover_original.png -o output\my_stego.png -m "Секрет"
.\.venv\Scripts\python.exe main.py extract -i output\my_stego.png
.\.venv\Scripts\python.exe main.py analyze --original assets\cover_original.png --stego output\my_stego.png

# Запуск модульних тестів
.\.venv\Scripts\python.exe -m unittest discover -v
```
