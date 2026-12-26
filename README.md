# iCrypto 🔐

A lightweight, **zero-dependency** Python library and CLI tool for learning classical and matrix-based cryptography algorithms, with full **English (`en`)** and **Turkish (`tr`)** alphabet support.

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Educational Use Only:** Classical ciphers and small-modulus Pohlig–Hellman implementations are **not cryptographically secure**. Do not use this library to protect sensitive or production data.

## ✨ Features

* **6 Cipher Implementations:** Caesar, Shift, Affine, Vigenère, Block (Hill matrix), and Pohlig–Hellman.
* **English & Turkish Support:** Accurate Turkish `I`/`ı` and `İ`/`i` normalization (`lang="en"` or `lang="tr"`).
* **Alphabet & ASCII Modes:** Every cipher supports both standard letter alphabets and printable ASCII / Turkish extended ASCII tables (`encrypt_ascii` / `decrypt_ascii`).
* **Zero External Dependencies:** Core library runs purely on the Python standard library (including exact matrix inversion mod *m* and deterministic Miller–Rabin primality testing). Optional `sympy.Matrix` inputs are also supported in `BlockCipher`.
* **Built-in Performance Stats:** The CLI automatically displays elapsed time and peak Python memory usage (`tracemalloc`) on `stderr` (disable with `--no-stats`), and the library provides `show_time=True` plus `measure_operation()` for programmatic profiling.
* **Ready-to-Use CLI:** Run any cipher directly from the terminal via `main.py` or `icrypto`.

## 📂 Project Structure

```text
iCrypto/
├── icryptolib/
│   ├── __init__.py        # Public exports & package version
│   ├── base.py            # Shared BaseCipher (alphabet, TR normalization, timing)
│   ├── caesar.py          # CaesarCipher (subclass of ShiftCipher, shift=3)
│   ├── shift.py           # ShiftCipher
│   ├── affine.py          # AffineCipher
│   ├── vigenere.py        # VigenereCipher
│   ├── block.py           # BlockCipher (Hill matrix cipher)
│   ├── pohlig_hellman.py  # PohligHellmanCipher
│   ├── alphabets.py       # English (26) & Turkish (29) letter alphabets
│   ├── encodings.py       # Printable ASCII (95) & Turkish extended ASCII (101)
│   ├── mappings.py        # Fixed-width numeric mappings for Pohlig-Hellman
│   ├── errors.py          # Custom exception hierarchy
│   └── helpers.py         # Primality test, exact matrix math & key generator
├── tests/                 # Unit tests (stdlib unittest)
├── .github/workflows/     # GitHub Actions CI
├── main.py                # Command-line interface
├── pyproject.toml         # Package metadata & optional SymPy extra
├── requirements.txt       # Optional dependency notes
├── LICENSE                # MIT License
└── README.md
```

## ⚙️ Installation

```bash
git clone https://github.com/Anthonyym137/iCrypto.git
cd iCrypto
pip install .
```

Optional: install SymPy if you want to pass `sympy.Matrix` objects directly:

```bash
pip install ".[sympy]"
```

## 🚀 Quick Start

### 1. Caesar Cipher
```python
from icryptolib import CaesarCipher

cipher = CaesarCipher(lang="en")
encrypted = cipher.encrypt("This Text is Encrypted")
decrypted = cipher.decrypt(encrypted)
```

### 2. Shift Cipher
```python
from icryptolib import ShiftCipher

cipher = ShiftCipher(shift=5, lang="en")
encrypted = cipher.encrypt("This Text is Encrypted")
decrypted = cipher.decrypt(encrypted)
```

### 3. Affine Cipher
```python
from icryptolib import AffineCipher

cipher = AffineCipher(a_value=7, b_value=9, lang="en")
encrypted, elapsed = cipher.encrypt("This Text is Encrypted", show_time=True)
decrypted = cipher.decrypt(encrypted)
```

### 4. Vigenère Cipher
```python
from icryptolib import VigenereCipher

cipher = VigenereCipher(key="ANAHTAR", lang="tr")
encrypted = cipher.encrypt("Bu Bir Test Mesajıdır")
decrypted = cipher.decrypt(encrypted)
```

### 5. Block Cipher (Hill)
```python
from icryptolib import BlockCipher
from icryptolib.helpers import generate_matrix_for_encryption

key_matrix = generate_matrix_for_encryption(mod=26, shape=3)
cipher = BlockCipher(key_matrix=key_matrix, lang="en")
encrypted = cipher.encrypt("This Text is Encrypted")
decrypted = cipher.decrypt(encrypted)
```

*(You may also pass a `sympy.Matrix` directly if SymPy is installed.)*

### 6. Pohlig–Hellman Cipher
```python
from icryptolib import PohligHellmanCipher

cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
encrypted = cipher.encrypt("This Text is Encrypted")
decrypted = cipher.decrypt(encrypted)
```

> **Note on Padding:** When the input length is not a multiple of the block size, `BlockCipher` and `PohligHellmanCipher` append random padding characters from the active alphabet. In standard alphabet mode, spaces are also stripped before encryption.

## 🖥️ CLI Usage

```bash
# Caesar cipher
python main.py caesar -m enc -t "Hello World" -l en

# Shift cipher (ASCII mode with timing)
python main.py shift -s 7 --ascii --show-time -m enc -t "Secret! 123"

# Affine cipher
python main.py affine -a 7 -b 9 -m enc -t "Hello"

# Vigenere cipher (Turkish)
python main.py vigenere -l tr -k "ANAHTAR" -m enc -t "İSTANBUL"

# Block cipher (auto-generate a 3x3 key matrix)
python main.py block --generate 3 -m enc -t "helloworld"

# Pohlig-Hellman cipher
python main.py pohlighellman -p 2999 -e 13 -m enc -t "hello"

# Hide elapsed time and peak memory output (useful when piping)
python main.py caesar --no-stats -m enc -t "Hello World"
```

When running the CLI, execution time and peak memory usage are printed to `stderr` while keeping `stdout` clean for piping:

```text
khoorzruog
Elapsed time: 0.000180 s (0.180 ms)
Peak memory: 1.41 KB (1440 bytes)
```

You can also measure both metrics programmatically from Python:

```python
from icryptolib import CaesarCipher
from icryptolib.helpers import format_bytes, measure_operation

cipher = CaesarCipher(lang="en")
encrypted, stats = measure_operation(lambda: cipher.encrypt("hello" * 1000))
print(f"Elapsed: {stats.elapsed_seconds:.6f}s, Peak: {format_bytes(stats.peak_memory_bytes)}")
```

## ℹ️ Notes on Character Tables

* **`en` alphabet (26):** `a`–`z`.
* **`tr` alphabet (29):** `abcçdefgğhıijklmnoöprsştuüvyz`.
* **`en` ASCII (95):** Printable ASCII characters from `' '` (32) to `'~'` (126).
* **`tr` extended ASCII (101):** Printable ASCII plus Turkish letters (`ÇĞİÖŞÜçğıöşü`), excluding `Q`, `W`, `X`, `q`, `w`, `x` to stay aligned with the 29-letter Turkish alphabet.

## 🧪 Running Tests

```bash
python -m unittest discover -s tests -v
```

## 📄 License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
