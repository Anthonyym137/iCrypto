# iCrypto 🔐

iCrypto is a lightweight and modular Python library designed for cryptography enthusiasts and developers. It includes advanced mathematical tools for classical algorithms such as Caesar Cipher and Vigenère Cipher, as well as matrix-based encryption.

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## ✨ Features

* **Classic Ciphers:** Easy-to-use encryption and decryption.
* **Matrix Operations:** Matrix creation for block ciphers using `SymPy`.
* **Language Support:** Encryption and decryption in English and Turkish using the abbreviations `en` and `tr`.
* **Timing:** Performance comparison using `perf_counter`.
* **Zero-Dependency Core:** Standard features work without requiring any external installation.

## 📂 Project Structure

```text
iCrypto/
├── icryptolib/           # Main module folder
│   ├── __init__.py       # Makes the folder a package and manages imports
│   ├── caesar.py         # Caesar cipher algorithm
│   ├── shift.py          # Shift cipher algorithm
│   ├── affine.py         # Affine cipher algorithm
│   ├── vigenere.py       # Vigenere cipher algorithm
│   ├── block.py          # Block cipher algorithm
│   ├── pohlig_hellman.py # Pohlig-Hellman cipher algorithm
│   ├── alphabets.py      # alphabet systems for cipher algorithms
│   ├── mappings.py       # Custom alphabet numbering system for cipher algorithms
│   ├── encodings.py      # ASCII systems for cipher algorithms
│   ├── errors.py         # Errors messages
│   ├── helpers.py        # Other functions
│
├── tests/                # Unit tests for the algorithms
├── requirements.txt      # External dependencies (SymPy)
├── LICENSE               # MIT License file
└── README.md             # This file
```

## ⚙️ Installation

To set up the library in your local environment, follow these steps:

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/Anthonyym137/iCrypto.git](https://github.com/Anthonyym137/iCrypto.git)
   cd iCrypto

2. **Install dependencies:** (Required for matrix operations and advanced math)
   ```bash
   pip install -r requirements.txt 


## 🚀 Quick Start

### 1. Caesar Cipher
   **Encryption**
   ```python
   from icrytolib import CaesarCipher
   cipher = CaesarCipher(lang='en')
   encrypted_text = cipher.encrypt('This Text is Encrypted', show_time=False)
   ```

   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text, show_time=False)
   ```



### 2. Shift Cipher
   **Encryption**
   ```python
   from icrytolib import ShiftCipher
   cipher = ShiftCipher(shift=5, lang='en')
   encrypted_text = cipher.encrypt('This Text is Encrypted', show_time=False)
   ```

   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text)
   ``` 



### 3. Affine Cipher
   **Encryption**
   ```python
   from icrytolib import AffineCipher
   cipher = AffineCipher(a_value = 7, b_value = 9, lang='en', show_time=False)
   encrypted_text = cipher.encrypt('This Text is Encrypted')
   ```

   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text)
   ```
   
### 4. Vigenere Cipher
   **Encryption**
   ```python
   from icrytolib import VigenereCipher
   cipher = VigenereCipher(key = 'anyword', lang='en', show_time=False)
   encrypted_text = cipher.encrypt('This Text is Encrypted')
   ```
   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text)
   ```

### 5. Block Cipher
   **Encryption**
   ```python
   from icrytolib import BlockCipher
   cipher = BlockCipher(key_matrix = Matrix([[x,x,x], [x,x,x], [x,x,x]]), lang='en', show_time=False)
   encrypted_text = cipher.encrypt('This Text is Encrypted')
   ```
   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text)
   ```
### 6. Pohlig-Hellman Cipher
   **Encryption**
   ```python
   from icrytolib import PohligHellmanCipher
   cipher = PohligHellmanCipher(p_value = 2999, e_value = 13, lang='en', show_time=False)
   encrypted_text = cipher.encrypt('This Text is Encrypted')
   ```
   **Decryption**
   ```python
   decrypted_text = cipher.decrypt(encrypted_text)
   ```

## 📄 License

This project is licensed under the **MIT License**. See the [LICENSE](LICENSE.txt) file for details.