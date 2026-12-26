"""Vigenere cipher implementation supporting English and Turkish alphabets."""

from __future__ import annotations

from .base import BaseCipher
from .errors import EmptyKeyError


class VigenereCipher(BaseCipher):
    """Polyalphabetic substitution cipher using a repeating keyword."""

    def __init__(self, key: str, lang: str = "en"):
        super().__init__(lang=lang)
        self.key = key

    def _transform(
        self, text: str, *, encrypt: bool, ascii_mode: bool
    ) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        key_indices = self._text_to_indices(
            self.key, char_to_idx, ascii_mode=ascii_mode, is_key=True
        )
        if not key_indices:
            raise EmptyKeyError()

        text_indices = self._text_to_indices(
            text, char_to_idx, ascii_mode=ascii_mode, is_cipher=not encrypt
        )
        key_len = len(key_indices)
        sign = 1 if encrypt else -1
        return "".join(
            idx_to_char[(val + sign * key_indices[pos % key_len]) % mod]
            for pos, val in enumerate(text_indices)
        )

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Encrypt plaintext with the configured repeating keyword."""
        return self._run_timed(
            lambda: self._transform(plaintext, encrypt=True, ascii_mode=False),
            show_time,
        )

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Decrypt ciphertext with the configured repeating keyword."""
        return self._run_timed(
            lambda: self._transform(ciphertext, encrypt=False, ascii_mode=False),
            show_time,
        )

    def encrypt_ascii(
        self, plaintext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Encrypt plaintext over the printable ASCII table."""
        return self._run_timed(
            lambda: self._transform(plaintext, encrypt=True, ascii_mode=True),
            show_time,
        )

    def decrypt_ascii(
        self, ciphertext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Decrypt ciphertext over the printable ASCII table."""
        return self._run_timed(
            lambda: self._transform(ciphertext, encrypt=False, ascii_mode=True),
            show_time,
        )
