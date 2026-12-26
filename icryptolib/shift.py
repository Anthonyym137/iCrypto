"""Shift cipher implementation supporting English and Turkish alphabets."""

from __future__ import annotations

from .base import BaseCipher
from .errors import InvalidShiftError


class ShiftCipher(BaseCipher):
    """Monoalphabetic substitution cipher with a configurable integer shift."""

    def __init__(self, shift: int = 3, lang: str = "en"):
        super().__init__(lang=lang)
        if not isinstance(shift, int) or isinstance(shift, bool):
            raise InvalidShiftError(shift)
        self.shift = shift

    def _transform(
        self, text: str, *, shift: int, ascii_mode: bool, is_cipher: bool
    ) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        indices = self._text_to_indices(
            text, char_to_idx, ascii_mode=ascii_mode, is_cipher=is_cipher
        )
        return "".join(idx_to_char[(idx + shift) % mod] for idx in indices)

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Encrypt plaintext using the configured alphabet and shift."""
        return self._run_timed(
            lambda: self._transform(
                plaintext, shift=self.shift, ascii_mode=False, is_cipher=False
            ),
            show_time,
        )

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Decrypt ciphertext using the configured alphabet and shift."""
        return self._run_timed(
            lambda: self._transform(
                ciphertext, shift=-self.shift, ascii_mode=False, is_cipher=True
            ),
            show_time,
        )

    def encrypt_ascii(
        self, plaintext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Encrypt plaintext over the printable ASCII table (or Turkish extended ASCII)."""
        return self._run_timed(
            lambda: self._transform(
                plaintext, shift=self.shift, ascii_mode=True, is_cipher=False
            ),
            show_time,
        )

    def decrypt_ascii(
        self, ciphertext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Decrypt ciphertext over the printable ASCII table (or Turkish extended ASCII)."""
        return self._run_timed(
            lambda: self._transform(
                ciphertext, shift=-self.shift, ascii_mode=True, is_cipher=True
            ),
            show_time,
        )
