"""Affine cipher implementation supporting English and Turkish alphabets."""

from __future__ import annotations

from math import gcd

from .base import BaseCipher
from .errors import NotCoprimeError


class AffineCipher(BaseCipher):
    """Affine substitution cipher: E(x) = (a*x + b) mod m."""

    def __init__(self, a_value: int = 3, b_value: int = 5, lang: str = "en"):
        super().__init__(lang=lang)
        self.a_value = a_value
        self.b_value = b_value

    def _validate_a(self, mod: int) -> None:
        if gcd(self.a_value, mod) != 1:
            raise NotCoprimeError(self.a_value, mod)

    def _encrypt_impl(self, plaintext: str, *, ascii_mode: bool) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        self._validate_a(mod)
        indices = self._text_to_indices(
            plaintext, char_to_idx, ascii_mode=ascii_mode, is_cipher=False
        )
        return "".join(
            idx_to_char[(self.a_value * idx + self.b_value) % mod] for idx in indices
        )

    def _decrypt_impl(self, ciphertext: str, *, ascii_mode: bool) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        self._validate_a(mod)
        a_inv = pow(self.a_value, -1, mod)
        indices = self._text_to_indices(
            ciphertext, char_to_idx, ascii_mode=ascii_mode, is_cipher=True
        )
        return "".join(
            idx_to_char[(a_inv * (idx - self.b_value)) % mod] for idx in indices
        )

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Encrypt plaintext using E(x) = (a*x + b) mod m."""
        return self._run_timed(
            lambda: self._encrypt_impl(plaintext, ascii_mode=False), show_time
        )

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Decrypt ciphertext using D(y) = a^-1 * (y - b) mod m."""
        return self._run_timed(
            lambda: self._decrypt_impl(ciphertext, ascii_mode=False), show_time
        )

    def encrypt_ascii(
        self, plaintext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Encrypt plaintext over the printable ASCII table."""
        return self._run_timed(
            lambda: self._encrypt_impl(plaintext, ascii_mode=True), show_time
        )

    def decrypt_ascii(
        self, ciphertext: str, show_time: bool = False
    ) -> str | tuple[str, float]:
        """Decrypt ciphertext over the printable ASCII table."""
        return self._run_timed(
            lambda: self._decrypt_impl(ciphertext, ascii_mode=True), show_time
        )
