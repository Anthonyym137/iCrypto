"""Matrix-based block cipher (Hill cipher) supporting English and Turkish alphabets."""

from __future__ import annotations

import random
from math import gcd
from typing import Any

from .base import BaseCipher
from .errors import IncorrectCipher, NonInvertibleMatrixError
from .helpers import (
    matrix_det,
    matrix_inv_mod,
    matrix_vector_mul_mod,
    to_int_matrix,
)


class BlockCipher(BaseCipher):
    """Hill-style matrix block cipher.

    Accepts either a plain ``list[list[int]]`` (zero external dependencies)
    or a ``sympy.Matrix`` instance.
    """

    def __init__(self, key_matrix: Any, lang: str = "en"):
        super().__init__(lang=lang)
        self.key_matrix = key_matrix

    def _prepare_matrix(self, mod: int, *, invert: bool) -> tuple[list[list[int]], int]:
        mat = to_int_matrix(self.key_matrix)
        size = len(mat)
        if invert:
            return matrix_inv_mod(mat, mod), size

        det = matrix_det(mat)
        if gcd(det, mod) != 1:
            raise NonInvertibleMatrixError(det, mod)
        return mat, size

    def _encrypt_impl(self, plaintext: str, *, ascii_mode: bool) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        mat, block_size = self._prepare_matrix(mod, invert=False)
        nums = self._text_to_indices(
            plaintext, char_to_idx, ascii_mode=ascii_mode, is_cipher=False
        )

        # Pad with random symbols so total length is a multiple of block_size.
        remainder = len(nums) % block_size
        if remainder != 0:
            pad_len = block_size - remainder
            nums.extend(random.randrange(mod) for _ in range(pad_len))

        out: list[str] = []
        for start in range(0, len(nums), block_size):
            block = nums[start : start + block_size]
            encrypted_block = matrix_vector_mul_mod(mat, block, mod)
            out.extend(idx_to_char[val] for val in encrypted_block)
        return "".join(out)

    def _decrypt_impl(self, ciphertext: str, *, ascii_mode: bool) -> str:
        char_to_idx, idx_to_char, mod = self._get_alphabet(ascii_mode=ascii_mode)
        inv_mat, block_size = self._prepare_matrix(mod, invert=True)
        nums = self._text_to_indices(
            ciphertext, char_to_idx, ascii_mode=ascii_mode, is_cipher=True
        )
        if len(nums) % block_size != 0:
            raise IncorrectCipher(
                f"ciphertext length ({len(nums)}) must be a multiple of block size ({block_size})"
            )

        out: list[str] = []
        for start in range(0, len(nums), block_size):
            block = nums[start : start + block_size]
            decrypted_block = matrix_vector_mul_mod(inv_mat, block, mod)
            out.extend(idx_to_char[val] for val in decrypted_block)
        return "".join(out)

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Encrypt plaintext using matrix multiplication modulo alphabet size."""
        return self._run_timed(
            lambda: self._encrypt_impl(plaintext, ascii_mode=False), show_time
        )

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Decrypt ciphertext using the modular inverse of the key matrix."""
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
