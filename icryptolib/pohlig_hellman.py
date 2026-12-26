"""Pohlig-Hellman exponentiation cipher supporting English and Turkish alphabets."""

from __future__ import annotations

import random
from math import gcd

from .base import BaseCipher
from .errors import (
    IncorrectCipher,
    InvalidCharError,
    InvalidLanguage,
    NotCoprimeError,
    PrimeError,
    PValueError,
)
from .helpers import is_prime
from .mappings import (
    eng_ascii_map,
    eng_ascii_map_r,
    eng_map,
    eng_map_r,
    tr_ascii_map,
    tr_ascii_map_r,
    tur_map,
    tur_map_r,
)


class PohligHellmanCipher(BaseCipher):
    """Symmetric exponentiation cipher: C = M^e mod p, M = C^d mod p."""

    def __init__(self, p_value: int, e_value: int, lang: str = "en"):
        super().__init__(lang=lang)
        self.p_value = p_value
        self.e_value = e_value

    def _get_mapping(
        self, *, ascii_mode: bool
    ) -> tuple[dict[str, str], dict[str, str], str, int]:
        if ascii_mode:
            if self.lang == "en":
                return eng_ascii_map, eng_ascii_map_r, "94", 2
            if self.lang == "tr":
                return tr_ascii_map, tr_ascii_map_r, "100", 3
            raise InvalidLanguage(self.lang)

        if self.lang == "en":
            return eng_map_r, eng_map, "25", 2
        if self.lang == "tr":
            return tur_map_r, tur_map, "28", 2
        raise InvalidLanguage(self.lang)

    def _validate_params(self, max_code: str, digit_width: int) -> tuple[int, int, int]:
        if not is_prime(self.p_value):
            raise PrimeError(self.p_value)
        if self.p_value <= int(max_code):
            raise PValueError(self.p_value, max_code)
        if (
            not isinstance(self.e_value, int)
            or isinstance(self.e_value, bool)
            or self.e_value <= 0
        ):
            raise ValueError(f"e_value must be a positive integer, got {self.e_value!r}")
        if gcd(self.e_value, self.p_value - 1) != 1:
            raise NotCoprimeError(self.p_value - 1, self.e_value)

        block_length = 0
        max_block = ""
        while True:
            candidate = max_block + max_code
            if int(candidate) < self.p_value:
                max_block = candidate
                block_length += 1
            else:
                break
        plain_width = block_length * digit_width
        cipher_width = max(plain_width, len(str(self.p_value - 1)))
        return block_length, plain_width, cipher_width

    def _encrypt_impl(self, plaintext: str, *, ascii_mode: bool) -> str:
        char_to_code, _, max_code, digit_width = self._get_mapping(
            ascii_mode=ascii_mode
        )
        block_length, _, cipher_width = self._validate_params(max_code, digit_width)

        codes: list[str] = []
        for raw_ch in plaintext:
            if not ascii_mode and raw_ch == " ":
                continue
            ch = raw_ch if ascii_mode else self._normalize_char(raw_ch)
            if ch not in char_to_code:
                raise InvalidCharError(ch)
            codes.append(char_to_code[ch])

        # Pad with random symbols so total symbol count is a multiple of block_length.
        remainder = len(codes) % block_length
        if remainder != 0:
            pad_len = block_length - remainder
            all_codes = list(char_to_code.values())
            codes.extend(random.choice(all_codes) for _ in range(pad_len))

        out: list[str] = []
        for start in range(0, len(codes), block_length):
            block_int = int("".join(codes[start : start + block_length]))
            cipher_int = pow(block_int, self.e_value, self.p_value)
            out.append(str(cipher_int).zfill(cipher_width))
        return "".join(out)

    def _decrypt_impl(self, ciphertext: str, *, ascii_mode: bool) -> str:
        _, code_to_char, max_code, digit_width = self._get_mapping(
            ascii_mode=ascii_mode
        )
        _, plain_width, cipher_width = self._validate_params(max_code, digit_width)

        if ciphertext and not (ciphertext.isascii() and ciphertext.isdigit()):
            bad_char = next(
                ch for ch in ciphertext if not (ch.isascii() and ch.isdigit())
            )
            raise IncorrectCipher(bad_char)
        if len(ciphertext) % cipher_width != 0:
            raise IncorrectCipher(
                f"ciphertext length ({len(ciphertext)}) must be a multiple of {cipher_width}"
            )

        d_value = pow(self.e_value, -1, self.p_value - 1)
        out: list[str] = []
        for start in range(0, len(ciphertext), cipher_width):
            raw_block = ciphertext[start : start + cipher_width]
            block_int = int(raw_block)
            if block_int >= self.p_value:
                raise IncorrectCipher(raw_block)
            plain_int = pow(block_int, d_value, self.p_value)
            plain_str_raw = str(plain_int)
            if len(plain_str_raw) > plain_width:
                raise IncorrectCipher(raw_block)
            plain_str = plain_str_raw.zfill(plain_width)
            for pos in range(0, plain_width, digit_width):
                code = plain_str[pos : pos + digit_width]
                if code not in code_to_char:
                    raise IncorrectCipher(code)
                out.append(code_to_char[code])
        return "".join(out)

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Encrypt plaintext with modular exponentiation C = M^e mod p."""
        return self._run_timed(
            lambda: self._encrypt_impl(plaintext, ascii_mode=False), show_time
        )

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """Decrypt ciphertext with modular exponentiation M = C^d mod p."""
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
