"""Shared base class containing common alphabet, normalization, and timing helpers."""

from __future__ import annotations

import time
from typing import Callable

from .alphabets import eng_alp, eng_alp_r, tur_alp, tur_alp_r
from .encodings import (
    eng_ascii_char,
    eng_ascii_code,
    tr_extended_ascii_char,
    tr_extended_ascii_code,
)
from .errors import IncorrectCipher, InvalidCharError, InvalidKeyCharError, InvalidLanguage


class BaseCipher:
    """Common functionality shared by all cipher implementations."""

    SUPPORTED_LANGUAGES = ("en", "tr")

    def __init__(self, lang: str = "en"):
        self.lang = lang

    def _get_alphabet(
        self, *, ascii_mode: bool = False
    ) -> tuple[dict[str, int], dict[int, str], int]:
        if ascii_mode:
            if self.lang == "en":
                return eng_ascii_code, eng_ascii_char, len(eng_ascii_code)
            if self.lang == "tr":
                return tr_extended_ascii_code, tr_extended_ascii_char, len(tr_extended_ascii_code)
            raise InvalidLanguage(self.lang)

        if self.lang == "en":
            return eng_alp_r, eng_alp, len(eng_alp_r)
        if self.lang == "tr":
            return tur_alp_r, tur_alp, len(tur_alp_r)
        raise InvalidLanguage(self.lang)

    def _normalize_char(self, ch: str) -> str:
        """Lowercase a character with proper Turkish I/İ handling."""
        if ch == "İ":
            return "i"
        if ch == "I":
            return "ı" if self.lang == "tr" else "i"
        return ch.lower()

    def _text_to_indices(
        self,
        text: str,
        char_to_idx: dict[str, int],
        *,
        ascii_mode: bool = False,
        is_key: bool = False,
        is_cipher: bool = False,
    ) -> list[int]:
        indices: list[int] = []
        for raw_ch in text:
            if not ascii_mode and raw_ch == " ":
                if is_cipher:
                    raise IncorrectCipher(raw_ch)
                continue
            ch = raw_ch if (ascii_mode or is_cipher) else self._normalize_char(raw_ch)
            if ch not in char_to_idx:
                if is_cipher:
                    raise IncorrectCipher(ch)
                if is_key:
                    raise InvalidKeyCharError(ch)
                raise InvalidCharError(ch)
            indices.append(char_to_idx[ch])
        return indices

    @staticmethod
    def _run_timed(
        operation: Callable[[], str], show_time: bool
    ) -> str | tuple[str, float]:
        if not show_time:
            return operation()
        start = time.perf_counter()
        result = operation()
        elapsed = time.perf_counter() - start
        return result, elapsed
