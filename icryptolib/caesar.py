"""Caesar cipher (fixed shift of 3) built on top of ShiftCipher."""

from __future__ import annotations

from .shift import ShiftCipher


class CaesarCipher(ShiftCipher):
    """Classic Caesar cipher with a fixed shift of 3."""

    def __init__(self, lang: str = "en"):
        super().__init__(shift=3, lang=lang)
