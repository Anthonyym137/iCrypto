"""Fixed-width numeric string mappings used by Pohlig-Hellman cipher."""

from .alphabets import eng_char, tur_char
from .encodings import ascii_chars, tr_ascii_chars

tur_map: dict[str, str] = {f"{i:02d}": ch for i, ch in enumerate(tur_char)}
tur_map_r: dict[str, str] = {ch: code for code, ch in tur_map.items()}

eng_map: dict[str, str] = {f"{i:02d}": ch for i, ch in enumerate(eng_char)}
eng_map_r: dict[str, str] = {ch: code for code, ch in eng_map.items()}

eng_ascii_map: dict[str, str] = {ch: f"{i:02d}" for i, ch in enumerate(ascii_chars)}
eng_ascii_map_r: dict[str, str] = {code: ch for ch, code in eng_ascii_map.items()}

tr_ascii_map: dict[str, str] = {ch: f"{i:03d}" for i, ch in enumerate(tr_ascii_chars)}
tr_ascii_map_r: dict[str, str] = {code: ch for ch, code in tr_ascii_map.items()}

__all__ = [
    "tur_map",
    "tur_map_r",
    "eng_map",
    "eng_map_r",
    "eng_ascii_map",
    "eng_ascii_map_r",
    "tr_ascii_map",
    "tr_ascii_map_r",
]
