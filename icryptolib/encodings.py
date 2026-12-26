"""Printable ASCII and Turkish extended ASCII character tables."""

# Standard printable ASCII characters: ' ' through '~' (95 characters).
_EN_ASCII_ORDER: str = "".join(chr(code) for code in range(32, 127))

# Turkish extended printable ASCII table (101 characters).
# Includes Turkish letters (Ç, Ğ, I, İ, Ö, Ş, Ü and lowercase forms)
# and excludes Q, W, X, q, w, x to match the 29-letter Turkish alphabet.
_TR_UPPER = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
_TR_LOWER = "abcçdefgğhıijklmnoöprsştuüvyz"
_TR_ASCII_ORDER: str = (
    "".join(chr(code) for code in range(32, 65))      # ' ' .. '@'
    + _TR_UPPER
    + "".join(chr(code) for code in range(91, 97))    # '[' .. '`'
    + _TR_LOWER
    + "".join(chr(code) for code in range(123, 127))  # '{' .. '~'
)

ascii_chars: dict[str, int] = {ch: idx for idx, ch in enumerate(_EN_ASCII_ORDER)}
tr_ascii_chars: dict[str, int] = {ch: idx for idx, ch in enumerate(_TR_ASCII_ORDER)}

eng_ascii_code: dict[str, int] = ascii_chars
eng_ascii_char: dict[int, str] = {idx: ch for ch, idx in ascii_chars.items()}

tr_extended_ascii_code: dict[str, int] = tr_ascii_chars
tr_extended_ascii_char: dict[int, str] = {idx: ch for ch, idx in tr_ascii_chars.items()}

__all__ = [
    "ascii_chars",
    "tr_ascii_chars",
    "eng_ascii_code",
    "eng_ascii_char",
    "tr_extended_ascii_code",
    "tr_extended_ascii_char",
]
