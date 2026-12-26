"""Alphabet definitions for supported languages (English and Turkish)."""

tur_char: str = "abcçdefgğhıijklmnoöprsştuüvyz"
eng_char: str = "abcdefghijklmnopqrstuvwxyz"

tur_alp: dict[int, str] = {index: char for index, char in enumerate(tur_char)}
tur_alp_r: dict[str, int] = {char: index for index, char in tur_alp.items()}

eng_alp: dict[int, str] = {index: char for index, char in enumerate(eng_char)}
eng_alp_r: dict[str, int] = {char: index for index, char in eng_alp.items()}
