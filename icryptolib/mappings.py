from icryptolib.alphabets import tur_char, eng_char
from icryptolib.encodings import ascii_chars, tr_ascii_chars

enc_tr = [f"{i:02d}" for i in range(len(tur_char))]

tur_map = dict(zip(enc_tr, tur_char))
tur_map_r = dict(zip(tur_map.values(), tur_map.keys()))

enc_eng = [f"{i:02d}" for i in range(len(eng_char))]

eng_map = dict(zip(enc_eng, eng_char))
eng_map_r = dict(zip(eng_map.values(), eng_map.keys()))

enc_ascii = [f"{i:02d}" for i in range(len(ascii_chars))]
tr_enc_ascii = [f"{i:03d}" for i in range(len(tr_ascii_chars))]

eng_ascii_map = dict(zip(ascii_chars, enc_ascii))
eng_ascii_map_r = dict(zip(eng_ascii_map.values(), eng_ascii_map.keys()))

tr_ascii_map = dict(zip(tr_ascii_chars, tr_enc_ascii))
tr_ascii_map_r = dict(zip(tr_ascii_map.values(), tr_ascii_map.keys()))

