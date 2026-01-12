#Alphabets
tur_char = "abcçdefgğhıijklmnoöprsştuüvyz"
eng_char = "abcdefghijklmnopqrstuvwxyz"

tur_alp = {index: harf for index, harf in enumerate(tur_char, start=0)}
tur_alp_r = dict(zip(tur_alp.values(), tur_alp.keys()))

eng_alp = {index: harf for index, harf in enumerate(eng_char, start=0)}
eng_alp_r = dict(zip(eng_alp.values(), eng_alp.keys()))
