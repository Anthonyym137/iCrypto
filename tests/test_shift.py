import sys
import os
import unittest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib import ShiftCipher 
from icryptolib.errors import InvalidCharError, InvalidLanguage


class TestShiftCipher(unittest.TestCase):

    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="tr")
            encrypted = cipher.encrypt(text)
            decrypted = cipher.decrypt(encrypted)
            self.assertEqual(decrypted, text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="en")
            encrypted = cipher.encrypt(text)
            decrypted = cipher.decrypt(encrypted)
            self.assertEqual(decrypted, text)

    def test_turkish_encryption_decryption_ascii(self):
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="tr")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
            
    def test_english_encryption_decryption_ascii(self):
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="en")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
            
    def test_uppercase_and_mixed_cases_tur(self):
        cipher = ShiftCipher(lang="tr")
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcçdefgğhıijklmnoöprsştuüvyz")
            
    def test_uppercase_and_mixed_cases_eng(self):
        cipher = ShiftCipher(lang="en")
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcdefghijklmnopqrstuvwxyz")
        
    def test_invalid_characters(self):
        cipher1 = ShiftCipher(lang="en")
        cipher2 = ShiftCipher(lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")
        
    def test_invalid_language(self):
       cipher = ShiftCipher(lang="fr")
       with self.assertRaises(InvalidLanguage) as context:
           cipher.encrypt("Hello")

       self.assertEqual(str(context.exception), "Invalid Language: fr")

    def test_empty_string(self):
        cipher1 = ShiftCipher(lang="en")
        cipher2 = ShiftCipher(lang="tr")
        encrypted_tr = cipher2.encrypt("")
        encrypted_eng = cipher1.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, "")
        self.assertEqual(decrypted_eng, "")
    
    def test_empty_string_ascii(self):
        cipher = ShiftCipher(lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        cipher = ShiftCipher(lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_stability_long_sting(self):
        text = "abc" * 10000
        for i in range(1, 101):
            cipher1 = ShiftCipher(shift=i, lang="en")
            cipher2 = ShiftCipher(shift=i, lang="tr")
            encrypted_tr = cipher2.encrypt(text)
            encrypted_eng = cipher1.encrypt(text)
            decrypted_tr = cipher2.decrypt(encrypted_tr)
            decrypted_eng = cipher1.decrypt(encrypted_eng)
            self.assertEqual(decrypted_tr, text)
            self.assertEqual(decrypted_eng, text)
        
    def test_stability_long_sting_ascii(self):
        text = "abc" * 10000
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="en")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
            
    def test_stability_long_sting_tr_ascii(self):
        text = "abc" * 10000
        for i in range(1, 101):
            cipher = ShiftCipher(shift=i, lang="tr")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
        
    def test_zero_shift(self):
        cipher1 = ShiftCipher(shift=0, lang="en")
        cipher2 = ShiftCipher(shift=0, lang="tr")
        text = "abc"
        self.assertEqual(cipher2.encrypt(text), text)
        self.assertEqual(cipher2.decrypt(text), text)
        self.assertEqual(cipher1.encrypt(text), text)
        self.assertEqual(cipher1.decrypt(text), text)
        
    def test_negative_shift(self):
        text = "abc"
        for i in range(-100, 0):
            cipher1 = ShiftCipher(shift=i, lang="en")
            cipher2 = ShiftCipher(shift=i, lang="tr")
            encrypted_tr = cipher2.encrypt(text)
            encrypted_eng = cipher1.encrypt(text)
            decrypted_tr = cipher2.decrypt(encrypted_tr)
            decrypted_eng = cipher1.decrypt(encrypted_eng)
            self.assertEqual(decrypted_tr, text)
            self.assertEqual(decrypted_eng, text)
        
    def test_large_shift(self):
        cipher1 = ShiftCipher(shift=29, lang="en")
        cipher2 = ShiftCipher(shift=32, lang="tr")
        text = "abc"
        self.assertEqual(cipher2.encrypt(text), cipher2.encrypt(text))
        self.assertEqual(cipher2.decrypt(text), cipher2.decrypt(text))
        self.assertEqual(cipher1.encrypt(text), cipher1.encrypt(text))
        self.assertEqual(cipher1.decrypt(text), cipher1.decrypt(text))
        
    def test_zero_shift_ascii(self):
        cipher = ShiftCipher(shift=0, lang="en")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), text)
        self.assertEqual(cipher.decrypt_ascii(text), text)
        
    def test_negative_shift_ascii(self):
        text = "abc"
        for i in range(-100, 0):
            cipher = ShiftCipher(shift=i, lang="en")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
        
    def test_large_shift_ascii(self):
        cipher1 = ShiftCipher(shift=98, lang="en")
        cipher2 = ShiftCipher(shift=3, lang="en")
        text = "abc"
        self.assertEqual(cipher1.encrypt_ascii(text), cipher2.encrypt_ascii(text))
        self.assertEqual(cipher1.decrypt_ascii(text), cipher2.decrypt_ascii(text))
        
    def test_zero_shift_tr_ascii(self):
        cipher = ShiftCipher(shift=0, lang="tr")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), text)
        self.assertEqual(cipher.decrypt_ascii(text), text)
        
    def test_negative_shift_tr_ascii(self):
        text = "abc"
        for i in range(-100, 0):
            cipher = ShiftCipher(shift=i, lang="tr")
            encrypted = cipher.encrypt_ascii(text)
            decrypted = cipher.decrypt_ascii(encrypted)
            self.assertEqual(decrypted, text)
        
    def test_large_shift_tr_ascii(self):
        cipher1 = ShiftCipher(shift=104, lang="tr")
        cipher2 = ShiftCipher(shift=3, lang="tr")
        text = "abc"
        self.assertEqual(cipher1.encrypt_ascii(text), cipher2.encrypt_ascii(text))
        self.assertEqual(cipher1.decrypt_ascii(text), cipher2.decrypt_ascii(text))
        
if __name__ == "__main__":
    unittest.main()







