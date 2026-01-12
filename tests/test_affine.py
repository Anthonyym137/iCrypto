import sys
import os
import unittest
from math import gcd
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib import AffineCipher
from icryptolib.errors import InvalidCharError, InvalidLanguage


class TestAffineCipher(unittest.TestCase):

    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        for i in [i for i in range(1, 101) if gcd(i, 29) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted = cipher.encrypt(text)
                decrypted = cipher.decrypt(encrypted)
                self.assertEqual(decrypted, text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        for i in [i for i in range(1, 101) if gcd(i, 26) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted = cipher.encrypt(text)
                decrypted = cipher.decrypt(encrypted)
                self.assertEqual(decrypted, text)
    
    def test_turkish_encryption_decryption_ascii(self):
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        for i in [i for i in range(1,101) if gcd(i, 101) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)
        
    def test_english_encryption_decryption_ascii(self):
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        for i in [i for i in range(1, 101) if gcd(i, 95) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)
    
    def test_uppercase_and_mixed_cases_tur(self):
        cipher = AffineCipher(lang="tr")
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcçdefgğhıijklmnoöprsştuüvyz")
    
    def test_uppercase_and_mixed_cases_eng(self):
        cipher = AffineCipher(lang="en")
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcdefghijklmnopqrstuvwxyz")
        
    def test_invalid_characters(self):
        cipher1 = AffineCipher(lang="en")
        cipher2 = AffineCipher(lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")
        
    def test_invalid_language(self):
        cipher = AffineCipher(lang="fr")
        with self.assertRaises(InvalidLanguage) as context:
            cipher.encrypt("Hello")

        self.assertEqual(str(context.exception), "Invalid Language: fr")

    def test_empty_string(self):
        cipher1 = AffineCipher(lang="en")
        cipher2 = AffineCipher(lang="tr")
        encrypted_tr = cipher2.encrypt("")
        encrypted_eng = cipher1.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, "")
        self.assertEqual(decrypted_eng, "")
        
    def test_empty_string_ascii(self):
        cipher = AffineCipher(lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        cipher = AffineCipher(lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_stability_long_sting(self):
        text = "abc" * 10000
        for i in [i for i in range(1, 101) if gcd(i, 29) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted_tr = cipher.encrypt(text)
                decrypted_tr = cipher.decrypt(encrypted_tr)
                self.assertEqual(decrypted_tr, text)
        for i in [i for i in range(1, 101) if gcd(i, 26) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted_eng = cipher.encrypt(text)
                decrypted_eng = cipher.decrypt(encrypted_eng)
                self.assertEqual(decrypted_eng, text)
                
    def test_stability_long_sting_ascii(self):
        text = "abc" * 10000
        for i in [i for i in range(1, 101) if gcd(i, 95) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)
            
    def test_stability_long_sting_tr_ascii(self):
        text = "abc" * 10000
        for i in [i for i in range(1, 101) if gcd(i, 101) ==1]:
            for j in range(1, 101):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)

    def test_zero_value(self):
        cipher1 = AffineCipher(a_value=1, b_value=0, lang="en")
        cipher2 = AffineCipher(a_value=1, b_value=0, lang="tr")
        text = "abc"
        self.assertEqual(cipher2.encrypt(text), text)
        self.assertEqual(cipher2.decrypt(text), text)
        self.assertEqual(cipher1.encrypt(text), text)
        self.assertEqual(cipher1.decrypt(text), text)
   
    def test_negative_value(self):
        text = "abc"
        for i in [i for i in range(-100, 0) if gcd(i, 29) ==1]:
            for j in range(-100, 0):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted_tr = cipher.encrypt(text)
                decrypted_tr = cipher.decrypt(encrypted_tr)
                self.assertEqual(decrypted_tr, text)
                
        for i in [i for i in range(-100, 0) if gcd(i, 26) ==1]:
            for j in range(-100, 0):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted_eng = cipher.encrypt(text)
                decrypted_eng = cipher.decrypt(encrypted_eng)
                self.assertEqual(decrypted_eng, text)
        
    def test_large_value(self):
        cipher1 = AffineCipher(a_value=1, b_value=29, lang="en")
        cipher1_ = AffineCipher(a_value=1, b_value=3, lang="en")
        cipher2 = AffineCipher(a_value=1, b_value=32, lang="tr")
        cipher2_ = AffineCipher(a_value=1, b_value=3, lang="tr")
        text = "abc"
        self.assertEqual(cipher1.encrypt(text), cipher1_.encrypt(text))
        self.assertEqual(cipher1.decrypt(text), cipher1_.decrypt(text))
        self.assertEqual(cipher2.encrypt(text), cipher2_.encrypt(text))
        self.assertEqual(cipher2.decrypt(text), cipher2_.decrypt(text))
        
    def test_zero_value_ascii(self):
        cipher = AffineCipher(a_value=1, b_value=0, lang="en")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), text)
        self.assertEqual(cipher.decrypt_ascii(text), text)
  
    def test_negative_value_ascii(self):
        text = "abc"
        for i in [i for i in range(-100, 0) if gcd(i, 95) ==1]:
            for j in range(-100, 0):
                cipher = AffineCipher(a_value=i, b_value=j, lang="en")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)

    def test_large_value_ascii(self):
        cipher = AffineCipher(a_value=1, b_value=98, lang="en")
        cipher_ = AffineCipher(a_value=1, b_value=3, lang="en")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), cipher_.encrypt_ascii(text))
        self.assertEqual(cipher.decrypt_ascii(text), cipher_.decrypt_ascii(text))
        
    def test_zero_value_tr_ascii(self):
        cipher = AffineCipher(a_value=1, b_value=0, lang="tr")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), text)
        self.assertEqual(cipher.decrypt_ascii(text), text)
        
    def test_negative_value_tr_ascii(self):
        text = "abc"
        for i in [i for i in range(-100, 0) if gcd(i, 101) ==1]:
            for j in range(-100, 0):
                cipher = AffineCipher(a_value=i, b_value=j, lang="tr")
                encrypted = cipher.encrypt_ascii(text)
                decrypted = cipher.decrypt_ascii(encrypted)
                self.assertEqual(decrypted, text)
        
    def test_large_value_tr_ascii(self):
        cipher = AffineCipher(a_value=1, b_value=104, lang="tr")
        cipher_ = AffineCipher(a_value=1, b_value=3, lang="tr")
        text = "abc"
        self.assertEqual(cipher.encrypt_ascii(text), cipher_.encrypt_ascii(text))
        self.assertEqual(cipher.decrypt_ascii(text), cipher_.decrypt_ascii(text))

if __name__ == "__main__":
    unittest.main()

















