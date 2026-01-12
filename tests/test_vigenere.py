import sys
import os
import unittest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib import VigenereCipher 
from icryptolib.errors import InvalidCharError, InvalidKeyCharError, InvalidLanguage


class TestVigenereCipher(unittest.TestCase):

    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        key= "abc"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, text)
    
    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        key = "abc"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_uppercase_and_mixed_cases_tur(self):
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        key = "abc"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcçdefgğhıijklmnoöprsştuüvyz")
    
    def test_turkish_encryption_decryption_ascii(self):
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        key = "abc"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_english_encryption_decryption_ascii(self):
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        key = "abc"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
    
    def test_uppercase_and_mixed_cases_eng(self):
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        key = "abc"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcdefghijklmnopqrstuvwxyz")
        
    def test_invalid_characters(self):
        cipher1 = VigenereCipher("ed", lang="en")
        cipher2 = VigenereCipher("ed", lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")

    def test_invalid_language(self):
        cipher = VigenereCipher(key="", lang="fr")
        with self.assertRaises(InvalidLanguage) as context:
            cipher.encrypt("Hello")

        self.assertEqual(str(context.exception), "Invalid Language: fr")

    def test_empty_string(self):
        key = "abc"
        cipher1 = VigenereCipher(key, lang="en")
        cipher2 = VigenereCipher(key, lang="tr")
        encrypted_tr = cipher2.encrypt("")
        encrypted_eng = cipher1.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, "")
        self.assertEqual(decrypted_eng, "")
    
    def test_empty_string_ascii(self):
        key = "abc"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        key = "abc"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
     
    def test_stability_long_string(self):
        text = "abcd" * 10000
        key = "def"
        cipher1 = VigenereCipher(key, lang="en")
        cipher2 = VigenereCipher(key, lang="tr")
        encrypted_tr = cipher2.encrypt(text)
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        encrypted_eng = cipher1.encrypt(text)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, text)
        self.assertEqual(decrypted_eng, text)
    
    def test_stability_long_string_ascii(self):
        text = "abcd" * 10000
        key = "def"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
      
    def test_stability_long_string_tr_ascii(self):
        text = "abcd" * 10000
        key = "def"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
    
    
    def test_none_key(self):
        text = "abc"
        key = ""
        cipher1 = VigenereCipher(key, lang="en")
        cipher2 = VigenereCipher(key, lang="tr")
        encrypted_tr = cipher2.encrypt(text)
        print("Şİfrelme oldu")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        encrypted_eng = cipher1.encrypt(text)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, text)
        self.assertEqual(decrypted_eng, text)
    """  
    def test_long_key(self):
        text = "abc"
        key = "abcde"
        cipher1 = VigenereCipher(key, lang="en")
        cipher2 = VigenereCipher(key, lang="tr")
        encrypted_tr = cipher2.encrypt(text)
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        encrypted_eng = cipher1.encrypt(text)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, text)
        self.assertEqual(decrypted_eng, text)        
        
    def test_none_key_ascii(self):
        text = "abc"
        key = ""
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_long_key_ascii(self):
        text = "abc"
        key = "abcde"
        cipher = VigenereCipher(key, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_none_key_tr_ascii(self):
        text = "abc"
        key = ""
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)

    def test_long_key_tr_ascii(self):
        text = "abc"
        key = "abcde"
        cipher = VigenereCipher(key, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
    """  
if __name__ == "__main__":
    unittest.main()












