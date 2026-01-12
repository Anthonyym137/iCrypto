import sys
import os
import unittest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib import CaesarCipher 
from icryptolib.errors import InvalidCharError, InvalidLanguage



class TestCaesarCipher(unittest.TestCase):

    def test_turkish_encryption_decryption(self):
        cipher = CaesarCipher(lang="tr")
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, text) 
    
    def test_english_encryption_decryption(self):
        cipher = CaesarCipher(lang="en")
        text = "abcdefghijklmnopqrstuvwxyz"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, text)
    
    def test_turkish_encryption_decryption_ascii(self):
        cipher = CaesarCipher(lang="tr")
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_english_encryption_decryption_ascii(self):
        cipher = CaesarCipher(lang="en")
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
    
    def test_uppercase_and_mixed_cases_tur(self):
        cipher = CaesarCipher(lang="tr")
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcçdefgğhıijklmnoöprsştuüvyz")
        
    def test_uppercase_and_mixed_cases_eng(self):
        cipher = CaesarCipher(lang="en")
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcdefghijklmnopqrstuvwxyz")
    
    def test_invalid_characters(self):
        cipher1 = CaesarCipher(lang="en")
        cipher2 = CaesarCipher(lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")

    def test_invalid_language(self):
        cipher = CaesarCipher(lang="fr")
        with self.assertRaises(InvalidLanguage) as context:
            cipher.encrypt("Hello")
 
        self.assertEqual(str(context.exception), "Invalid Language: fr")
        
    def test_empty_string(self):
        cipher1 = CaesarCipher(lang="en")
        cipher2 = CaesarCipher(lang="tr")
        encrypted_tr = cipher2.encrypt("")
        encrypted_eng = cipher1.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, "")
        self.assertEqual(decrypted_eng, "")
    
    def test_empty_string_ascii(self):
        cipher = CaesarCipher(lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        cipher = CaesarCipher(lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_stability_long_string(self):
        cipher1 = CaesarCipher(lang="en")
        cipher2 = CaesarCipher(lang="tr")
        text = "abc" * 10000
        encrypted_tr = cipher2.encrypt(text)
        encrypted_eng = cipher1.encrypt(text)
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, text)
        self.assertEqual(decrypted_eng, text)
        
    def test_stability_long_string_ascii(self):
        cipher = CaesarCipher(lang="en")
        text = "abc" * 10000
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_stability_long_string_tr_ascii(self):
        cipher = CaesarCipher(lang="tr")
        text = "abc" * 10000
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)

if __name__ == "__main__":
    unittest.main()





