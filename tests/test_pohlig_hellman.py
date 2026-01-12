import sys
import os
import unittest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib import PohligHellmanCipher
from icryptolib.errors import InvalidCharError, InvalidLanguage


class TestPohligHellmanCipher(unittest.TestCase):
  
    def test_turkish_encrytion_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1] , text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_uppercase_and_mixed_cases_tur(self):
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1], "abcçdefgğhıijklmnoöprsştuüvyz")
        
    def test_uppercase_and_mixed_cases_eng(self):
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "abcdefghijklmnopqrstuvwxyz")
        
    def test_turkish_encryption_decryption_ascii(self):
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        cipher = PohligHellmanCipher(p_value=100103, e_value=13, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[:-1], text)
       
    def test_english_encryption_decryption_ascii(self):
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        cipher = PohligHellmanCipher(p_value=9497, e_value=13, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[:-1], text)
  
    def test_invalid_characters(self):
        cipher1 = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        cipher2 = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")
        
    def test_invalid_language(self):
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="fr")
        with self.assertRaises(InvalidLanguage) as context:
            cipher.encrypt("Hello")

        self.assertEqual(str(context.exception), "Invalid Language: fr")
        
    def test_empty_string(self):
        cipher1 = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        cipher2 = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        encrypted_eng = cipher1.encrypt("")
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        encrypted_tr = cipher2.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        self.assertEqual(decrypted_eng, "")
        self.assertEqual(decrypted_tr, "")
        
    def test_empty_string_ascii(self):
        cipher = PohligHellmanCipher(p_value=9497, e_value=13, lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        cipher = PohligHellmanCipher(p_value=100103, e_value=13, lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_stability_long_string(self):
        text = "abc" * 10000
        cipher1 = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        cipher2 = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        encrypted_eng = cipher1.encrypt(text)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        encrypted_tr = cipher2.encrypt(text)
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        self.assertEqual(decrypted_eng, text)
        self.assertEqual(decrypted_tr, text)
        
    def test_stability_long_string_ascii(self):
        text = "abc" * 10000
        cipher = PohligHellmanCipher(p_value=9497, e_value=13, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_stability_long_string_tr_ascii(self):
        text = "abc" * 10000
        cipher = PohligHellmanCipher(p_value=100103, e_value=13, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)

if __name__ == "__main__":
    unittest.main()
