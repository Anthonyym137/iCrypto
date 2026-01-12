import sys
import os
import unittest
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from icryptolib.helpers import generate_matrix_for_encryption
from icryptolib import BlockCipher 
from icryptolib.errors import InvalidCharError, InvalidLanguage


class TestBlockCipher(unittest.TestCase):
    
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        matrix = generate_matrix_for_encryption(29, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1], text)
        
    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        matrix = generate_matrix_for_encryption(26, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1], text)
        
    def test_turkish_encryption_decryption_ascii(self):
        text = ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`abcçdefgğhıijklmnoöprsştuüvyz{|}~'
        matrix = generate_matrix_for_encryption(101, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[:-1], text)
        
    def test_english_encryption_decryption_ascii(self):
        text =  ' !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~'
        matrix = generate_matrix_for_encryption(95, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[:-1], text)
        
    def test_uppercase_and_mixed_cases_tur(self):
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        matrix = generate_matrix_for_encryption(29, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1], "abcçdefgğhıijklmnoöprsştuüvyz")

    def test_uppercase_and_mixed_cases_eng(self):
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        matrix = generate_matrix_for_encryption(26, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted[:-1], "abcdefghijklmnopqrstuvwxyz")
        
    def test_invalid_characters(self):
        matrix1 = generate_matrix_for_encryption(26, shape=3)
        matrix2 = generate_matrix_for_encryption(29, shape=3)
        cipher1 = BlockCipher(matrix1, lang="en")
        cipher2 = BlockCipher(matrix2, lang="tr")
        with self.assertRaises(InvalidCharError) as context:
            cipher1.encrypt("!")
            
        with self.assertRaises(InvalidCharError) as context1:
            cipher2.encrypt("!")
        
        self.assertEqual(str(context.exception), "Invalid Plaintext Character: !")
        self.assertEqual(str(context1.exception), "Invalid Plaintext Character: !")
        
    def test_invalid_language(self):
        matrix = generate_matrix_for_encryption(26, shape=3)
        cipher = BlockCipher(matrix, lang="fr")
        with self.assertRaises(InvalidLanguage) as context:
            cipher.encrypt("Hello")

        self.assertEqual(str(context.exception), "Invalid Language: fr")

    def test_empty_string(self):
        matrix1 = generate_matrix_for_encryption(26, shape=3)
        matrix2 = generate_matrix_for_encryption(29, shape=3)
        cipher1 = BlockCipher(matrix1, lang="en")
        cipher2 = BlockCipher(matrix2, lang="tr")
        encrypted_tr = cipher2.encrypt("")
        encrypted_eng = cipher1.encrypt("")
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, "")
        self.assertEqual(decrypted_eng, "")
                
    def test_empty_string_ascii(self):
        matrix = generate_matrix_for_encryption(95, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_empty_string_tr_ascii(self):
        matrix = generate_matrix_for_encryption(101, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt_ascii("")
        decrypted = cipher.encrypt_ascii(encrypted)
        self.assertEqual(decrypted, "")
        
    def test_stability_long_string(self):
        text = "abc" * 10000
        matrix1 = generate_matrix_for_encryption(26, shape=3)
        matrix2 = generate_matrix_for_encryption(29, shape=3)
        cipher1 = BlockCipher(matrix1, lang="en")
        cipher2 = BlockCipher(matrix2, lang="tr")
        encrypted_tr = cipher2.encrypt(text)
        decrypted_tr = cipher2.decrypt(encrypted_tr)
        encrypted_eng = cipher1.encrypt(text)
        decrypted_eng = cipher1.decrypt(encrypted_eng)
        self.assertEqual(decrypted_tr, text)
        self.assertEqual(decrypted_eng, text)
        
    def test_stability_long_string_ascii(self):
        text = "abc" * 10000
        matrix = generate_matrix_for_encryption(95, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)
        
    def test_stability_long_string_tr_ascii(self):
        text = "abc" * 10000
        matrix = generate_matrix_for_encryption(101, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted, text)

        
if __name__ == "__main__":
    unittest.main()
    
    
