import unittest

from icryptolib import BlockCipher
from icryptolib.errors import (
    IncorrectCipher,
    InvalidCharError,
    InvalidLanguage,
    NonInvertibleMatrixError,
    SquareMatrixError,
)
from icryptolib.helpers import generate_matrix_for_encryption


class TestBlockCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        matrix = generate_matrix_for_encryption(29, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(len(encrypted) % 3, 0)
        self.assertEqual(decrypted[: len(text)], text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        matrix = generate_matrix_for_encryption(26, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(len(encrypted) % 3, 0)
        self.assertEqual(decrypted[: len(text)], text)

    def test_padding_remainder_one_regression(self):
        text = "abcd"  # 4 % 3 == 1 -> must pad 2 chars to length 6
        matrix = generate_matrix_for_encryption(26, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt(text)
        self.assertEqual(len(encrypted), 6)
        self.assertEqual(cipher.decrypt(encrypted)[: len(text)], text)

    def test_turkish_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        matrix = generate_matrix_for_encryption(101, shape=3)
        cipher = BlockCipher(matrix, lang="tr")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[: len(text)], text)

    def test_english_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        matrix = generate_matrix_for_encryption(95, shape=3)
        cipher = BlockCipher(matrix, lang="en")
        encrypted = cipher.encrypt_ascii(text)
        decrypted = cipher.decrypt_ascii(encrypted)
        self.assertEqual(decrypted[: len(text)], text)

    def test_uppercase_and_mixed_cases(self):
        matrix_tr = generate_matrix_for_encryption(29, shape=3)
        cipher_tr = BlockCipher(matrix_tr, lang="tr")
        self.assertEqual(
            cipher_tr.decrypt(cipher_tr.encrypt("ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"))[:29],
            "abcçdefgğhıijklmnoöprsştuüvyz",
        )
        matrix_en = generate_matrix_for_encryption(26, shape=3)
        cipher_en = BlockCipher(matrix_en, lang="en")
        self.assertEqual(
            cipher_en.decrypt(cipher_en.encrypt("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))[:26],
            "abcdefghijklmnopqrstuvwxyz",
        )

    def test_invalid_matrices(self):
        with self.assertRaises(SquareMatrixError):
            BlockCipher([[1, 2, 3], [4, 5, 6]], lang="en").encrypt("abc")
        with self.assertRaises(NonInvertibleMatrixError):
            BlockCipher([[2, 0], [0, 1]], lang="en").encrypt("ab")  # det=2 not coprime to 26
        with self.assertRaises(NonInvertibleMatrixError):
            BlockCipher([[1, 2], [2, 4]], lang="tr").decrypt("ab")  # singular

    def test_bad_ciphertext_length(self):
        matrix = [[1, 2], [3, 5]]
        with self.assertRaises(IncorrectCipher):
            BlockCipher(matrix, lang="en").decrypt("abc")

    def test_invalid_characters_and_language(self):
        matrix = generate_matrix_for_encryption(26, shape=3)
        with self.assertRaises(InvalidCharError):
            BlockCipher(matrix, lang="en").encrypt("!")
        with self.assertRaises(InvalidLanguage):
            BlockCipher(matrix, lang="fr").encrypt("Hello")

    def test_empty_strings(self):
        for lang, mod in (("en", 26), ("tr", 29)):
            cipher = BlockCipher(generate_matrix_for_encryption(mod, shape=3), lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
        for lang, mod in (("en", 95), ("tr", 101)):
            cipher = BlockCipher(generate_matrix_for_encryption(mod, shape=3), lang=lang)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("")), "")

    def test_stability_long_string(self):
        text = "abc" * 1000
        for lang, mod in (("en", 26), ("tr", 29)):
            cipher = BlockCipher(generate_matrix_for_encryption(mod, shape=3), lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
        for lang, mod in (("en", 95), ("tr", 101)):
            cipher = BlockCipher(generate_matrix_for_encryption(mod, shape=3), lang=lang)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)


if __name__ == "__main__":
    unittest.main()
