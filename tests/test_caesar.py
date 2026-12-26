import unittest

from icryptolib import CaesarCipher
from icryptolib.errors import IncorrectCipher, InvalidCharError, InvalidLanguage


class TestCaesarCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        cipher = CaesarCipher(lang="tr")
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_english_encryption_decryption(self):
        cipher = CaesarCipher(lang="en")
        text = "abcdefghijklmnopqrstuvwxyz"
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_turkish_encryption_decryption_ascii(self):
        cipher = CaesarCipher(lang="tr")
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_english_encryption_decryption_ascii(self):
        cipher = CaesarCipher(lang="en")
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_uppercase_and_mixed_cases_tur(self):
        cipher = CaesarCipher(lang="tr")
        text = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), "abcçdefgğhıijklmnoöprsştuüvyz")

    def test_uppercase_and_mixed_cases_eng(self):
        cipher = CaesarCipher(lang="en")
        text = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), "abcdefghijklmnopqrstuvwxyz")

    def test_known_vector(self):
        cipher = CaesarCipher(lang="en")
        self.assertEqual(cipher.encrypt("hello world"), "khoorzruog")
        self.assertEqual(cipher.decrypt("khoorzruog"), "helloworld")

    def test_show_time_returns_float(self):
        cipher = CaesarCipher(lang="en")
        encrypted, elapsed = cipher.encrypt("hello", show_time=True)
        self.assertIsInstance(encrypted, str)
        self.assertIsInstance(elapsed, float)
        self.assertGreaterEqual(elapsed, 0.0)

    def test_invalid_characters(self):
        for lang in ("en", "tr"):
            with self.assertRaises(InvalidCharError) as ctx:
                CaesarCipher(lang=lang).encrypt("!")
            self.assertEqual(str(ctx.exception), "Invalid Plaintext Character: !")

    def test_invalid_ciphertext_character(self):
        with self.assertRaises(IncorrectCipher):
            CaesarCipher(lang="en").decrypt("abc!")

    def test_invalid_language(self):
        cipher = CaesarCipher(lang="fr")
        with self.assertRaises(InvalidLanguage) as ctx:
            cipher.encrypt("Hello")
        self.assertEqual(str(ctx.exception), "Invalid Language: fr")

    def test_empty_strings(self):
        for lang in ("en", "tr"):
            cipher = CaesarCipher(lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("")), "")

    def test_stability_long_string(self):
        text = "abc" * 10000
        for lang in ("en", "tr"):
            cipher = CaesarCipher(lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)


if __name__ == "__main__":
    unittest.main()
