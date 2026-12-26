import unittest

from icryptolib import VigenereCipher
from icryptolib.errors import (
    EmptyKeyError,
    InvalidCharError,
    InvalidKeyCharError,
    InvalidLanguage,
)


class TestVigenereCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        cipher = VigenereCipher("abc", lang="tr")
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        cipher = VigenereCipher("abc", lang="en")
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_turkish_uppercase_key_and_text_roundtrip(self):
        cipher = VigenereCipher(key="İSTANBUL IŞIK", lang="tr")
        text = "IŞIK İSTANBUL"
        encrypted = cipher.encrypt(text)
        decrypted = cipher.decrypt(encrypted)
        self.assertEqual(decrypted, "ışıkistanbul")

    def test_key_with_spaces_regression(self):
        cipher = VigenereCipher(key="a b c", lang="en")
        text = "hello world"
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), "helloworld")

    def test_key_longer_than_plaintext(self):
        for lang in ("en", "tr"):
            cipher = VigenereCipher("abcdefghi", lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("abc")), "abc")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("abc")), "abc")

    def test_turkish_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        cipher = VigenereCipher("abc", lang="tr")
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_english_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        cipher = VigenereCipher("abc", lang="en")
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_empty_key_raises(self):
        for key in ("", "   "):
            with self.assertRaises(EmptyKeyError):
                VigenereCipher(key, lang="en").encrypt("abc")
            with self.assertRaises(EmptyKeyError):
                VigenereCipher(key, lang="tr").decrypt("abc")
        with self.assertRaises(EmptyKeyError):
            VigenereCipher("", lang="en").encrypt_ascii("abc")

    def test_invalid_key_char_raises(self):
        with self.assertRaises(InvalidKeyCharError):
            VigenereCipher("a1b", lang="en").encrypt("hello")

    def test_invalid_characters_and_language(self):
        with self.assertRaises(InvalidCharError):
            VigenereCipher("ed", lang="en").encrypt("!")
        with self.assertRaises(InvalidCharError):
            VigenereCipher("ed", lang="tr").encrypt("!")
        with self.assertRaises(InvalidLanguage):
            VigenereCipher(key="", lang="fr").encrypt("Hello")

    def test_empty_strings(self):
        for lang in ("en", "tr"):
            cipher = VigenereCipher("abc", lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("")), "")

    def test_stability_long_string(self):
        text = "abcd" * 10000
        for lang in ("en", "tr"):
            cipher = VigenereCipher("def", lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)


if __name__ == "__main__":
    unittest.main()
