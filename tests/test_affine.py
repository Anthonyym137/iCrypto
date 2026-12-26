import unittest
from math import gcd

from icryptolib import AffineCipher
from icryptolib.errors import InvalidCharError, InvalidLanguage, NotCoprimeError


class TestAffineCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        for a in [x for x in range(1, 30) if gcd(x, 29) == 1]:
            for b in (0, 1, 5, 17, 28, 35):
                cipher = AffineCipher(a_value=a, b_value=b, lang="tr")
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        for a in [x for x in range(1, 26) if gcd(x, 26) == 1]:
            for b in (0, 1, 5, 13, 25, 31):
                cipher = AffineCipher(a_value=a, b_value=b, lang="en")
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_turkish_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        for a in (1, 3, 7, 19, 53, 100):
            for b in (0, 5, 42, 100, 123):
                cipher = AffineCipher(a_value=a, b_value=b, lang="tr")
                self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_english_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        for a in (1, 3, 7, 18, 43, 94):
            for b in (0, 5, 42, 94, 123):
                cipher = AffineCipher(a_value=a, b_value=b, lang="en")
                self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_negative_values(self):
        text = "abc"
        for a in [x for x in range(-30, 0) if gcd(x, 26) == 1]:
            cipher = AffineCipher(a_value=a, b_value=-11, lang="en")
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
        for a in [x for x in range(-30, 0) if gcd(x, 29) == 1]:
            cipher = AffineCipher(a_value=a, b_value=-11, lang="tr")
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_non_coprime_raises(self):
        with self.assertRaises(NotCoprimeError):
            AffineCipher(a_value=2, b_value=5, lang="en").encrypt("abc")
        with self.assertRaises(NotCoprimeError):
            AffineCipher(a_value=5, b_value=1, lang="en").encrypt_ascii("abc")
        with self.assertRaises(NotCoprimeError):
            AffineCipher(a_value=29, b_value=1, lang="tr").decrypt("abc")

    def test_uppercase_and_mixed_cases(self):
        self.assertEqual(
            AffineCipher(lang="tr").decrypt(
                AffineCipher(lang="tr").encrypt("ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ")
            ),
            "abcçdefgğhıijklmnoöprsştuüvyz",
        )
        self.assertEqual(
            AffineCipher(lang="en").decrypt(
                AffineCipher(lang="en").encrypt("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            ),
            "abcdefghijklmnopqrstuvwxyz",
        )

    def test_invalid_characters_and_language(self):
        with self.assertRaises(InvalidCharError):
            AffineCipher(lang="en").encrypt("!")
        with self.assertRaises(InvalidCharError):
            AffineCipher(lang="tr").encrypt("!")
        with self.assertRaises(InvalidLanguage):
            AffineCipher(lang="fr").encrypt("Hello")

    def test_empty_strings(self):
        for lang in ("en", "tr"):
            cipher = AffineCipher(lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("")), "")

    def test_large_b_equivalence(self):
        text = "abc"
        self.assertEqual(
            AffineCipher(a_value=1, b_value=29, lang="en").encrypt(text),
            AffineCipher(a_value=1, b_value=3, lang="en").encrypt(text),
        )
        self.assertEqual(
            AffineCipher(a_value=1, b_value=32, lang="tr").encrypt(text),
            AffineCipher(a_value=1, b_value=3, lang="tr").encrypt(text),
        )

    def test_stability_long_string(self):
        text = "abc" * 10000
        for a, b, lang in ((7, 9, "en"), (7, 9, "tr"), (11, 4, "en"), (11, 4, "tr")):
            cipher = AffineCipher(a_value=a, b_value=b, lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)


if __name__ == "__main__":
    unittest.main()
