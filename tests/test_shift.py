import unittest

from icryptolib import ShiftCipher
from icryptolib.errors import InvalidCharError, InvalidLanguage, InvalidShiftError


class TestShiftCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        for shift in range(1, 60):
            cipher = ShiftCipher(shift=shift, lang="tr")
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        for shift in range(1, 60):
            cipher = ShiftCipher(shift=shift, lang="en")
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_turkish_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        for shift in (1, 3, 17, 50, 100, 104):
            cipher = ShiftCipher(shift=shift, lang="tr")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_english_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        for shift in (1, 3, 17, 50, 94, 98):
            cipher = ShiftCipher(shift=shift, lang="en")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_uppercase_and_mixed_cases(self):
        self.assertEqual(
            ShiftCipher(lang="tr").decrypt(
                ShiftCipher(lang="tr").encrypt("ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ")
            ),
            "abcçdefgğhıijklmnoöprsştuüvyz",
        )
        self.assertEqual(
            ShiftCipher(lang="en").decrypt(
                ShiftCipher(lang="en").encrypt("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            ),
            "abcdefghijklmnopqrstuvwxyz",
        )

    def test_invalid_characters(self):
        for lang in ("en", "tr"):
            with self.assertRaises(InvalidCharError):
                ShiftCipher(lang=lang).encrypt("!")

    def test_invalid_language(self):
        with self.assertRaises(InvalidLanguage):
            ShiftCipher(lang="fr").encrypt("Hello")

    def test_invalid_shift(self):
        with self.assertRaises(InvalidShiftError):
            ShiftCipher(shift="3")  # type: ignore[arg-type]
        with self.assertRaises(InvalidShiftError):
            ShiftCipher(shift=True)  # type: ignore[arg-type]

    def test_empty_strings(self):
        for lang in ("en", "tr"):
            cipher = ShiftCipher(lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("")), "")

    def test_zero_shift(self):
        text = "abc"
        for lang in ("en", "tr"):
            cipher = ShiftCipher(shift=0, lang=lang)
            self.assertEqual(cipher.encrypt(text), text)
            self.assertEqual(cipher.decrypt(text), text)
            self.assertEqual(cipher.encrypt_ascii(text), text)
            self.assertEqual(cipher.decrypt_ascii(text), text)

    def test_negative_shift(self):
        text = "abc"
        for shift in range(-60, 0):
            for lang in ("en", "tr"):
                cipher = ShiftCipher(shift=shift, lang=lang)
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
                self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)

    def test_large_shift_equivalence(self):
        text = "abc"
        self.assertEqual(
            ShiftCipher(shift=29, lang="en").encrypt(text),
            ShiftCipher(shift=3, lang="en").encrypt(text),
        )
        self.assertEqual(
            ShiftCipher(shift=29, lang="en").decrypt(text),
            ShiftCipher(shift=3, lang="en").decrypt(text),
        )
        self.assertEqual(
            ShiftCipher(shift=32, lang="tr").encrypt(text),
            ShiftCipher(shift=3, lang="tr").encrypt(text),
        )
        self.assertEqual(
            ShiftCipher(shift=32, lang="tr").decrypt(text),
            ShiftCipher(shift=3, lang="tr").decrypt(text),
        )
        self.assertEqual(
            ShiftCipher(shift=98, lang="en").encrypt_ascii(text),
            ShiftCipher(shift=3, lang="en").encrypt_ascii(text),
        )
        self.assertEqual(
            ShiftCipher(shift=104, lang="tr").encrypt_ascii(text),
            ShiftCipher(shift=3, lang="tr").encrypt_ascii(text),
        )

    def test_stability_long_string(self):
        text = "abc" * 10000
        for lang in ("en", "tr"):
            cipher = ShiftCipher(shift=13, lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
            self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text)), text)


if __name__ == "__main__":
    unittest.main()
