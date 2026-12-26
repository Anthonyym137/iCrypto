import unittest

from icryptolib import PohligHellmanCipher
from icryptolib.errors import (
    IncorrectCipher,
    InvalidCharError,
    InvalidLanguage,
    NotCoprimeError,
    PrimeError,
    PValueError,
)


class TestPohligHellmanCipher(unittest.TestCase):
    def test_turkish_encryption_decryption(self):
        text = "abcçdefgğhıijklmnoöprsştuüvyz"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        decrypted = cipher.decrypt(cipher.encrypt(text))
        self.assertEqual(decrypted[: len(text)], text)

    def test_english_encryption_decryption(self):
        text = "abcdefghijklmnopqrstuvwxyz"
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_zero_block_roundtrip_regression(self):
        # 'aa' -> 0000 -> 0; previously decoded as a single 'a'.
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        self.assertEqual(cipher.decrypt(cipher.encrypt("aa")), "aa")
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii("  ")), "  ")

    def test_padding_for_block_length_three(self):
        # p=252533 (prime > 252525) gives block_length=3 for 'en'; 'abcd' has remainder 1 -> needs 2 pad chars.
        cipher = PohligHellmanCipher(p_value=252533, e_value=13, lang="en")
        encrypted = cipher.encrypt("abcd")
        self.assertEqual(len(encrypted), 12)  # 2 blocks * 3 chars * 2 digits
        self.assertEqual(cipher.decrypt(encrypted)[:4], "abcd")

    def test_uppercase_and_mixed_cases(self):
        cipher_tr = PohligHellmanCipher(p_value=2999, e_value=13, lang="tr")
        self.assertEqual(
            cipher_tr.decrypt(cipher_tr.encrypt("ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"))[:29],
            "abcçdefgğhıijklmnoöprsştuüvyz",
        )
        cipher_en = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        self.assertEqual(
            cipher_en.decrypt(cipher_en.encrypt("ABCDEFGHIJKLMNOPQRSTUVWXYZ")),
            "abcdefghijklmnopqrstuvwxyz",
        )

    def test_turkish_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ[\\]^_`"
            "abcçdefgğhıijklmnoöprsştuüvyz{|}~"
        )
        cipher = PohligHellmanCipher(p_value=100103, e_value=13, lang="tr")
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text))[: len(text)], text)

    def test_english_encryption_decryption_ascii(self):
        text = (
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~"
        )
        cipher = PohligHellmanCipher(p_value=9497, e_value=13, lang="en")
        self.assertEqual(cipher.decrypt_ascii(cipher.encrypt_ascii(text))[: len(text)], text)

    def test_parameter_validation(self):
        with self.assertRaises(PrimeError):
            PohligHellmanCipher(p_value=100, e_value=13, lang="en").encrypt("ab")
        with self.assertRaises(PValueError):
            PohligHellmanCipher(p_value=23, e_value=5, lang="en").encrypt("ab")
        with self.assertRaises(NotCoprimeError):
            PohligHellmanCipher(p_value=2999, e_value=2, lang="en").encrypt("ab")
        with self.assertRaises(NotCoprimeError):
            PohligHellmanCipher(p_value=2999, e_value=2, lang="en").decrypt("0001")

    def test_invalid_ciphertext(self):
        cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang="en")
        with self.assertRaises(IncorrectCipher):
            cipher.decrypt("abcd")
        with self.assertRaises(IncorrectCipher):
            cipher.decrypt("123")
        with self.assertRaises(IncorrectCipher):
            cipher.decrypt("٢٢٢٢")
        with self.assertRaises(IncorrectCipher):
            cipher.decrypt("²²²²")
        with self.assertRaises(IncorrectCipher):
            cipher.decrypt("3000")  # block_int >= p_value

    def test_cipher_width_exceeds_plain_width_regression(self):
        # en: max block for block_length=2 is 2525; p=10007 has 5 digits (plain_width=4, cipher_width=5).
        cipher_en = PohligHellmanCipher(p_value=10007, e_value=13, lang="en")
        encrypted_en = cipher_en.encrypt("abcd")
        self.assertEqual(len(encrypted_en), 10)  # 2 blocks * 5 digits
        self.assertEqual(cipher_en.decrypt(encrypted_en), "abcd")
        self.assertEqual(cipher_en.decrypt(cipher_en.encrypt("aa")), "aa")
        # Plaintext value 9999 > 2525 or 5-digit value should raise IncorrectCipher.
        # Choose a ciphertext block that decrypts to a 5-digit number: pow(10000, 13, 10007).
        forged = str(pow(10000, 13, 10007)).zfill(5)
        with self.assertRaises(IncorrectCipher):
            cipher_en.decrypt(forged)

        # tr ASCII: block_length=2 (plain_width=6), p=1000003 has 7 digits (cipher_width=7).
        cipher_tr_ascii = PohligHellmanCipher(p_value=1000003, e_value=13, lang="tr")
        text = "ÇĞİÖŞÜ test!"
        encrypted_tr = cipher_tr_ascii.encrypt_ascii(text)
        self.assertEqual(len(encrypted_tr) % 7, 0)
        self.assertEqual(cipher_tr_ascii.decrypt_ascii(encrypted_tr), text)

    def test_invalid_e_value_raises(self):
        for bad_e in (-13, 0, True, False):
            with self.assertRaises(ValueError):
                PohligHellmanCipher(p_value=2999, e_value=bad_e, lang="en").encrypt("aa")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                PohligHellmanCipher(p_value=2999, e_value=bad_e, lang="en").decrypt("0000")  # type: ignore[arg-type]

    def test_invalid_characters_and_language(self):
        with self.assertRaises(InvalidCharError):
            PohligHellmanCipher(p_value=2999, e_value=13, lang="en").encrypt("!")
        with self.assertRaises(InvalidLanguage):
            PohligHellmanCipher(p_value=2999, e_value=13, lang="fr").encrypt("Hello")

    def test_empty_strings(self):
        for lang, p in (("en", 2999), ("tr", 2999)):
            cipher = PohligHellmanCipher(p_value=p, e_value=13, lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")
        self.assertEqual(
            PohligHellmanCipher(9497, 13, "en").decrypt_ascii(
                PohligHellmanCipher(9497, 13, "en").encrypt_ascii("")
            ),
            "",
        )
        self.assertEqual(
            PohligHellmanCipher(100103, 13, "tr").decrypt_ascii(
                PohligHellmanCipher(100103, 13, "tr").encrypt_ascii("")
            ),
            "",
        )

    def test_stability_long_string(self):
        text = "abc" * 1000
        for lang in ("en", "tr"):
            cipher = PohligHellmanCipher(p_value=2999, e_value=13, lang=lang)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)
        self.assertEqual(
            PohligHellmanCipher(9497, 13, "en").decrypt_ascii(
                PohligHellmanCipher(9497, 13, "en").encrypt_ascii(text)
            ),
            text,
        )
        self.assertEqual(
            PohligHellmanCipher(100103, 13, "tr").decrypt_ascii(
                PohligHellmanCipher(100103, 13, "tr").encrypt_ascii(text)
            ),
            text,
        )


if __name__ == "__main__":
    unittest.main()
