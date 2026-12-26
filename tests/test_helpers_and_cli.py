import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from math import gcd

from icryptolib.helpers import (
    OperationStats,
    format_bytes,
    generate_matrix_for_encryption,
    is_prime,
    matrix_det,
    matrix_inv_mod,
    matrix_vector_mul_mod,
    measure_operation,
    to_int_matrix,
)
from main import main


class TestHelpers(unittest.TestCase):
    def test_is_prime(self):
        for p in (2, 3, 5, 29, 2999, 9497, 100103, 2_147_483_647):
            self.assertTrue(is_prime(p), f"{p} should be prime")
        for n in (-7, 0, 1, 4, 9, 15, 561, 1105, 1729, 2999 * 2999):
            self.assertFalse(is_prime(n), f"{n} should not be prime")

    def test_generate_and_invert_matrix(self):
        for mod in (26, 29, 95, 101):
            mat = generate_matrix_for_encryption(mod, shape=3)
            self.assertEqual(gcd(matrix_det(mat), mod), 1)
            inv = matrix_inv_mod(mat, mod)
            vec = [1, 7, 13]
            roundtrip = matrix_vector_mul_mod(inv, matrix_vector_mul_mod(mat, vec, mod), mod)
            self.assertEqual(roundtrip, vec)

    def test_matrix_and_param_validation(self):
        class IndexLike:
            def __init__(self, value: int):
                self._value = value

            def __index__(self) -> int:
                return self._value

        # Accepts __index__ objects (like sympy.Integer)
        converted = to_int_matrix([[IndexLike(1), IndexLike(2)], [IndexLike(3), IndexLike(5)]])
        self.assertEqual(converted, [[1, 2], [3, 5]])

        with self.assertRaises(TypeError):
            to_int_matrix([[1.5, 2], [3, 4]])
        with self.assertRaises(TypeError):
            to_int_matrix([[True, False], [False, True]])

        for bad_mod in (True, False, 0, 1, -5):
            with self.assertRaises(ValueError):
                generate_matrix_for_encryption(bad_mod, shape=2)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                matrix_inv_mod([[1, 2], [3, 5]], bad_mod)  # type: ignore[arg-type]

        for bad_shape in (True, False, 0, -2):
            with self.assertRaises(ValueError):
                generate_matrix_for_encryption(26, shape=bad_shape)  # type: ignore[arg-type]

    def test_format_bytes_and_measure_operation(self):
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024 * 1024), "1.00 MB")

        result, stats = measure_operation(lambda: "x" * 10000)
        self.assertEqual(len(result), 10000)
        self.assertIsInstance(stats, OperationStats)
        self.assertGreaterEqual(stats.elapsed_seconds, 0.0)
        self.assertGreater(stats.peak_memory_bytes, 0)


class TestCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue().strip(), stderr.getvalue().strip()

    def test_caesar_roundtrip(self):
        code, enc, err = self._run_cli(["caesar", "-m", "enc", "-t", "hello"])
        self.assertEqual((code, enc), (0, "khoor"))
        self.assertIn("Elapsed time:", err)
        self.assertIn("Peak memory:", err)
        code, dec, err = self._run_cli(["caesar", "-m", "dec", "-t", enc])
        self.assertEqual((code, dec), (0, "hello"))
        self.assertIn("Elapsed time:", err)
        self.assertIn("Peak memory:", err)

    def test_cli_no_stats_flag(self):
        code, enc, err = self._run_cli(["caesar", "--no-stats", "-m", "enc", "-t", "hello"])
        self.assertEqual((code, enc, err), (0, "khoor", ""))

    def test_shift_and_affine_roundtrip(self):
        code, enc, _ = self._run_cli(["shift", "-s", "5", "-m", "enc", "-t", "abc"])
        self.assertEqual(code, 0)
        code, dec, _ = self._run_cli(["shift", "-s", "5", "-m", "dec", "-t", enc])
        self.assertEqual((code, dec), (0, "abc"))

        code, enc, _ = self._run_cli(["affine", "-a", "7", "-b", "9", "-m", "enc", "-t", "hello"])
        self.assertEqual(code, 0)
        code, dec, _ = self._run_cli(["affine", "-a", "7", "-b", "9", "-m", "dec", "-t", enc])
        self.assertEqual((code, dec), (0, "hello"))

    def test_vigenere_and_pohlig_roundtrip(self):
        code, enc, _ = self._run_cli(
            ["vigenere", "-l", "tr", "-k", "ANAHTAR", "-m", "enc", "-t", "MERHABA"]
        )
        self.assertEqual(code, 0)
        code, dec, _ = self._run_cli(
            ["vigenere", "-l", "tr", "-k", "ANAHTAR", "-m", "dec", "-t", enc]
        )
        self.assertEqual((code, dec), (0, "merhaba"))

        code, enc, _ = self._run_cli(
            ["pohlighellman", "-p", "2999", "-e", "13", "-m", "enc", "-t", "hello"]
        )
        self.assertEqual(code, 0)
        code, dec, _ = self._run_cli(
            ["pohlighellman", "-p", "2999", "-e", "13", "-m", "dec", "-t", enc]
        )
        self.assertEqual((code, dec[:5]), (0, "hello"))

    def test_block_cli_roundtrip(self):
        mat = "[[1,2],[3,5]]"
        code, enc, _ = self._run_cli(["block", "--matrix", mat, "-m", "enc", "-t", "test"])
        self.assertEqual(code, 0)
        code, dec, _ = self._run_cli(["block", "--matrix", mat, "-m", "dec", "-t", enc])
        self.assertEqual((code, dec), (0, "test"))

    def test_cli_error_exit_code(self):
        code, _, err = self._run_cli(["affine", "-a", "2", "-b", "5", "-m", "enc", "-t", "abc"])
        self.assertEqual(code, 1)
        self.assertIn("not coprime", err)

    def test_cli_rejects_bool_matrix(self):
        code, _, err = self._run_cli(
            ["block", "--matrix", "[[True,False],[False,True]]", "-m", "enc", "-t", "ab"]
        )
        self.assertEqual(code, 1)
        self.assertIn("2D list of integers", err)


if __name__ == "__main__":
    unittest.main()
