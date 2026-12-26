"""Command-line interface for iCrypto."""

from __future__ import annotations

import argparse
import ast
import sys
from typing import Sequence

from icryptolib import (
    AffineCipher,
    BlockCipher,
    CaesarCipher,
    PohligHellmanCipher,
    ShiftCipher,
    VigenereCipher,
)
from icryptolib.alphabets import eng_alp_r, tur_alp_r
from icryptolib.encodings import eng_ascii_code, tr_extended_ascii_code
from icryptolib.errors import CryptoError
from icryptolib.helpers import (
    format_bytes,
    generate_matrix_for_encryption,
    measure_operation,
)


def _alphabet_mod(lang: str, ascii_mode: bool) -> int:
    if ascii_mode:
        return len(tr_extended_ascii_code) if lang == "tr" else len(eng_ascii_code)
    return len(tur_alp_r) if lang == "tr" else len(eng_alp_r)


def _parse_matrix(raw: str) -> list[list[int]]:
    parsed = ast.literal_eval(raw)
    if (
        not isinstance(parsed, list)
        or not parsed
        or not all(
            isinstance(row, list)
            and all(isinstance(x, int) and not isinstance(x, bool) for x in row)
            for row in parsed
        )
    ):
        raise ValueError("Matrix must be a non-empty 2D list of integers, e.g. '[[1,2],[3,5]]'.")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-l", "--lang", choices=["en", "tr"], default="en", help="Alphabet language (default: en)"
    )
    common.add_argument(
        "-m", "--mode", choices=["enc", "dec"], required=True, help="Operation mode: enc or dec"
    )
    common.add_argument(
        "-t", "--text", required=True, help="Plaintext or ciphertext to process"
    )
    common.add_argument(
        "--ascii",
        action="store_true",
        help="Use printable ASCII (or Turkish extended ASCII) character table",
    )
    common.add_argument(
        "--show-time",
        action="store_true",
        help="Kept for backwards compatibility (time and memory stats are shown by default)",
    )
    common.add_argument(
        "--no-stats",
        action="store_true",
        help="Hide elapsed time and peak memory usage summary",
    )

    parser = argparse.ArgumentParser(
        prog="icrypto",
        description="Educational Python CLI tool for classical and matrix-based ciphers.",
    )
    subparsers = parser.add_subparsers(dest="algorithm", required=True)

    subparsers.add_parser("caesar", parents=[common], help="Caesar cipher (fixed shift of 3)")

    shift_parser = subparsers.add_parser("shift", parents=[common], help="Shift cipher")
    shift_parser.add_argument("-s", "--shift", type=int, default=3, help="Shift amount (default: 3)")

    affine_parser = subparsers.add_parser("affine", parents=[common], help="Affine cipher")
    affine_parser.add_argument("-a", "--avalue", type=int, default=3, help="Multiplier 'a' (default: 3)")
    affine_parser.add_argument("-b", "--bvalue", type=int, default=5, help="Offset 'b' (default: 5)")

    vigenere_parser = subparsers.add_parser("vigenere", parents=[common], help="Vigenere cipher")
    vigenere_parser.add_argument("-k", "--key", required=True, help="Keyword for encryption/decryption")

    block_parser = subparsers.add_parser("block", parents=[common], help="Matrix block cipher (Hill)")
    matrix_group = block_parser.add_mutually_exclusive_group(required=True)
    matrix_group.add_argument(
        "--matrix",
        type=str,
        help="Square integer key matrix as Python literal, e.g. '[[1,2],[3,5]]'",
    )
    matrix_group.add_argument(
        "--generate",
        type=int,
        metavar="SIZE",
        help="Generate a random invertible SIZExSIZE key matrix (enc mode only)",
    )

    ph_parser = subparsers.add_parser(
        "pohlighellman", parents=[common], help="Pohlig-Hellman cipher"
    )
    ph_parser.add_argument("-p", "--pvalue", type=int, required=True, help="Prime modulus p")
    ph_parser.add_argument("-e", "--evalue", type=int, required=True, help="Exponent e coprime to p-1")

    return parser


def _build_cipher(args: argparse.Namespace):
    if args.algorithm == "caesar":
        return CaesarCipher(lang=args.lang)
    if args.algorithm == "shift":
        return ShiftCipher(shift=args.shift, lang=args.lang)
    if args.algorithm == "affine":
        return AffineCipher(a_value=args.avalue, b_value=args.bvalue, lang=args.lang)
    if args.algorithm == "vigenere":
        return VigenereCipher(key=args.key, lang=args.lang)
    if args.algorithm == "block":
        if args.generate is not None:
            if args.mode == "dec":
                raise ValueError("--generate can only be used with --mode enc.")
            mod = _alphabet_mod(args.lang, args.ascii)
            matrix = generate_matrix_for_encryption(mod, args.generate)
            print(f"Generated key matrix: {matrix}", file=sys.stderr)
        else:
            matrix = _parse_matrix(args.matrix)
        return BlockCipher(key_matrix=matrix, lang=args.lang)
    if args.algorithm == "pohlighellman":
        return PohligHellmanCipher(p_value=args.pvalue, e_value=args.evalue, lang=args.lang)
    raise ValueError(f"Unsupported algorithm: {args.algorithm}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cipher = _build_cipher(args)
        if args.mode == "enc":
            method = cipher.encrypt_ascii if args.ascii else cipher.encrypt
        else:
            method = cipher.decrypt_ascii if args.ascii else cipher.decrypt

        result, stats = measure_operation(lambda: method(args.text))
        print(result)
        if not args.no_stats:
            print(
                f"Elapsed time: {stats.elapsed_seconds:.6f} s "
                f"({stats.elapsed_seconds * 1000:.3f} ms)",
                file=sys.stderr,
            )
            print(
                f"Peak memory: {format_bytes(stats.peak_memory_bytes)} "
                f"({stats.peak_memory_bytes} bytes)",
                file=sys.stderr,
            )
        return 0
    except (CryptoError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
