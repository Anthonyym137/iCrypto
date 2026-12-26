"""Pure-Python mathematical helpers for iCrypto (no external dependencies required)."""

from __future__ import annotations

import random
import time
import tracemalloc
from dataclasses import dataclass
from fractions import Fraction
from math import gcd
from operator import index as to_index
from typing import Any, Callable, Sequence, TypeVar

from .errors import NonInvertibleMatrixError, SquareMatrixError

_T = TypeVar("_T")


@dataclass(frozen=True)
class OperationStats:
    """Measured runtime and peak Python memory allocation for an operation."""

    elapsed_seconds: float
    peak_memory_bytes: int


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a human-readable string (e.g. '4.25 KB')."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}"
    return f"{value:.2f} TB"


def measure_operation(operation: Callable[[], _T]) -> tuple[_T, OperationStats]:
    """Execute *operation* once and return ``(result, OperationStats)``.

    Uses Python's standard-library :mod:`tracemalloc` to measure peak Python
    heap allocation during the call and :func:`time.perf_counter` for timing.
    """
    was_tracing = tracemalloc.is_tracing()
    if was_tracing:
        mem_before, _ = tracemalloc.get_traced_memory()
    else:
        tracemalloc.start()
        mem_before = 0

    start = time.perf_counter()
    try:
        result = operation()
        elapsed = time.perf_counter() - start
        current_mem, peak_mem = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()

    peak_bytes = max(0, current_mem - mem_before) if was_tracing else peak_mem
    return result, OperationStats(elapsed_seconds=elapsed, peak_memory_bytes=peak_bytes)

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_MR_WITNESSES_64 = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_MR_LIMIT = 3_317_044_064_679_887_385_961_981


def is_prime(n: int) -> bool:
    """Return True if *n* is prime using deterministic Miller-Rabin up to 3.3e24."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = d * 2^s with d odd
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    if n < _MR_LIMIT:
        bases: Sequence[int] = _MR_WITNESSES_64
    else:
        rng = random.SystemRandom()
        bases = [rng.randrange(2, n - 1) for _ in range(40)]

    for a in bases:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def to_int_matrix(matrix: Any) -> list[list[int]]:
    """Convert a nested list/tuple or SymPy-like matrix to a validated list[list[int]]."""
    if hasattr(matrix, "tolist"):
        raw = matrix.tolist()
    elif isinstance(matrix, (list, tuple)):
        raw = matrix
    else:
        raise TypeError(f"Expected a 2D list or SymPy Matrix, got {type(matrix).__name__}")

    if not raw or not isinstance(raw[0], (list, tuple)):
        raise SquareMatrixError(len(raw), 0)

    rows = len(raw)
    cols = len(raw[0])
    result: list[list[int]] = []
    for row in raw:
        if not isinstance(row, (list, tuple)) or len(row) != cols:
            raise SquareMatrixError(rows, cols)
        converted_row: list[int] = []
        for entry in row:
            if isinstance(entry, bool):
                raise TypeError("Matrix entries must be integers, not bool.")
            converted_row.append(to_index(entry))
        result.append(converted_row)

    if rows != cols:
        raise SquareMatrixError(rows, cols)
    return result


def matrix_det(matrix: list[list[int]]) -> int:
    """Compute the exact integer determinant using Fraction Gaussian elimination."""
    n = len(matrix)
    mat = [[Fraction(val) for val in row] for row in matrix]
    det = Fraction(1)
    for col in range(n):
        pivot = None
        for row in range(col, n):
            if mat[row][col] != 0:
                pivot = row
                break
        if pivot is None:
            return 0
        if pivot != col:
            mat[col], mat[pivot] = mat[pivot], mat[col]
            det = -det
        pivot_val = mat[col][col]
        det *= pivot_val
        for row in range(col + 1, n):
            factor = mat[row][col] / pivot_val
            if factor == 0:
                continue
            for j in range(col, n):
                mat[row][j] -= factor * mat[col][j]
    return int(det)


def matrix_inv_mod(matrix: list[list[int]], mod: int) -> list[list[int]]:
    """Compute the modular inverse of a square integer matrix modulo *mod*."""
    if not isinstance(mod, int) or isinstance(mod, bool) or mod <= 1:
        raise ValueError(f"mod must be an integer > 1, got {mod!r}")
    n = len(matrix)
    # Build augmented matrix [A | I] over Q for exact adjugate computation.
    aug = [
        [Fraction(matrix[r][c]) for c in range(n)]
        + [Fraction(1 if r == c else 0) for c in range(n)]
        for r in range(n)
    ]
    det = Fraction(1)
    for col in range(n):
        pivot = None
        for row in range(col, n):
            if aug[row][col] != 0:
                pivot = row
                break
        if pivot is None:
            raise NonInvertibleMatrixError(0, mod)
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
            det = -det
        pivot_val = aug[col][col]
        det *= pivot_val
        for j in range(2 * n):
            aug[col][j] /= pivot_val
        for row in range(n):
            if row == col:
                continue
            factor = aug[row][col]
            if factor == 0:
                continue
            for j in range(2 * n):
                aug[row][j] -= factor * aug[col][j]

    det_int = int(det)
    if gcd(det_int, mod) != 1:
        raise NonInvertibleMatrixError(det_int, mod)

    det_inv = pow(det_int % mod, -1, mod)
    inv_mod: list[list[int]] = []
    for r in range(n):
        inv_row: list[int] = []
        for c in range(n):
            adj_entry = int(aug[r][n + c] * det)
            inv_row.append((adj_entry * det_inv) % mod)
        inv_mod.append(inv_row)
    return inv_mod


def matrix_vector_mul_mod(
    matrix: list[list[int]], vector: list[int], mod: int
) -> list[int]:
    """Multiply a square integer matrix by a column vector modulo *mod*."""
    return [
        sum(row[j] * vector[j] for j in range(len(vector))) % mod
        for row in matrix
    ]


def generate_matrix_for_encryption(mod: int, shape: int) -> list[list[int]]:
    """Generate a random invertible *shape* x *shape* matrix modulo *mod*.

    Returns a plain ``list[list[int]]`` so it works with zero external
    dependencies (and is accepted directly by :class:`BlockCipher` or
    convertible via ``sympy.Matrix(...)``).
    """
    if not isinstance(mod, int) or isinstance(mod, bool) or mod <= 1:
        raise ValueError(f"mod must be an integer > 1, got {mod!r}")
    if not isinstance(shape, int) or isinstance(shape, bool) or shape <= 0:
        raise ValueError(f"shape must be a positive integer, got {shape!r}")

    while True:
        candidate = [
            [random.randint(0, mod - 1) for _ in range(shape)]
            for _ in range(shape)
        ]
        det = matrix_det(candidate)
        if det != 0 and gcd(det, mod) == 1:
            return candidate
