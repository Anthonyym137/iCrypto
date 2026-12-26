"""Custom exception hierarchy for iCrypto."""


class CryptoError(Exception):
    """Base exception for all iCrypto errors."""


class InvalidCharError(CryptoError):
    """Raised when plaintext contains a character outside the active alphabet."""

    def __init__(self, char: str):
        super().__init__(f"Invalid Plaintext Character: {char}")


class InvalidKeyCharError(CryptoError):
    """Raised when a key contains a character outside the active alphabet."""

    def __init__(self, char: str):
        super().__init__(f"Invalid Key Character: {char}")


class EmptyKeyError(CryptoError):
    """Raised when a cipher key is empty after normalization."""

    def __init__(self):
        super().__init__("Key must contain at least one valid character.")


class InvalidLanguage(CryptoError):
    """Raised when an unsupported language code is requested."""

    def __init__(self, language: str):
        super().__init__(f"Invalid Language: {language}")


class IncorrectCipher(CryptoError):
    """Raised when ciphertext is malformed or contains invalid symbols."""

    def __init__(self, char: str):
        super().__init__(f"Incorrect Cipher Text: {char}")


class SquareMatrixError(CryptoError):
    """Raised when a key matrix is not square."""

    def __init__(self, rows: int, cols: int):
        super().__init__(f"The key matrix must be a square matrix: ({rows} x {cols})")


class NonInvertibleMatrixError(CryptoError):
    """Raised when a key matrix is not invertible under the requested modulus."""

    def __init__(self, det: int, mod: int):
        super().__init__(
            f"The key matrix is not invertible mod {mod} (determinant={det} is not coprime with {mod})."
        )


class PrimeError(CryptoError):
    """Raised when a value required to be prime is composite or < 2."""

    def __init__(self, num: int):
        super().__init__(f"{num} is not prime")


class PValueError(CryptoError):
    """Raised when prime modulus p is too small for the selected alphabet."""

    def __init__(self, p_value: int, min_value: int | str):
        super().__init__(f"p_value ({p_value}) must be greater than {min_value}")


class NotCoprimeError(CryptoError):
    """Raised when two integers that must be coprime share a factor > 1."""

    def __init__(self, num1: int, num2: int):
        super().__init__(f"{num1} and {num2} are not coprime")


class InvalidShiftError(CryptoError):
    """Raised when shift value is not an integer."""

    def __init__(self, shift: object):
        super().__init__(f"{shift!r} is not a valid shift value (expected int)")
