class CryptoError(Exception):
    pass


class InvalidCharError(CryptoError):
    def __init__(self, char):
        super().__init__(f"Invalid Plaintext Character: {char}")


class InvalidKeyCharError(CryptoError):
    def __init__(self, char):
        super().__init__(f"Invalid Key Character: {char}")


class InvalidLanguage(CryptoError):
    def __init__(self, language):
        super().__init__(f"Invalid Language: {language}")
        

class IncorrectCipher(CryptoError):
    def __init__(self, char):
        super().__init__(f"Incorrect Cipher Text: {char}")
        

class SquareMatrixError(CryptoError):
    def __init__(self, rows, cols):
        super().__init__(f"The key matrix must be a square matrix: ({rows} x {cols})")

    
class PrimeError(CryptoError):
    def __init__(self, num):
        super().__init__(f"{num} is not prime")
        

class NotCoprimeError(CryptoError):
    def __init__(self, num1, num2):
        super().__init__(f"{num1} and {num2} are not coprime")
        
class InvalidShiftError(CryptoError):
    def __init__(self, shift):
        super().__init__(f"{shift} is not shift value")




