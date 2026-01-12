import time
import random
from sympy import Matrix
from icryptolib.alphabets import tur_alp, tur_alp_r, eng_alp, eng_alp_r
from icryptolib.encodings import eng_ascii_code, eng_ascii_char, tr_extended_ascii_code, tr_extended_ascii_char
from icryptolib.errors import InvalidCharError, InvalidLanguage, IncorrectCipher, SquareMatrixError

class BlockCipher:
    def __init__(self, key_matrix: list, lang: str = "en"):
        """
        Starts the class and assigns the necessary parameters.
                
        Args:
            key_matrix (list): Square matrix to be used in encryption and decryption
            lang (str): The alphabet to be used (“en” or “tr”).
                        Default "en".
        """
        self.key_matrix = key_matrix
        self.lang = lang

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text according to the specified square matrix and language.
        
        plaintext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the encrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(encrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha = eng_alp_r
            alpha_r = eng_alp
            alpha_num = 26
        elif self.lang =="tr":
            alpha = tur_alp_r
            alpha_r = tur_alp
            alpha_num = 29
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        plaintext_num = []
        enc_text = []
        a = 0
        if self.key_matrix.shape[0] != self.key_matrix.shape[1]:
            raise SquareMatrixError(self.key_matrix.shape[0], self.key_matrix.shape[1])

        matrix_size = self.key_matrix.shape[0]
        for i in plaintext:
            if i !=" ":
                if i =="İ":
                    i = "i"
                if i == i.upper():
                    if i == "I":
                        if self.lang =="en":
                            i = "i"
                        else:
                            i = "ı"
                    i = i.lower()
                if i not in alpha.keys():
                    raise InvalidCharError(i)
                plaintext_num.append(alpha[i])

            else:
                continue
            
        if len(plaintext_num) % matrix_size != 0:
            step = 0
            while step < len(plaintext_num) % matrix_size:
                random_num = random.choice(range(0,alpha_num)) 
                plaintext_num.append(random_num)
                step += 1
                    
        while a < len(plaintext_num):
            block = plaintext_num[a:a+matrix_size]
            numerical_result = self.key_matrix * Matrix(block)
            numerical_result = numerical_result % alpha_num
            for i in numerical_result:
                enc_text.append(alpha_r[i])
            a += matrix_size
                
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
            
        

    
    
    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text according to the specified square matrix and language.
        
        ciphertext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the decrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(decrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha = eng_alp_r
            alpha_r = eng_alp
            alpha_num = 26
        elif self.lang =="tr":
            alpha = tur_alp_r
            alpha_r = tur_alp
            alpha_num = 29
        else:
            raise InvalidLanguage(self.lang)
        
        start = time.perf_counter()
        ciphertext_num = []
        dec_text = []
        a = 0
        if self.key_matrix.shape[0] != self.key_matrix.shape[1]:
            raise SquareMatrixError(self.key_matrix.shape[0], self.key_matrix.shape[1])

        matrix_size = self.key_matrix.shape[0]
        decrypt_matrix = self.key_matrix.inv_mod(alpha_num)
    
        for i in ciphertext:
            if i not in alpha.keys():
                raise IncorrectCipher(i)
            ciphertext_num.append(alpha[i])
    
        while a < len(ciphertext_num):
            block = ciphertext_num[a:a+matrix_size]
            block_matrix = Matrix(block)
            numerical_result_matrix = (decrypt_matrix * block_matrix) % alpha_num
            for i in numerical_result_matrix:
                dec_text.append(alpha_r[i])
            a += matrix_size
                
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
           
        return "".join(dec_text)
    
    
    
    def encrypt_ascii(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text in ASCII according to the specified square matrix and language.
        
        plaintext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the encrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(encrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha_ascii = eng_ascii_code
            alpha_ascii_r = eng_ascii_char
            alpha_ascii_num = 95
        elif self.lang =="tr":
            alpha_ascii = tr_extended_ascii_code
            alpha_ascii_r = tr_extended_ascii_char
            alpha_ascii_num = 101
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        plaintext_num = []
        enc_text = []
        a = 0
        if self.key_matrix.shape[0] != self.key_matrix.shape[1]:
            raise SquareMatrixError(self.key_matrix.shape[0], self.key_matrix.shape[1])

        matrix_size = self.key_matrix.shape[0]
    
        for i in plaintext:
            if i not in alpha_ascii.keys():
                raise InvalidCharError(i)
            plaintext_num.append(alpha_ascii[i])
    
        if len(plaintext_num) % matrix_size != 0:
            step = 0
            while step < len(plaintext_num) % matrix_size:
                random_num = random.choice(range(0,alpha_ascii_num)) 
                plaintext_num.append(random_num)
                step += 1

        while a < len(plaintext_num):
            block = plaintext_num[a:a+matrix_size]
            numerical_result = self.key_matrix * Matrix(block)
            numerical_result = numerical_result % alpha_ascii_num
            for i in numerical_result:
                enc_text.append(alpha_ascii_r[i])
            a += matrix_size
            
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
    
    
    
    def decrypt_ascii(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text in ASCII according to the specified square matrix and language.
        
        ciphertext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the decrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(decrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha_ascii = eng_ascii_code
            alpha_ascii_r = eng_ascii_char
            alpha_ascii_num = 95
        elif self.lang =="tr":
            alpha_ascii = tr_extended_ascii_code
            alpha_ascii_r = tr_extended_ascii_char
            alpha_ascii_num = 101
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        ciphertext_num = []
        dec_text = []
        if self.key_matrix.shape[0] != self.key_matrix.shape[1]:
            raise SquareMatrixError(self.key_matrix.shape[0], self.key_matrix.shape[1])
            
        matrix_size = self.key_matrix.shape[0]
        decrypt_matrix = self.key_matrix.inv_mod(alpha_ascii_num)
        for i in ciphertext:
            if i not in alpha_ascii.keys():
                raise IncorrectCipher(i)
            ciphertext_num.append(alpha_ascii[i])
    
        a = 0
        while a < len(ciphertext_num):
            block = ciphertext_num[a:a+matrix_size]
            block_matrix = Matrix(block)
            numerical_result_matrix = (decrypt_matrix * block_matrix) % alpha_ascii_num
            for i in numerical_result_matrix:
                dec_text.append(alpha_ascii_r[i])
            a += matrix_size
            
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)
    
    
    
