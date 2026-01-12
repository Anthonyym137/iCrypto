import time
from icryptolib.alphabets import tur_alp, tur_alp_r, eng_alp, eng_alp_r
from icryptolib.encodings import eng_ascii_code, eng_ascii_char, tr_extended_ascii_code, tr_extended_ascii_char
from icryptolib.errors import InvalidCharError, InvalidLanguage, IncorrectCipher, InvalidKeyCharError

class VigenereCipher:
    def __init__(self, key: str, lang: str = "en"):
        """
        Starts the class and assigns the necessary parameters.
                
        Args:
            key (str): Keyword used in encryption and decryption
            lang (str): The alphabet to be used (“en” or “tr”).
                        Default "en".
        """
        self.key = key
        self.lang = lang

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text according to the specified keyword and language.
        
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
        key_letter_num = []
        plaintext_num = []
        enc_text = []
        a = 0
        b = 0
        for i in self.key:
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
                    raise InvalidKeyCharError(i)
                key_num = alpha[i]
                key_letter_num.append(key_num)

            else:
                continue
    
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
        
        while a <= len(plaintext):
            for i in plaintext_num[a:len(self.key)+a]:
                numerical_result = (i + key_letter_num[b]) % alpha_num
                letter_result = alpha_r[numerical_result]
                enc_text.append(letter_result)
                b += 1
                    
            b = 0
            a += len(self.key)
            
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
            

    
    
    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text according to the specified keyword and language.
        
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
        key_letter_num = []
        ciphertext_letter = []
        dec_text = []
        a = 0
        b = 0
        for i in self.key:
            if i != " ":
                if i == i.upper():
                    i = i.lower()
                if i not in alpha.keys():
                    raise InvalidKeyCharError(i)
                key_letter_num.append(alpha[i])

            else:
                continue
    
    
        for i in ciphertext:
            if i not in alpha.keys():
                raise IncorrectCipher(i)
            ciphertext_letter.append(alpha[i])
        

        while a < len(ciphertext):
            for i in ciphertext_letter[a:len(self.key)+a]:
                numerical_result = (i - key_letter_num[b]) % alpha_num
                letter_result = alpha_r[numerical_result]
                dec_text.append(letter_result)
                b += 1
                    
            b = 0
            a += len(self.key)
            
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)
    

    
    def encrypt_ascii(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text in ASCII according to the specified keyword and language.
        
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
        key_letter_num = []
        plaintext_num = []
        enc_text = []
        a = 0
        b = 0
        for i in self.key:
            if i not in alpha_ascii.keys():
                raise InvalidKeyCharError(i)
            key_letter_num.append(alpha_ascii[i])
                
        for i in plaintext:
            if i not in alpha_ascii.keys():
                raise InvalidCharError(i)
            plaintext_num.append(alpha_ascii[i])
    
        while a <= len(plaintext):
            for i in plaintext_num[a:len(self.key)+a]:
                numerical_result = (i + key_letter_num[b]) % alpha_ascii_num
                letter_result = alpha_ascii_r[numerical_result]
                enc_text.append(letter_result)
                b += 1
                
            b = 0
            a += len(self.key)
        
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
    
    
    
    def decrypt_ascii(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text in ASCII according to the specified keyword and language.
        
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
        key_letter_num = []
        ciphertext_num = []
        dec_text = []
        a = 0
        b = 0
        for i in self.key:
            if i not in alpha_ascii.keys():
                raise InvalidKeyCharError(i)
            key_letter_num.append(alpha_ascii[i])
    
    
        for i in ciphertext:
            if i not in alpha_ascii.keys():
                raise IncorrectCipher(i)
            ciphertext_num.append(alpha_ascii[i])
    

        while a < len(ciphertext):
            for i in ciphertext_num[a:len(self.key)+a]:
                numerical_result = (i - key_letter_num[b]) % alpha_ascii_num
                letter_result = alpha_ascii_r[numerical_result]
                dec_text.append(letter_result)
                b += 1
            
            b = 0
            a += len(self.key)
        
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)

