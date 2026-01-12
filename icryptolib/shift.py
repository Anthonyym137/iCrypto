import time
from icryptolib.alphabets import tur_alp, tur_alp_r, eng_alp, eng_alp_r
from icryptolib.encodings import eng_ascii_code, eng_ascii_char, tr_extended_ascii_code, tr_extended_ascii_char
from icryptolib.errors import InvalidCharError, InvalidLanguage, IncorrectCipher

class ShiftCipher:
    def __init__(self, shift: int = 3, lang: str = "en"):
        """
        Starts the class and assigns the necessary parameters.
                
        Args:
            shift (int): The amount of shifting.
            lang (str): The alphabet to be used (“en” or “tr”).
                        Default "en".
        """
        self.shift = shift        
        self.lang = lang

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text according to the specified language and shift amount.
        
        plaintext: str
        
        Returns:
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
        enc_text = []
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
                    
                c = (alpha[i] + self.shift) % alpha_num
                enc_text.append(alpha_r[c])

            else:
                continue
    
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
         

    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text according to the specified language and shift amount.
        
        ciphertext: str
        
        Returns:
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
        dec_text = []
        for i in ciphertext:
            if i not in alpha.keys():
                raise IncorrectCipher(i)
            d = (alpha[i] - self.shift) % alpha_num
            dec_text.append(alpha_r[d])
    
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)
        

    
    
    def encrypt_ascii(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text in ASCII according to the specified shift amount and language.
        
        plaintext: str
        
        Returns:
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
        enc_text = []
        for i in plaintext:
            if i not in alpha_ascii.keys():
                raise InvalidCharError(i)
            c = (alpha_ascii[i] + self.shift) % alpha_ascii_num
            enc_text.append(alpha_ascii_r[c])
    
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
    
    
    
    def decrypt_ascii(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text in ASCII according to the specified shift amount and language.
       
        ciphertext: str
       
        Returns:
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
        dec_text = []
        for i in ciphertext:
            if i not in alpha_ascii.keys():
                raise IncorrectCipher(i)
            d = (alpha_ascii[i] - self.shift) % alpha_ascii_num
            dec_text.append(alpha_ascii_r[d])
    
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)
    
    
    
