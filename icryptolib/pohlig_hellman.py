import time
import random
from math import gcd
from sympy import isprime
from icryptolib.errors import InvalidCharError, InvalidLanguage, IncorrectCipher, NotCoprimeError, PrimeError, PValueError
from icryptolib.mappings import eng_map, eng_map_r, tur_map, tur_map_r, eng_ascii_map, eng_ascii_map_r, tr_ascii_map, tr_ascii_map_r

class PohligHellmanCipher:
    def __init__(self, p_value: int, e_value: int, lang: str = "en"):
        """
        Starts the class and assigns the necessary parameters.
                
        Args:
            p_value (int): Numerical value required for encryption and decryption.
            e_value (int): Numerical value required for encryption and decryption.
            lang (str): The alphabet to be used (“en” or “tr”).
                        Default "en".
        """
        self.p_value = p_value
        self.e_value = e_value
        self.lang = lang

    def encrypt(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text according to the specified p and e numerical values and language.
        
        plaintext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the encrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(encrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha = eng_map_r
            alpha_num = '25'
        elif self.lang =="tr":
            alpha = tur_map_r
            alpha_num = '28'
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        plaintext_num = []
        enc_text = []
        if isprime(self.p_value) ==True:
            if gcd(self.e_value, self.p_value-1) !=1:
                raise NotCoprimeError(self.p_value-1, self.e_value)
        else:
            raise PrimeError(self.p_value)
            
        if self.p_value < int(alpha_num):
            raise PValueError(self.p_value, alpha_num)
    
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
    
        step = -1
        tim = 0
        while self.p_value > tim:
            tim = int(str(tim) + alpha_num)
            step += 1
    
        block_length = step
    
        if len(plaintext_num) % block_length !=0:
            for i in range(len(plaintext_num) % block_length):
                plaintext_num.append(random.choice(list(alpha.values())))
            
        step = 0
        for i in range(int(len(plaintext_num)) // block_length):
            block = plaintext_num[step:block_length+step]
            block_str = ""
            for i in block:
                block_str += i
            block_int = int(block_str)
            c = (block_int**self.e_value) % self.p_value
            if len(str(c)) < 2*block_length:
                ekleme = 0
                while ekleme < (2*block_length - len(str(c))):
                    c = str(c)
                    c = "0" + c
                        
            enc_text.append(str(c))
            step += block_length
                
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
                
    
    
    
    def decrypt(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text according to the specified p and e numerical values and language.
        
        ciphertext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the decrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(decrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha_r = eng_map
            alpha_num = '25'
        elif self.lang =="tr":
            alpha_r = tur_map
            alpha_num = '28'
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        ciphertext_num = []
        dec_text = []  
        if isprime(self.p_value) == True:
            for i in range(1, self.p_value-1):
                d_s = self.e_value*i % (self.p_value-1)
                if d_s ==1:
                    d = i
                else:
                    pass
        else:
            raise PrimeError(self.p_value)
        
        if self.p_value < int(alpha_num):
            raise PValueError(self.p_value, alpha_num)
  
        step = -1
        tim = 0
        while self.p_value > tim:
            tim = int(str(tim) + alpha_num)
            step += 1
    
        block_length = step        
        step = 0
        while step < len(ciphertext):
            block = ciphertext[step:step+block_length*2]
            ciphertext_num.append(block)
            step += block_length*2
                
        for i in ciphertext_num:
            P = (int(i)**d) % self.p_value
            if P !=0:
                P = str(P)
                if len(P) < 2*block_length:
                    ekleme = 0
                    while ekleme < (2*block_length - len(P)):
                        P = "0" + P
                                
                step = 0
                while step < len(P):
                    D = P[step:step+2]
                    if D not in alpha_r.keys():
                        raise IncorrectCipher(D)
                    D = alpha_r[D]
                    dec_text.append(D)
                    step += 2
                               
            else:
                D = "a"
                dec_text.append(D)
                    
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)
    
    
    
    def encrypt_ascii(self, plaintext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Encrypts the input text in ASCII according to the specified p and e numerical values and language.
        
        plaintext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the encrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(encrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha = eng_ascii_map
            alpha_num = '94'
            blockx = 2
        
        elif self.lang =="tr":
            alpha = tr_ascii_map
            alpha_num = "100"
            blockx = 3

        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        plaintext_num = []
        enc_text = []
        if isprime(self.p_value)==True:
            if gcd(self.e_value, self.p_value-1) !=1:
                raise NotCoprimeError(self.p_value-1, self.e_value)
        else:
            raise PrimeError(self.p_value)
        
        if self.p_value < int(alpha_num):
            raise PValueError(self.p_value, alpha_num)
        
        for i in plaintext:
            if i not in alpha.keys():
                raise InvalidCharError(i)
            plaintext_num.append(alpha[i])
    
        step = -1
        tim = 0    
        while self.p_value > tim:
            tim = int(str(tim) + alpha_num)
            step +=1
    
        block_length = step
        if len(plaintext_num) % block_length !=0:
            for i in range(len(plaintext_num) % block_length):
                plaintext_num.append(random.choice(list(alpha.values())))
        
        step = 0
        for i in range((len(plaintext_num) // block_length)):
            block = plaintext_num[step:block_length+step]
            block_str = ""
            for i in block:
                block_str += i
            block_int = int(block_str)
            c = (block_int**self.e_value) % self.p_value
            
            if len(str(c)) < block_length*blockx:
                add = 0
                while add < (block_length*blockx - len(str(c))):
                    c = str(c)
                    c = "0" + c
            
            enc_text.append(str(c))
            step += block_length
        
        if show_time:
            stop = time.perf_counter()
            return "".join(enc_text), f"time: {stop - start}"
            
        return "".join(enc_text)
    
    
    
    def decrypt_ascii(self, ciphertext: str, show_time: bool = False) -> str | tuple[str, float]:
        """
        Decrypts the input text in ASCII according to the specified p and e numerical values and language.
        
        ciphertext: str
        
        returns:
            str | tuple:
                * If `show_time` is **False**: Returns only the decrypted text (str).
                * If `show_time` is **True**: Returns a tuple in the form `(decrypted_text, elapsed_time)`.
        """
        if self.lang =="en":
            alpha_r = eng_ascii_map_r
            alpha_num = '94'
            blockx = 2

        elif self.lang =="tr":
            alpha_r = tr_ascii_map_r
            alpha_num = "100"
            blockx = 3
            
        else:
            raise InvalidLanguage(self.lang)
            
        start = time.perf_counter()
        ciphertext_num = []
        dec_text = []
        if isprime(self.p_value) == True:
            for i in range(1, self.p_value-1):
                d_s = self.e_value*i % (self.p_value-1)
                if d_s ==1:
                    d = i
                else:
                    pass
        else:
            raise PrimeError(self.p_value)
        
        if self.p_value < int(alpha_num):
            raise PValueError(self.p_value, alpha_num)
        
        step = -1
        tim = 0
        while self.p_value > tim:
            tim = int(str(tim) + alpha_num)
            step += 1
        
        block_length = step    
    
        step = 0
        while step < len(ciphertext):
            block = ciphertext[step:step+block_length*blockx]
            ciphertext_num.append(block)
            step += block_length*blockx
        
        for i in ciphertext_num:
            P = (int(i)**d) % self.p_value
            if P !=0:
                P = str(P)
                if len(P) < block_length*blockx:
                    add = 0
                    while add < (block_length*blockx - len(P)):
                        P = "0" + P
                            
                step = 0
                while step < len(P):
                    D = P[step:step+blockx]
                    if D not in alpha_r.keys():
                        raise IncorrectCipher(D)
                    D = alpha_r[D]
                    dec_text.append(D)
                    step += blockx
                        
            else:
                D = " "
                dec_text.append(D)
                
        if show_time:
            stop = time.perf_counter()
            return "".join(dec_text), f"time: {stop - start}"
            
        return "".join(dec_text)


