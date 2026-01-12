import random
from math import gcd
from sympy import Matrix

def generate_matrix_for_encryption(mod, shape):
    while True:
        values = [[random.randint(0, mod-1) for i in range(shape)] for i in range(shape)]
        matrix = Matrix(values)
        if matrix.det() !=0 and gcd(matrix.det(), mod) ==1:
            return matrix
