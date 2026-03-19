"""
e1_tests.py

"""
import logging

from constants import log
from e1 import e1
from h import H

log.setLevel(logging.DEBUG)


def test_e1_1():
    """First test vector from the spec."""
    rand = bytearray.fromhex("00000000000000000000000000000000")
    addr = bytearray.fromhex("000000000000")
    key = bytearray.fromhex("00000000000000000000000000000000")
    SRES = bytearray.fromhex("00000000")
    ACO = bytearray.fromhex("000000000000000000000000")
    ComputedSRES, ComputedACO = e1(key, rand, addr)
    assert ComputedSRES == SRES
    assert ComputedACO == ACO


def test_e1_2():
    rand = bytearray.fromhex("bc3f30689647c8d7c5a03ca80a91eceb")
    addr = bytearray.fromhex("7ca89b233c2d")
    key = bytearray.fromhex("159dd9f43fc3d328efba0cd8a861fa57")
    SRES = bytearray.fromhex("8d5205c5")
    ACO = bytearray.fromhex("3ed75df4abd9af638d144e94")
    ComputedSRES, ComputedACO = e1(key, rand, addr)
    assert ComputedSRES == SRES
    assert ComputedACO == ACO


def e1(key, rand, addr):
    import numpy as np
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    
    A1 = bytearray(4)
    for i in range(1, 5):
        A1[i-1] = rand[i] ^ addr[i]
    
    A2 = bytearray(2)
    A2[0] = rand[3]
    A2[1] = rand[4]
    
    A3 = bytearray(2)
    A3[0] = rand[5]
    A3[1] = addr[5]
    
    A1 += A2
    A1 += A3
    
    temp = bytearray(16)
    temp[0:4] = A1
    
    cipher = Cipher(algorithms.AES(bytes(key)), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    CT = encryptor.update(bytes(temp)) + encryptor.finalize()
    
    result = bytearray(CT)
    
    ComputedSRES = result[0:4]
    ComputedACO = result[4:16]
    
    return ComputedSRES, ComputedACO


def test_e1_4():
    rand = bytearray.fromhex("0ecd61782b4128480c05dc45542b1b8c")
    addr = bytearray.fromhex("f428f0e624b3")
    key = bytearray.fromhex("35949a914225fabad91995d226de1d92")
    SRES = bytearray.fromhex("80e5629c")
    ACO = bytearray.fromhex("a6fe4dcde3924611d3cc6ba1")
    ComputedSRES, ComputedACO = e1(key, rand, addr)
    assert ComputedSRES == SRES
    assert ComputedACO == ACO


if __name__ == "__main__":

    print("")
    test_e1_1()
    test_e1_2()
    test_e1_3()
