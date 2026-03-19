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


def test_e1_3():
    rand = bytearray.fromhex("0891caee063f5da1809577ff94ccdcfb")
    addr = bytearray.fromhex("c62f19f6ce98")
    key = bytearray.fromhex("45298d06e46bac21421ddfbed94c032b")
    SRES = bytearray.fromhex("00507e5f")
    ACO = bytearray.fromhex("2a5f19fbf60907e69f39ca9f")
    ComputedSRES, ComputedACO = e1(key, rand, addr)
    assert ComputedSRES == SRES
    assert ComputedACO == ACO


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
