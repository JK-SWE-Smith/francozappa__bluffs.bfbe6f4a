#!/usr/bin/python
# -*- coding: utf-8 -*-
"""
es.py

"""
import logging

from BitVector import BitVector
from constants import log, Ar_KEY_LEN, G1, G2

log.setLevel(logging.DEBUG)


def Kc_to_Kc_prime(Kc, L, red=False):
    """Compute Kc_prime from Kc.
    Kc is the encryption key computed from e3

    L is the key byte size negotiated via LMP

    If red is True returns also Kc_mod_g1
    """
    # Convert Kc to integer for modular arithmetic
    if isinstance(Kc, BitVector):
        kc_int = int(Kc)
    else:
        kc_int = int.from_bytes(Kc, byteorder='big')
    
    # Compute Kc_mod_g1 if red is True
    if red:
        kc_mod_g1 = kc_int % G1
        kc_mod_g1_bv = BitVector(int_val=kc_mod_g1, size=Ar_KEY_LEN * 8)
    
    # Compute Kc_prime: Kc XOR G1 XOR G2 (repeated to match key length)
    # G1 and G2 are generator constants, we need to repeat them to match L bytes
    g1_repeated = G1
    g2_repeated = G2
    
    # Make sure G1 and G2 are the right size (repeat or truncate)
    while len(g1_repeated) < L:
        g1_repeated = g1_repeated + G1
    while len(g2_repeated) < L:
        g2_repeated = g2_repeated + G2
    
    g1_bytes = g1_repeated[:L]
    g2_bytes = g2_repeated[:L]
    
    # Get Kc as bytes
    if isinstance(Kc, BitVector):
        kc_bytes = Kc.to_bytes()
    else:
        kc_bytes = bytes(Kc)
    
    # Pad or truncate Kc to length L
    if len(kc_bytes) < L:
        kc_bytes = b'\x00' * (L - len(kc_bytes)) + kc_bytes
    elif len(kc_bytes) > L:
        kc_bytes = kc_bytes[-L:]
    
    # XOR Kc with G1 and G2
    kc_prime = bytes(a ^ b ^ c for a, b, c in zip(kc_bytes, g1_bytes, g2_bytes))
    
    if red:
        return kc_prime, kc_mod_g1_bv
    
    return kc_prime


def bytearray_to_hexstring(ba):
    """Bytearray to hexstring."""

    ba_hex_str = ""
    for b in ba:
        hex_digit = hex(b)[2:]  # 0x0 ... 0xff
        if len(hex_digit) == 1:
            hex_digit = "0" + hex_digit
        # log.debug('bytearray_to_hexstring: {}, {}'.format(b, hex_digit))
        ba_hex_str += hex_digit  # 0x0 ... 0xff
    # log.debug('bytearray_to_hexstring: {}'.format(ba_hex_str))
    return ba_hex_str


def hexstring_to_BitVector(hexstring):
    """Ugly workaround to create BitVector."""
    assert type(hexstring) == str

    bv = BitVector(hexstring=hexstring)

    return bv


def BitVector_to_bytearray(bv):
    """TODO: Implement this function"""
    # Get the integer value from the BitVector
    int_val = bv.int_val
    
    # Convert integer to bytes (128 bits = 16 bytes)
    # Using big-endian byte order to match the hex string representation
    byte_arr = bytearray(int_val.to_bytes(16, byteorder='big'))
    
    return byte_arr


if __name__ == "__main__":

    pass
