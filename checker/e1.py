#!/usr/bin/python
# -*- coding: utf-8 -*-
"""
e1.py

"""
import logging

from constants import log, SRES_LEN, ACO_LEN
from h import H

log.setLevel(logging.DEBUG)


def e1(K, RAND, BTADD_S):
    """Generate SRES and ACO, EQ 12, pag 1675.

    BTADD_S slave address (leftmost byte is MSB)

    h = Hash (K , RAND, address, 6 )

    SRES = h[:4], 4 Bytes

    ACO  = h[4:], 12 Bytes


    """
    # Concatenate RAND and BTADD_S to form the input for the hash
    # BTADD_S is the address (6 bytes)
    address = BTADD_S
    
    # Compute the hash: H(K, RAND, address, 6)
    h = H(K, RAND, address, 6)
    
    # SRES is the first 4 bytes of the hash
    SRES = h[:4]
    
    # ACO is the remaining 12 bytes of the hash
    ACO = h[4:]
    
    return SRES, ACO
