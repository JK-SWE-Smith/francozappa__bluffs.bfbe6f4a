#!/usr/bin/python
# -*- coding: utf-8 -*-
"""
kdf.py

"""
import logging

from e1 import e1
from es import Kc_to_Kc_prime
from e3 import e3

from constants import log

log.setLevel(logging.INFO)


def kdf(LK, AU_RAND, EN_RAND, BTADDR, ENTROPY):
    """Generate KcPrime

    LK link key, 16 Bytes

    AU_RAND, 16 Bytes

    EN_RAND, 16 Bytes

    BTADD address (leftmost byte is MSB)

    ENTROPY  = [1, ..., 16]


    """
    s = e1(LK, AU_RAND, BTADDR)
    Kc_prime = e3(s, EN_RAND, BTADDR)
    return Kc_to_Kc_prime(Kc_prime, ENTROPY)
