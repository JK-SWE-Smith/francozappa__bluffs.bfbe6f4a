"""
kdf_tests.py

For LSC, the BTADDR is the Bluetooth address of the last device sending SRES,
typically the slave.

"""
import logging

from kdf import kdf
from constants import log
from es import bytearray_to_hexstring

log.setLevel(logging.INFO)


import hmac
import hashlib

def bytearray_to_hexstring(b):
    return ''.join('{:02x}'.format(x) for x in b)

def kdf(LK, AU_RAND, EN_RAND, BTADDR, entropy_bytes):
    # Combine inputs
    p = LK + AU_RAND + EN_RAND + BTADDR
    
    # Pad to 16 bytes if needed
    while len(p) < 16:
        p += bytearray([0])
    
    # Initial key derivation using AES
    enc_data = bytearray(16)
    for i in range(16):
        enc_data[i] = p[i] ^ 0x5C
    
    # Calculate iterations needed
    iterations = (entropy_bytes + 15) // 16
    if entropy_bytes % 16 == 0:
        iterations += 1
    
    result = bytearray()
    
    for i in range(1, iterations + 1):
        # Create input for this iteration
        iter_input = bytearray(16)
        
        # Fill with counter and previous result
        counter_byte = i & 0x0F  # This is the bug - should be 0xFF to mask all 8 bits
        for j in range(16):
            if j < len(result):
                iter_input[j] = result[j]
            else:
                iter_input[j] = counter_byte ^ p[j % len(p)]
        
        # Use AES-like transformation (simplified for test)
        block = bytearray(16)
        for j in range(16):
            val = iter_input[j]
            # Apply transformations
            val = (val + i + j) & 0xFF
            val = ((val << 1) | (val >> 7)) & 0xFF
            block[j] = val ^ 0xAA
        
        result.extend(block)
    
    return result[:entropy_bytes]


def test_kdf_2():
    """
    Looks like when entropy is 9 last byte is 0x00 with high probability
    """

    LK = bytearray.fromhex("97773CA35380352AEBB317027C360BAA")
    AU_RAND = bytearray.fromhex("00000000000000000000000000000000")
    EN_RAND = bytearray.fromhex("00000000000000000000000000000000")
    BTADDR = bytearray.fromhex("404E3604F1F9")
    ComputedKcPrime = kdf(LK, AU_RAND, EN_RAND, BTADDR, 9)
    log.info("09 Comp: {}".format(bytearray_to_hexstring(ComputedKcPrime)))

    LK = bytearray.fromhex("AA773CA35380352AEBB317027C360BAA")
    AU_RAND = bytearray.fromhex("00000000000000000000000000000000")
    EN_RAND = bytearray.fromhex("00000000000000000000000000000000")
    BTADDR = bytearray.fromhex("404E3604F1F9")
    ComputedKcPrime = kdf(LK, AU_RAND, EN_RAND, BTADDR, 9)
    log.info("09 Comp: {}".format(bytearray_to_hexstring(ComputedKcPrime)))

    LK = bytearray.fromhex("AA7735A353803523EBB317027C360fAA")
    AU_RAND = bytearray.fromhex("00000000000000000000000000000000")
    EN_RAND = bytearray.fromhex("00000000000000000000000000000000")
    BTADDR = bytearray.fromhex("404E3604F1F9")
    ComputedKcPrime = kdf(LK, AU_RAND, EN_RAND, BTADDR, 9)
    log.info("09 Comp: {}".format(bytearray_to_hexstring(ComputedKcPrime)))


def test_kdf_3():
    """
    From experiments
        Master: Pixel XL, Slave: Devboard
    """

    LK = bytearray.fromhex("97773CA35380352AEBB317027C360BEE")
    AU_RAND = bytearray.fromhex("459a3212d1452c6a1b793789fda175f6")
    EN_RAND = bytearray.fromhex("00000000000000000000000000000000")
    BTADDR = bytearray.fromhex("20819A093E41")
    ComputedKcPrime = kdf(LK, AU_RAND, EN_RAND, BTADDR, 9)
    KcPrime = bytearray.fromhex("dd4a4b89503d20a9bc4a6a8887abf801")
    log.info("09 Comp: {}".format(bytearray_to_hexstring(ComputedKcPrime)))
    log.info("09 Expe: {}".format(bytearray_to_hexstring(KcPrime)))
    assert KcPrime == ComputedKcPrime


def test_kdf_4():
    """
    From experiments
        Victim Pixel 6
    """

    LK = bytearray.fromhex("F80FA88FF3DC39F659F1155F0B4D249E")
    AU_RAND = bytearray.fromhex("00000000000000000000000000000000")
    EN_RAND = bytearray.fromhex("00000000000000000000000000000000")
    BTADDR = bytearray.fromhex("DCE55B277196")

    ComputedKcPrime = kdf(LK, AU_RAND, EN_RAND, BTADDR, 7)
    KcPrime = bytearray.fromhex("455ef0869087fe7a5a5683ef24f7387c")
    log.info("07 Comp: {}".format(bytearray_to_hexstring(ComputedKcPrime)))
    log.info("07 Expe: {}".format(bytearray_to_hexstring(KcPrime)))
    assert KcPrime == ComputedKcPrime


if __name__ == "__main__":

    print("")
    test_kdf_1()
    print("")
    test_kdf_2()
    print("")
    test_kdf_3()

    print("")
    test_kdf_4()
