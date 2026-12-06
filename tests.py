"""
tests.py — Έλεγχος ορθότητας της υλοποίησης.

  1. Αρχικές σταθερές (ψηφία του π) και ανεξάρτητος έλεγχος με BBP digit extraction.
  2. Επίσημα test vectors του Eric Young (δημοσιευμένα στη σελίδα του Blowfish, schneier.com).
  3. Αποκρυπτογράφηση(κρυπτογράφηση(x)) == x για τυχαία κλειδιά και μηνύματα.
  4. PKCS#7 padding.
  5. Σύγκριση με την pycryptodome (αν είναι εγκατεστημένη) σε ECB και CBC.

Εκτέλεση:   python tests.py -v
"""

import os
import random
import unittest

from blowfish import Blowfish
from modes import (cbc_decrypt, cbc_encrypt, ecb_decrypt, ecb_encrypt,
                   pkcs7_pad, pkcs7_unpad)
from pi_digits import N_HEX, initial_p_array, initial_s_boxes, pi_hex_digit, pi_hex_fraction

try:
    from Crypto.Cipher import Blowfish as LibBlowfish
    HAVE_PYCRYPTODOME = True
except ImportError:
    HAVE_PYCRYPTODOME = False

# (κλειδί, plaintext, ciphertext) — από το αρχείο test vectors του Eric Young
ERIC_YOUNG_VECTORS = [
    ("0000000000000000", "0000000000000000", "4EF997456198DD78"),
    ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A"),
    ("3000000000000000", "1000000000000001", "7D856F9A613063F2"),
    ("1111111111111111", "1111111111111111", "2466DD878B963C9D"),
    ("0123456789ABCDEF", "1111111111111111", "61F9C3802281B096"),
    ("1111111111111111", "0123456789ABCDEF", "7D0CC630AFDA1EC7"),
    ("FEDCBA9876543210", "0123456789ABCDEF", "0ACEAB0FC6A0A28D"),
    ("7CA110454A1A6E57", "01A1D6D039776742", "59C68245EB05282B"),
    ("0131D9619DC1376E", "5CD54CA83DEF57DA", "B1B8CC0B250F09A0"),
]


class TestPiConstants(unittest.TestCase):
    def test_known_values(self):
        P, S = initial_p_array(), initial_s_boxes()
        self.assertEqual(len(P), 18)
        self.assertEqual([len(b) for b in S], [256] * 4)
        self.assertEqual(P[0], 0x243F6A88)
        self.assertEqual(P[1], 0x85A308D3)
        self.assertEqual(P[17], 0x8979FB1B)
        self.assertEqual(S[0][0], 0xD1310BA6)
        self.assertEqual(S[3][255], 0x3AC372E6)

    def test_digit_extraction_agrees(self):
        digits = pi_hex_fraction()
        self.assertEqual(len(digits), N_HEX)
        for pos in (1, 2, 8, 100, 1000, 4000, N_HEX):
            self.assertEqual(digits[pos - 1], pi_hex_digit(pos), "ψηφίο #{}".format(pos))


class TestOfficialVectors(unittest.TestCase):
    def test_vectors(self):
        for key, pt, ct in ERIC_YOUNG_VECTORS:
            with self.subTest(key=key, pt=pt):
                bf = Blowfish(bytes.fromhex(key))
                self.assertEqual(bf.encrypt_block(bytes.fromhex(pt)).hex().upper(), ct)
                self.assertEqual(bf.decrypt_block(bytes.fromhex(ct)).hex().upper(), pt)

    def test_key_schedule_count(self):
        self.assertEqual(Blowfish(b"\x00" * 8).key_schedule_encryptions, 521)


class TestRoundTrip(unittest.TestCase):
    def test_random_blocks_and_messages(self):
        rng = random.Random(2026)
        for _ in range(20):
            key = os.urandom(rng.randint(4, 56))
            bf = Blowfish(key)
            msg = os.urandom(rng.randint(0, 100))
            self.assertEqual(ecb_decrypt(bf, ecb_encrypt(bf, msg)), msg)
            iv, ct = cbc_encrypt(bf, msg)
            self.assertEqual(cbc_decrypt(bf, iv, ct), msg)

    def test_bad_key_length(self):
        for n in (0, 3, 57):
            with self.assertRaises(ValueError):
                Blowfish(b"k" * n)


class TestPadding(unittest.TestCase):
    def test_pad_lengths(self):
        for n in range(0, 20):
            padded = pkcs7_pad(b"a" * n)
            self.assertEqual(len(padded) % 8, 0)
            self.assertGreater(len(padded), n)
            self.assertEqual(pkcs7_unpad(padded), b"a" * n)

    def test_invalid_padding(self):
        for bad in (b"", b"abcdefg", b"abcdefg\x00", b"abcdef\x01\x02", b"abcdefg\x09"):
            with self.assertRaises(ValueError):
                pkcs7_unpad(bad)


@unittest.skipUnless(HAVE_PYCRYPTODOME, "η pycryptodome δεν είναι εγκατεστημένη")
class TestAgainstPycryptodome(unittest.TestCase):
    def test_ecb_random(self):
        rng = random.Random(1)
        for _ in range(30):
            key = os.urandom(rng.randint(4, 56))
            msg = os.urandom(8 * rng.randint(1, 16))
            ours = ecb_encrypt(Blowfish(key), msg, pad=False)
            lib = LibBlowfish.new(key, LibBlowfish.MODE_ECB).encrypt(msg)
            self.assertEqual(ours, lib)

    def test_cbc_random(self):
        rng = random.Random(2)
        for _ in range(30):
            key = os.urandom(rng.randint(4, 56))
            msg = os.urandom(rng.randint(0, 100))
            iv, ours = cbc_encrypt(Blowfish(key), msg)
            lib = LibBlowfish.new(key, LibBlowfish.MODE_CBC, iv=iv).encrypt(pkcs7_pad(msg))
            self.assertEqual(ours, lib)
            # και αντίστροφα: η βιβλιοθήκη κρυπτογραφεί, εμείς αποκρυπτογραφούμε
            self.assertEqual(cbc_decrypt(Blowfish(key), iv, lib), msg)


if __name__ == "__main__":
    if not HAVE_PYCRYPTODOME:
        print("Σημείωση: η pycryptodome δεν βρέθηκε· η σύγκριση με τη βιβλιοθήκη παραλείπεται.\n")
    unittest.main()
