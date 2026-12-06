"""
modes.py — Padding και λειτουργίες (modes) για μηνύματα οποιουδήποτε μήκους.

Ο Blowfish κρυπτογραφεί μόνο τμήματα των 8 byte. Για κανονικά μηνύματα:
  * PKCS#7 padding: συμπληρώνουμε n byte με τιμή n (1 <= n <= 8), ώστε το
    μήκος να γίνει πολλαπλάσιο του 8. Αν είναι ήδη πολλαπλάσιο, προστίθεται
    ολόκληρο τμήμα 08 08 ... 08, για να αφαιρείται πάντα χωρίς αμφισημία.
  * ECB (Electronic Codebook): κάθε τμήμα κρυπτογραφείται ανεξάρτητα.
    Ίδια τμήματα plaintext -> ίδια τμήματα ciphertext (διαρρέει μοτίβα).
  * CBC (Cipher Block Chaining): C_i = E(P_i XOR C_{i-1}), με C_0 = IV τυχαίο.
    Ίδια τμήματα plaintext δίνουν διαφορετικό ciphertext.
"""

import os

from blowfish import BLOCK_SIZE


def pkcs7_pad(data, block_size=BLOCK_SIZE):
    """Προσθέτει PKCS#7 padding."""
    n = block_size - len(data) % block_size
    return bytes(data) + bytes([n]) * n


def pkcs7_unpad(data, block_size=BLOCK_SIZE):
    """Αφαιρεί PKCS#7 padding, με έλεγχο εγκυρότητας."""
    if not data or len(data) % block_size:
        raise ValueError("Μη έγκυρο μήκος δεδομένων")
    n = data[-1]
    if not 1 <= n <= block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("Μη έγκυρο padding")
    return bytes(data[:-n])


def _blocks(data, block_size=BLOCK_SIZE):
    if len(data) % block_size:
        raise ValueError("Το μήκος πρέπει να είναι πολλαπλάσιο του {}".format(block_size))
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def ecb_encrypt(cipher, plaintext, pad=True):
    """Κρυπτογράφηση σε ECB. Με pad=False το μήκος πρέπει να είναι ήδη πολλαπλάσιο του 8."""
    data = pkcs7_pad(plaintext) if pad else plaintext
    return b"".join(cipher.encrypt_block(b) for b in _blocks(data))


def ecb_decrypt(cipher, ciphertext, unpad=True):
    """Αποκρυπτογράφηση σε ECB."""
    data = b"".join(cipher.decrypt_block(b) for b in _blocks(ciphertext))
    return pkcs7_unpad(data) if unpad else data


def cbc_encrypt(cipher, plaintext, iv=None, pad=True):
    """Κρυπτογράφηση σε CBC. Αν δεν δοθεί IV, παράγεται τυχαίο (os.urandom).
    Επιστρέφει (iv, ciphertext)· το IV δεν είναι μυστικό, στέλνεται μαζί."""
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("Το IV πρέπει να έχει μήκος 8 byte")
    data = pkcs7_pad(plaintext) if pad else plaintext
    prev = iv
    out = []
    for block in _blocks(data):
        prev = cipher.encrypt_block(_xor(block, prev))
        out.append(prev)
    return iv, b"".join(out)


def cbc_decrypt(cipher, iv, ciphertext, unpad=True):
    """Αποκρυπτογράφηση σε CBC: P_i = D(C_i) XOR C_{i-1}."""
    prev = iv
    out = []
    for block in _blocks(ciphertext):
        out.append(_xor(cipher.decrypt_block(block), prev))
        prev = block
    data = b"".join(out)
    return pkcs7_unpad(data) if unpad else data
