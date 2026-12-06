"""
demo.py — Πρόγραμμα επίδειξης (από εδώ βγαίνουν τα screenshots του παραρτήματος).

Εκτέλεση όλων των ενοτήτων:      python demo.py
Εκτέλεση μίας ενότητας (1–6):    python demo.py 3
Με δικό μας κλειδί (κείμενο):    python demo.py --key "MyS3cretKey" 1 2
Με κλειδί σε hex:                python demo.py --key-hex 0123456789ABCDEF
"""

import argparse
import os
import random
import sys
import time

from blowfish import Blowfish
from modes import cbc_decrypt, cbc_encrypt, ecb_encrypt, pkcs7_pad

try:
    from Crypto.Cipher import Blowfish as LibBlowfish
except ImportError:
    LibBlowfish = None

if hasattr(sys.stdout, "reconfigure"):          # ελληνικά σωστά και στο Windows console
    sys.stdout.reconfigure(encoding="utf-8")

KEY = b"MSc-Kryptografia-2026"


def header(n, title):
    print()
    print("=" * 72)
    print(" {}. {}".format(n, title))
    print("=" * 72)


def hexblocks(data):
    """Ciphertext σε hex, χωρισμένο ανά τμήμα των 8 byte."""
    return " ".join(data[i:i + 8].hex().upper() for i in range(0, len(data), 8))


def bit_diff(a, b):
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def flip_bit(data, bit):
    b = bytearray(data)
    b[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(b)


# ----------------------------------------------------------------------
def demo_text():
    header(1, "Κρυπτογράφηση και αποκρυπτογράφηση κειμένου (CBC)")
    bf = Blowfish(KEY)
    message = "Καλημέρα! Αυτό είναι ένα μυστικό μήνυμα για την εργασία Κρυπτογραφίας."
    data = message.encode("utf-8")
    iv, ct = cbc_encrypt(bf, data)
    try:
        key_text = KEY.decode("utf-8")
    except UnicodeDecodeError:
        key_text = KEY.hex().upper()
    print("Κλειδί      :", key_text, "({} byte = {} bit)".format(len(KEY), 8 * len(KEY)))
    print("Plaintext   :", message)
    print("            ({} byte -> {} byte μετά το PKCS#7 padding)".format(len(data), len(pkcs7_pad(data))))
    print("IV          :", iv.hex().upper())
    print("Ciphertext  :", hexblocks(ct))
    back = cbc_decrypt(bf, iv, ct).decode("utf-8")
    print("Αποκρυπτογρ.:", back)
    print("Ίδιο με το αρχικό;", "ΝΑΙ ✔" if back == message else "ΟΧΙ ✘")


def demo_trace():
    header(2, "Ίχνος των 16 γύρων Feistel για ένα τμήμα")
    bf = Blowfish(KEY)
    block = b"BLOWFISH"
    print("Plaintext τμήμα: {!r} = {}\n".format(block, block.hex().upper()))
    print("Κρυπτογράφηση:")
    ct = bf.encrypt_block(block, trace=True)
    print("\nCiphertext τμήμα:", ct.hex().upper())
    print("\nΑποκρυπτογράφηση (ίδια δομή, P ανάποδα):")
    pt = bf.decrypt_block(ct, trace=True)
    print("\nΑποτέλεσμα: {!r}".format(pt))


def demo_avalanche():
    header(3, "Φαινόμενο χιονοστιβάδας (avalanche effect)")
    bf = Blowfish(KEY)
    pt = b"BLOWFISH"
    ct = bf.encrypt_block(pt)
    pt2 = flip_bit(pt, 63)
    ct2 = bf.encrypt_block(pt2)
    print("Αλλαγή 1 bit στο plaintext:")
    print("  P  = {}   ->  C  = {}".format(pt.hex().upper(), ct.hex().upper()))
    print("  P' = {}   ->  C' = {}".format(pt2.hex().upper(), ct2.hex().upper()))
    print("  Άλλαξαν {} από 64 bit του ciphertext\n".format(bit_diff(ct, ct2)))

    rng = random.Random(42)
    trials = 2000
    total = 0
    for _ in range(trials):
        p = os.urandom(8)
        total += bit_diff(bf.encrypt_block(p), bf.encrypt_block(flip_bit(p, rng.randrange(64))))
    print("Μέσος όρος σε {} τυχαία τμήματα (1 bit plaintext): {:.2f} / 64 bit = {:.1f}%".format(
        trials, total / trials, 100 * total / trials / 64))

    trials_k = 200
    total = 0
    for _ in range(trials_k):
        k = os.urandom(16)
        p = os.urandom(8)
        k2 = flip_bit(k, rng.randrange(128))
        total += bit_diff(Blowfish(k).encrypt_block(p), Blowfish(k2).encrypt_block(p))
    print("Μέσος όρος σε {} τυχαία κλειδιά (1 bit κλειδιού):  {:.2f} / 64 bit = {:.1f}%".format(
        trials_k, total / trials_k, 100 * total / trials_k / 64))
    print("Ιδανική τιμή: 32 / 64 bit = 50%")


def demo_ecb_vs_cbc():
    header(4, "ECB εναντίον CBC σε μήνυμα με επαναλαμβανόμενα τμήματα")
    bf = Blowfish(KEY)
    msg = b"ATTACK!!" * 4 + b"RETREAT!" + b"ATTACK!!" * 2
    print("Plaintext :", hexblocks(msg))
    print("           ", " ".join("{:<16}".format(msg[i:i + 8].decode()) for i in range(0, len(msg), 8)))
    ecb = ecb_encrypt(bf, msg, pad=False)
    _, cbc = cbc_encrypt(bf, msg, pad=False)
    print("\nECB       :", hexblocks(ecb))
    print("CBC       :", hexblocks(cbc))
    n = len(msg) // 8
    uniq = lambda d: len({d[i:i + 8] for i in range(0, len(d), 8)})
    print("\nΔιαφορετικά τμήματα: plaintext {}/{}, ECB {}/{}, CBC {}/{}".format(
        uniq(msg), n, uniq(ecb), n, uniq(cbc), n))
    print("Στο ECB φαίνεται η δομή του μηνύματος· στο CBC όχι.")


def demo_key_schedule_cost():
    header(5, "Κόστος του key schedule (σύνδεση με το bcrypt)")
    bf = Blowfish(KEY)
    print("Κρυπτογραφήσεις μέσα στο key schedule:", bf.key_schedule_encryptions)

    n_keys = 20
    t = time.perf_counter()
    for i in range(n_keys):
        Blowfish(KEY[:55] + bytes([i]))     # [:55] ώστε να μην ξεπεραστούν τα 56 byte
    t_key = (time.perf_counter() - t) / n_keys

    n_blocks = 5000
    block = b"BLOWFISH"
    t = time.perf_counter()
    for _ in range(n_blocks):
        bf.encrypt_block(block)
    t_block = (time.perf_counter() - t) / n_blocks

    print("Μέσος χρόνος αλλαγής κλειδιού   : {:10.3f} ms".format(1000 * t_key))
    print("Μέσος χρόνος κρυπτογράφησης 8 B: {:10.3f} ms".format(1000 * t_block))
    print("Λόγος                           : {:10.0f} x".format(t_key / t_block))
    print("\nΗ αλλαγή κλειδιού κοστίζει όσο ~4 KB κρυπτογράφησης. Αυτό είναι μειονέκτημα")
    print("για συχνή αλλαγή κλειδιών, αλλά πλεονέκτημα για τον κατακερματισμό συνθηματικών:")
    print("το bcrypt (EksBlowfish) επαναλαμβάνει το key schedule 2^cost φορές ώστε κάθε")
    print("δοκιμή συνθηματικού σε επίθεση brute force να είναι σκόπιμα αργή.")


def demo_library_check():
    header(6, "Επιβεβαίωση: δική μας υλοποίηση εναντίον pycryptodome")
    vectors = [("0000000000000000", "0000000000000000", "4EF997456198DD78"),
               ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A"),
               ("FEDCBA9876543210", "0123456789ABCDEF", "0ACEAB0FC6A0A28D")]
    print("Επίσημα test vectors (Eric Young):")
    for k, p, c in vectors:
        ours = Blowfish(bytes.fromhex(k)).encrypt_block(bytes.fromhex(p)).hex().upper()
        print("  K={}  P={}  ->  {}  (αναμενόμενο {})  {}".format(k, p, ours, c, "✔" if ours == c else "✘"))

    if LibBlowfish is None:
        print("\nΗ pycryptodome δεν είναι εγκατεστημένη (pip install pycryptodome).")
        return
    print("\nΣύγκριση με Crypto.Cipher.Blowfish σε τυχαία κλειδιά και μηνύματα (CBC):")
    rng = random.Random(7)
    ok = 0
    trials = 10
    for _ in range(trials):
        key = os.urandom(rng.randint(4, 56))
        msg = os.urandom(rng.randint(1, 64))
        iv, ours = cbc_encrypt(Blowfish(key), msg)
        lib = LibBlowfish.new(key, LibBlowfish.MODE_CBC, iv=iv).encrypt(pkcs7_pad(msg))
        same = ours == lib
        ok += same
        print("  κλειδί {:2d} B, μήνυμα {:2d} B: {}...  {}".format(
            len(key), len(msg), ours[:8].hex().upper(), "ίδιο ✔" if same else "ΔΙΑΦΟΡΕΤΙΚΟ ✘"))
    print("\n{}/{} ίδια αποτελέσματα με τη βιβλιοθήκη.".format(ok, trials))


DEMOS = [demo_text, demo_trace, demo_avalanche, demo_ecb_vs_cbc,
         demo_key_schedule_cost, demo_library_check]

def parse_args():
    parser = argparse.ArgumentParser(description="Επίδειξη της υλοποίησης Blowfish.")
    parser.add_argument("sections", nargs="*", type=int, choices=range(1, len(DEMOS) + 1),
                        metavar="N", help="ενότητες προς εκτέλεση (1–{}), προεπιλογή όλες".format(len(DEMOS)))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-k", "--key", help="κλειδί ως κείμενο (κωδικοποίηση UTF-8)")
    group.add_argument("--key-hex", help="κλειδί σε δεκαεξαδική μορφή, π.χ. 0123456789ABCDEF")
    args = parser.parse_args()

    key = KEY
    if args.key is not None:
        key = args.key.encode("utf-8")
    elif args.key_hex is not None:
        try:
            key = bytes.fromhex(args.key_hex)
        except ValueError:
            parser.error("μη έγκυρο hex κλειδί: {}".format(args.key_hex))
    if not 4 <= len(key) <= 56:
        parser.error("το κλειδί πρέπει να έχει μήκος 4–56 byte (δόθηκαν {})".format(len(key)))
    return args.sections, key


if __name__ == "__main__":
    chosen, KEY = parse_args()
    chosen = chosen or range(1, len(DEMOS) + 1)
    for n in chosen:
        DEMOS[n - 1]()
    print()
