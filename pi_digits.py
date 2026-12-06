"""
pi_digits.py — Υπολογισμός των αρχικών σταθερών του Blowfish από τα ψηφία του π.

Ο Blowfish αρχικοποιεί τον πίνακα P (18 λέξεις των 32 bit) και τα 4 S-boxes
(4 x 256 λέξεις των 32 bit) με τα δεκαεξαδικά ψηφία του κλασματικού μέρους
του π:  π = 3.243F6A8885A308D3...

Συνολικά χρειάζονται (18 + 4*256) * 8 = 8.336 δεκαεξαδικά ψηφία (4.168 byte).
Αντί να τα αντιγράψουμε από πίνακα, τα υπολογίζουμε με τον τύπο
Bailey–Borwein–Plouffe (BBP, 1995):

    π = Σ_{k=0}^{∞} 1/16^k * ( 4/(8k+1) - 2/(8k+4) - 1/(8k+5) - 1/(8k+6) )

Ο τύπος έχει βάση το 16, οπότε ταιριάζει απόλυτα με τα δεκαεξαδικά ψηφία.
Χρησιμοποιείται με δύο τρόπους:
  1. pi_hex_fraction(): αριθμητική σταθερής υποδιαστολής με μεγάλους ακέραιους
     (όλα τα ψηφία μαζί, γρήγορα).
  2. pi_hex_digit(n):   "digit extraction", υπολογίζει απευθείας το n-οστό
     ψηφίο χωρίς τα προηγούμενα. Το χρησιμοποιούμε για ανεξάρτητο έλεγχο.
"""

from functools import lru_cache

N_P = 18                 # λέξεις του πίνακα P
N_SBOX = 4               # πλήθος S-boxes
SBOX_SIZE = 256          # λέξεις ανά S-box
N_WORDS = N_P + N_SBOX * SBOX_SIZE   # 1042 λέξεις των 32 bit
N_HEX = N_WORDS * 8                  # 8336 δεκαεξαδικά ψηφία
GUARD = 12               # επιπλέον ψηφία ακρίβειας για τα σφάλματα στρογγυλοποίησης


def pi_hex_fraction(n_digits=N_HEX, guard=GUARD):
    """Επιστρέφει τα πρώτα n_digits δεκαεξαδικά ψηφία του π μετά την υποδιαστολή.

    Δουλεύουμε σε σταθερή υποδιαστολή: ο ακέραιος `one` = 16^(n_digits+guard)
    παριστάνει το 1. Κάθε όρος του αθροίσματος BBP υπολογίζεται με ακέραια
    διαίρεση. Τα μικρά σφάλματα αποκοπής (λίγες μονάδες ανά όρο) πέφτουν μέσα
    στα `guard` ψηφία, που τα πετάμε στο τέλος.
    """
    prec = n_digits + guard
    one = 1 << (4 * prec)            # 16^prec
    total = 0
    k = 0
    while True:
        scale = one >> (4 * k)       # one / 16^k
        if scale == 0:               # οι επόμενοι όροι είναι κάτω από την ακρίβειά μας
            break
        k8 = 8 * k
        total += (4 * scale // (k8 + 1)
                  - 2 * scale // (k8 + 4)
                  - scale // (k8 + 5)
                  - scale // (k8 + 6))
        k += 1
    frac = total - 3 * one           # αφαιρούμε το ακέραιο μέρος (3)
    frac >>= 4 * guard               # πετάμε τα ψηφία ασφαλείας
    return format(frac, "0{}X".format(n_digits))


def _bbp_series(j, n):
    """Κλασματικό μέρος του Σ_k 16^(n-k) / (8k+j), για τη μέθοδο digit extraction."""
    s = 0.0
    for k in range(n + 1):           # όροι με θετικό εκθέτη: modular exponentiation
        r = 8 * k + j
        s = (s + pow(16, n - k, r) / r) % 1.0
    k = n + 1                        # "ουρά" με αρνητικό εκθέτη: λίγοι όροι αρκούν
    while True:
        term = 16.0 ** (n - k) / (8 * k + j)
        if term < 1e-17:
            break
        s += term
        k += 1
    return s % 1.0


def pi_hex_digit(n):
    """Το n-οστό δεκαεξαδικό ψηφίο του π μετά την υποδιαστολή (n >= 1),
    υπολογισμένο απευθείας με τον αλγόριθμο BBP χωρίς τα προηγούμενα ψηφία."""
    d = n - 1
    x = (4 * _bbp_series(1, d) - 2 * _bbp_series(4, d)
         - _bbp_series(5, d) - _bbp_series(6, d)) % 1.0
    return "0123456789ABCDEF"[int(x * 16)]


@lru_cache(maxsize=1)
def _pi_words():
    """Τα 8336 ψηφία χωρισμένα σε 1042 λέξεις των 32 bit (8 ψηφία η καθεμία).
    Υπολογίζονται μία φορά και κρατιούνται στη μνήμη."""
    digits = pi_hex_fraction()
    words = tuple(int(digits[i:i + 8], 16) for i in range(0, len(digits), 8))
    # Έλεγχοι με γνωστές τιμές από την αρχική δημοσίευση του Schneier
    assert words[0] == 0x243F6A88, "P[0] λάθος"
    assert words[17] == 0x8979FB1B, "P[17] λάθος"
    assert words[18] == 0xD1310BA6, "S0[0] λάθος"
    assert words[-1] == 0x3AC372E6, "S3[255] λάθος"
    return words


def initial_p_array():
    """Νέο αντίγραφο (list) του αρχικού πίνακα P: 18 λέξεις."""
    return list(_pi_words()[:N_P])


def initial_s_boxes():
    """Νέα αντίγραφα των 4 αρχικών S-boxes: λίστα με 4 λίστες των 256 λέξεων."""
    w = _pi_words()
    return [list(w[N_P + i * SBOX_SIZE: N_P + (i + 1) * SBOX_SIZE])
            for i in range(N_SBOX)]


if __name__ == "__main__":
    import time
    t = time.perf_counter()
    digits = pi_hex_fraction()
    print("Υπολογίστηκαν {} δεκαεξαδικά ψηφία του π σε {:.2f} s".format(
        len(digits), time.perf_counter() - t))
    print("π = 3." + digits[:64] + "...")
    P = initial_p_array()
    S = initial_s_boxes()
    print("P[0]  = {:08X}   P[17]   = {:08X}".format(P[0], P[17]))
    print("S0[0] = {:08X}   S3[255] = {:08X}".format(S[0][0], S[3][255]))
    for pos in (1, 1000, N_HEX):
        print("Ψηφίο #{:<5d}: σειρά = {}, BBP digit extraction = {}".format(
            pos, digits[pos - 1], pi_hex_digit(pos)))
