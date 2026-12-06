"""
blowfish.py — Δική μας υλοποίηση του Blowfish (Bruce Schneier, 1993).

Χαρακτηριστικά του αλγορίθμου:
  * τμήμα (block) 64 bit, χωρισμένο σε δύο μισά L και R των 32 bit
  * δίκτυο Feistel 16 γύρων
  * μεταβλητό κλειδί 32–448 bit (εδώ 4–56 byte, όπως και η pycryptodome)
  * υποκλειδιά: πίνακας P (18 λέξεις) και 4 S-boxes (4 x 256 λέξεις),
    που εξαρτώνται από το κλειδί μέσω του key schedule

Όλες οι πράξεις γίνονται σε λέξεις των 32 bit, γι' αυτό οι προσθέσεις
γίνονται mod 2^32 (& MASK32). Η σειρά των byte είναι big-endian.
"""

from pi_digits import initial_p_array, initial_s_boxes

MASK32 = 0xFFFFFFFF
ROUNDS = 16
BLOCK_SIZE = 8                  # byte
MIN_KEY, MAX_KEY = 4, 56        # byte


class Blowfish:
    """Ένα αντικείμενο Blowfish για συγκεκριμένο κλειδί.

    Η κατασκευή του αντικειμένου εκτελεί το (ακριβό) key schedule μία φορά.
    Μετά, encrypt_block / decrypt_block δουλεύουν σε τμήματα των 8 byte.
    """

    block_size = BLOCK_SIZE

    def __init__(self, key):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("Το κλειδί πρέπει να είναι bytes")
        if not MIN_KEY <= len(key) <= MAX_KEY:
            raise ValueError("Το κλειδί πρέπει να έχει μήκος {}–{} byte".format(MIN_KEY, MAX_KEY))
        # Βήμα 1: αρχικές τιμές από τα ψηφία του π
        self.P = initial_p_array()
        self.S = initial_s_boxes()
        self.key_schedule_encryptions = 0
        # Βήμα 4: ανάμιξη του κλειδιού
        self._key_schedule(bytes(key))

    # ------------------------------------------------------------------
    # Συνάρτηση F
    # ------------------------------------------------------------------
    def _f(self, x):
        """Η συνάρτηση γύρου F του Blowfish.

        Το x (32 bit) χωρίζεται σε 4 byte a, b, c, d (a το πιο σημαντικό) και
            F(x) = ((S0[a] + S1[b]) XOR S2[c]) + S3[d]      (προσθέσεις mod 2^32)
        Ο συνδυασμός πρόσθεσης και XOR (διαφορετικές αλγεβρικές ομάδες) και τα
        S-boxes που εξαρτώνται από το κλειδί δίνουν τη μη γραμμικότητα.
        """
        S0, S1, S2, S3 = self.S
        a = x >> 24
        b = (x >> 16) & 0xFF
        c = (x >> 8) & 0xFF
        d = x & 0xFF
        h = (S0[a] + S1[b]) & MASK32
        h ^= S2[c]
        return (h + S3[d]) & MASK32

    # ------------------------------------------------------------------
    # Κρυπτογράφηση / αποκρυπτογράφηση ενός τμήματος (σε λέξεις)
    # ------------------------------------------------------------------
    def _encrypt_words(self, L, R, trace=False):
        """Κρυπτογραφεί το ζεύγος (L, R) με 16 γύρους Feistel.

        Σε κάθε γύρο i:   L = L XOR P[i];   R = R XOR F(L);   ανταλλαγή L, R.
        Στο τέλος αναιρείται η τελευταία ανταλλαγή και
                          R = R XOR P[16];  L = L XOR P[17].
        Με trace=True τυπώνονται τα L, R μετά από κάθε γύρο.
        """
        P = self.P
        if trace:
            print("  Είσοδος   :  L = {:08X}   R = {:08X}".format(L, R))
        for i in range(ROUNDS):
            L ^= P[i]
            R ^= self._f(L)
            L, R = R, L
            if trace:
                print("  Γύρος {:2d}  :  L = {:08X}   R = {:08X}".format(i + 1, L, R))
        L, R = R, L                  # αναίρεση της τελευταίας ανταλλαγής
        R ^= P[16]
        L ^= P[17]
        if trace:
            print("  Έξοδος    :  L = {:08X}   R = {:08X}   (μετά τα P[16], P[17])".format(L, R))
        return L, R

    def _decrypt_words(self, L, R, trace=False):
        """Αποκρυπτογράφηση: ίδια δομή Feistel με τον πίνακα P ανάποδα
        (P[17], P[16], ..., P[2] στους γύρους και P[1], P[0] στο τέλος).
        Η F δεν χρειάζεται να αντιστραφεί — αυτό είναι το πλεονέκτημα του Feistel."""
        P = self.P
        if trace:
            print("  Είσοδος   :  L = {:08X}   R = {:08X}".format(L, R))
        for n, i in enumerate(range(ROUNDS + 1, 1, -1), start=1):
            L ^= P[i]
            R ^= self._f(L)
            L, R = R, L
            if trace:
                print("  Γύρος {:2d}  :  L = {:08X}   R = {:08X}".format(n, L, R))
        L, R = R, L
        R ^= P[1]
        L ^= P[0]
        if trace:
            print("  Έξοδος    :  L = {:08X}   R = {:08X}   (μετά τα P[1], P[0])".format(L, R))
        return L, R

    # ------------------------------------------------------------------
    # Key schedule
    # ------------------------------------------------------------------
    def _key_schedule(self, key):
        """Παράγει τα υποκλειδιά (P και S-boxes) από το κλειδί.

        1. Τα byte του κλειδιού XOR-άρονται κυκλικά πάνω στις 18 λέξεις του P
           (αν το κλειδί είναι μικρό, επαναλαμβάνεται).
        2. Κρυπτογραφείται το μηδενικό τμήμα με τα τρέχοντα υποκλειδιά και το
           αποτέλεσμα αντικαθιστά τα P[0], P[1]. Η έξοδος κρυπτογραφείται ξανά
           και αντικαθιστά τα P[2], P[3], κ.ο.κ. για όλο τον P (9 κρυπτογραφήσεις)
           και μετά για όλα τα S-boxes (4 * 128 = 512 κρυπτογραφήσεις).
        Σύνολο 521 κρυπτογραφήσεις: γι' αυτό η αλλαγή κλειδιού είναι ακριβή.
        """
        # 1. XOR του κλειδιού στον P
        j = 0
        n = len(key)
        for i in range(ROUNDS + 2):
            data = 0
            for _ in range(4):
                data = (data << 8) | key[j]
                j = (j + 1) % n
            self.P[i] ^= data

        # 2. Διαδοχική αντικατάσταση των P και S με κρυπτογραφήσεις
        L = R = 0
        for i in range(0, ROUNDS + 2, 2):
            L, R = self._encrypt_words(L, R)
            self.P[i], self.P[i + 1] = L, R
            self.key_schedule_encryptions += 1
        for box in self.S:
            for i in range(0, 256, 2):
                L, R = self._encrypt_words(L, R)
                box[i], box[i + 1] = L, R
                self.key_schedule_encryptions += 1

    # ------------------------------------------------------------------
    # Δημόσια διεπαφή σε bytes
    # ------------------------------------------------------------------
    @staticmethod
    def _split(block):
        if len(block) != BLOCK_SIZE:
            raise ValueError("Το τμήμα πρέπει να έχει μήκος 8 byte")
        return int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")

    @staticmethod
    def _join(L, R):
        return L.to_bytes(4, "big") + R.to_bytes(4, "big")

    def encrypt_block(self, block, trace=False):
        """Κρυπτογραφεί ένα τμήμα 8 byte. Με trace=True τυπώνει τους 16 γύρους."""
        return self._join(*self._encrypt_words(*self._split(block), trace=trace))

    def decrypt_block(self, block, trace=False):
        """Αποκρυπτογραφεί ένα τμήμα 8 byte. Με trace=True τυπώνει τους 16 γύρους."""
        return self._join(*self._decrypt_words(*self._split(block), trace=trace))
