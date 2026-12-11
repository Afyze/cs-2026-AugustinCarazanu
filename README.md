# Cryptography and Security – Laboratory Works

**Student:** Augustin Carazanu, FAF-243  
**Teacher:** assist. univ. Maia Zaica  
Technical University of Moldova, FCIM

| Lab | Topic | Folder |
|-----|-------|--------|
| 1 | The Caesar Cipher and the Caesar Cipher with a Permutation | [lab1](lab1) |
| 2 | Cryptanalysis of Monoalphabetic Ciphers (frequency analysis with Crypto Corner, variant 3) | [lab2](lab2) |
| 3 | Polyalphabetic Ciphers – the Playfair cipher for Romanian (Task 3.1) | [lab3](lab3) |
| 4 | Block Ciphers. DES – round key Ki from K+ (Task 2.3) | [lab4](lab4) |
| 5 | Public-key cryptography (RSA, ElGamal, Diffie-Hellman in Wolfram) and an internal PKI with OpenSSL | [lab5](lab5) |
| 6 | Hash functions and digital signatures (RSA signature with MD6-128, ElGamal signature with MD2) | [lab6](lab6) |

## Lab 1 – Caesar cipher (Romanian alphabet, n = 31)

- **Task 1.1** – Caesar cipher with a numeric key from 1 to 30.
- **Task 1.2** – Caesar cipher with two keys: a numeric shift and a keyword (at least 7 Romanian letters) that permutes the alphabet.

Letters are encoded as `A = 0, Ă = 1, …, Z = 30`; character codes (ASCII/Unicode) are not used for the shift. Text is converted to uppercase and spaces are removed. Ş/Ţ typed with a cedilla are accepted as Ș/Ț.

### Run

Requires Python 3 with Tkinter (included in the standard installers).

```bash
cd lab1
python3 gui.py
```

### Files

- `lab1/cipher.py` – letter encoding, validation, permuted alphabet, encryption and decryption
- `lab1/gui.py` – Tkinter interface
- `lab1/screenshots/` – screenshots used in the report
- `lab1/Lab1_AugustinCarazanu_FAF-243.pdf` – the report

## Lab 2 – Cryptanalysis of monoalphabetic ciphers (variant 3)

The intercepted English ciphertext was broken by frequency analysis with the online tool required by the lab sheet:
[Crypto Corner – Frequency Analysis: Breaking the Code](https://crypto.interactive-maths.com/frequency-analysis-breaking-the-code.html).
The letter frequencies, digraphs, trigraphs and doubles were found with the tool, and the key was built in 9 steps
(solved letters appear in lowercase, unknown ones in UPPERCASE).

- `lab2/ciphertext_v3.txt` – the ciphertext of variant 3
- `lab2/screenshots/` – screenshots of the tool after every step
- `lab2/Lab2_AugustinCarazanu_FAF-243.pdf` – the report

## Lab 3 – The Playfair cipher (Task 3.1)

Playfair for messages in Romanian (31 letters): a 5 × 6 matrix, J replaced by I, X as the filler letter
(Q when the letter to separate is X). Only Romanian letters are accepted, the key has at least 7 letters.

```bash
cd lab3
python3 gui.py
```

- `lab3/playfair.py` – text preparation, matrix, encryption and decryption
- `lab3/gui.py` – Tkinter interface
- `lab3/screenshots/` – screenshots used in the report
- `lab3/Lab3_AugustinCarazanu_FAF-243.pdf` – the report

## Lab 4 – DES: round key Ki from K+ (Task 2.3)

Task number: n mod 11 = 3 mod 11 = 3. Given K+ (56 bits), the program computes C0 and D0, the left shifts
up to round i and PC-2, displaying the tables and every intermediate step. K+ can be typed (binary or hex),
generated randomly or computed from an 8-character key (ASCII + PC-1). Step 4 shows PC-2 bit by bit.
Checked with exercises 13 and 14 from the lecture (A. Zgureanu, Tema 4) and the standard example key
133457799BBCDFF1 (K1, K16).

```bash
cd lab4
python3 gui.py
```

- `lab4/des_keys.py` – PC-1, PC-2, shift schedule, key schedule
- `lab4/gui.py` – Tkinter interface
- `lab4/screenshots/` – screenshots used in the report
- `lab4/Lab4_AugustinCarazanu_FAF-243.pdf` – the report

## Lab 5 – Public-key cryptography and PKI

**Part I** (lab sheet "Criptografia cu chei publice"): RSA with n of 2048 bits, ElGamal and the Diffie-Hellman
exchange for an AES-256 key, with the given 2048-bit prime p (RFC 7919 group ffdhe2048) and g = 2.
The message m = "Carazanu Augustin" is converted to a number through its hexadecimal ASCII codes.
Computed in a Wolfram Cloud notebook (Wolfram Language, the same as Mathematica).

**Part II** (lab sheet "PKI and DSA"): an internal PKI with OpenSSL. Root CA with a 4096-bit RSA key and a
self-signed certificate valid 3650 days; users get 2048-bit RSA keys with certificates valid 365 days;
keys can be revoked (CRL); users sign files (SHA-256 + RSA) and verify signatures.

```bash
cd lab5/pki
./pki.sh init                 # asks for the CA pass phrase (or set CA_PASS)
./pki.sh issue alice alice@utm.md
./pki.sh sign alice order.txt
./pki.sh verify alice order.txt
./pki.sh revoke alice keyCompromise
./pki.sh list
```

- `lab5/wolfram/lab5_rsa_elgamal_dh.wl` – the Wolfram Language code, one block per notebook cell
- `lab5/pki/pki.sh`, `lab5/pki/openssl.cnf` – the PKI script and the OpenSSL configuration
- `lab5/*/screenshots/` – screenshots used in the report
- `lab5/Lab5_AugustinCarazanu_FAF-243.pdf` – the report

## Lab 6 – Hash functions and digital signatures

The message m is the plaintext decrypted in Lab 2 (variant 3, 2457 letters). The hash functions follow from
i = (k mod 24) + 1 with k = 3, so i = 4: **MD6-128** for the RSA signature (Task 2) and **MD2** for the
ElGamal signature (Task 3).

- hash values computed on browserling.com (All Hash Generator) and converted to decimal on rapidtables.com;
  MD2 is also computed in Wolfram (Wolfram has no MD6)
- **RSA**: two random 1536-bit primes, n of exactly 3072 bits, e = 65537, s = h^d mod n, check s^e mod n = h
- **ElGamal**: the given 2048-bit prime p and g = 2, random x and k with gcd(k, p − 1) = 1,
  r = g^k mod p, s = (h − x r) k^-1 mod (p − 1), check y^r r^s = g^h (mod p)
- a changed message ("1400" → "1401") is rejected by both signatures

```bash
cd lab6/verify
python3 check_signatures.py   # re-checks every value produced in Wolfram (pip install pycryptodome for MD2)
```

- `lab6/wolfram/lab6_rsa_elgamal_signatures.wl` – the Wolfram Language code, one block per notebook cell
- `lab6/message_m.txt`, `lab6/message_m_modified.txt` – the signed message and the changed one
- `lab6/verify/` – own MD6 implementation, the values printed by the notebook and the independent check
- `lab6/screenshots/` – screenshots used in the report
- `lab6/Lab6_AugustinCarazanu_FAF-243.pdf` – the report
