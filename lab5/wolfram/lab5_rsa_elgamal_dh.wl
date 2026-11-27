(* Laboratory Work No. 5 - Cryptography and Security                        *)
(* Public-key cryptography: RSA, ElGamal and Diffie-Hellman key exchange    *)
(* Carazanu Augustin, FAF-243. Run in Wolfram Cloud / Mathematica,          *)
(* one block per notebook cell, in this order.                             *)

(* Lab 5 - Carazanu Augustin, FAF-243: message m to number *)
m = "Carazanu Augustin"
codes = ToCharacterCode[m]
hex = StringJoin[IntegerString[codes, 16, 2]]
mNum = FromDigits[hex, 16]

(* ================= Task 2.1: RSA ================= *)

(* RSA, step 1: two random primes so that n = p q has at least 2048 bits *)
p = RandomPrime[{Ceiling[Sqrt[2] 2^1023], 2^1024 - 1}]
q = RandomPrime[{Ceiling[Sqrt[2] 2^1023], 2^1024 - 1}]
{PrimeQ[p], PrimeQ[q], p != q, BitLength[p], BitLength[q]}

(* RSA, step 2: modulus n and Euler's function phi(n) *)
n = p q
BitLength[n]
phi = (p - 1) (q - 1)

(* RSA, step 3: public exponent e with gcd(e, phi) = 1 and private exponent d = e^-1 mod phi *)
e = 65537
GCD[e, phi]
d = PowerMod[e, -1, phi]
Mod[e d, phi]

(* RSA, step 4: encryption with the public key (e, n): c = m^e mod n *)
mNum < n
c = PowerMod[mNum, e, n]

(* RSA, step 5: decryption with the private key (d, n): m = c^d mod n, then decimal -> hex -> ASCII *)
mDec = PowerMod[c, d, n]
mDec == mNum
hexDec = IntegerString[mDec, 16]
FromCharacterCode[FromDigits[#, 16] & /@ StringPartition[hexDec, 2]]

(* ================= Task 2.2: ElGamal ================= *)

(* ElGamal, step 1: the given 2048-bit prime p and the generator g = 2 *)
pp = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039
{PrimeQ[pp], BitLength[pp], PrimeQ[(pp - 1)/2]}
g = 2

(* ElGamal, step 2 (Alice): private key a with 1 < a <= p - 2, public key y = g^a mod p *)
a = RandomInteger[{2, pp - 2}]
y = PowerMod[g, a, pp]

(* ElGamal, step 3 (Bob): session key k, ciphertext (c1, c2) = (g^k mod p, y^k m mod p) *)
k = RandomInteger[{2, pp - 2}]
c1 = PowerMod[g, k, pp]
c2 = Mod[PowerMod[y, k, pp] mNum, pp]

(* ElGamal, step 4 (Alice): m = c2 (c1^a)^-1 mod p = c2 c1^(p-1-a) mod p *)
s = PowerMod[c1, a, pp];
mEl = Mod[c2 PowerMod[s, -1, pp], pp]
mEl2 = Mod[c2 PowerMod[c1, pp - 1 - a, pp], pp]
{mEl == mNum, mEl2 == mNum}
FromCharacterCode[FromDigits[#, 16] & /@ StringPartition[IntegerString[mEl, 16], 2]]

(* ================= Task 3: Diffie-Hellman for AES-256 ================= *)

(* Diffie-Hellman, step 1: random secrets 1 < a, b < p - 1; Alice sends A = g^a mod p, Bob sends B = g^b mod p *)
aAlice = RandomInteger[{2, pp - 2}]
bBob = RandomInteger[{2, pp - 2}]
A = PowerMod[g, aAlice, pp]
B = PowerMod[g, bBob, pp]

(* Diffie-Hellman, step 2: Alice computes B^a mod p, Bob computes A^b mod p; both get the same secret *)
kAlice = PowerMod[B, aAlice, pp]
kBob = PowerMod[A, bBob, pp]
kAlice == kBob

(* Diffie-Hellman, step 3: the 256 most significant bits of the shared secret become the AES-256 key *)
key256 = Quotient[kAlice, 2^(BitLength[kAlice] - 256)];
BitLength[key256]
IntegerString[key256, 16, 64]
aes = SymmetricKey[<|"Cipher" -> "AES256", "Key" -> ByteArray[IntegerDigits[key256, 256, 32]]|>]
enc = Encrypt[aes, "Carazanu Augustin"]
Decrypt[aes, enc]
