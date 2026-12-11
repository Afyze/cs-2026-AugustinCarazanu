(* Laboratory Work No. 6 - Cryptography and Security                         *)
(* Hash functions and digital signatures: RSA signature and ElGamal signature *)
(* Carazanu Augustin, FAF-243, k = 3 -> i = (3 mod 24) + 1 = 4                 *)
(*   Task 2 (RSA):     hash no. 4 of the first list  = MD6-128                *)
(*   Task 3 (ElGamal): hash no. 4 of the second list = MD2                    *)
(* Run in Wolfram Cloud / Mathematica, one block per notebook cell, in order. *)

(* Lab 6 - Carazanu Augustin, FAF-243: the message m = the plaintext decrypted in Lab 2 *)
m = "Polybius and others never said whether any of the substitutionciphers they described were actually used, and so the first attested use ofthat genre in political affairs come from the Romans — and from the greatest Roman of them all. JuliusCaesar thus impressed his name permanently into cryptology.It must be that as soon as a culture has reached a certain level,probably measured largely by its literacy, cryptography appearsspontaneously — as its parents, language and writing, probably also did.The multiple human needs and desires that demand privacy among twoor more people in the midst of social life must inevitably lead tocryptology wherever men thrive and wherever they write. Culturaldiffusion seems a less likely explanation for its occurrence in. so manyareas, many of them distant and isolated.The Yezidis, an obscure sect of about 25,000 people in, northern Iraq,use a cryptic script in their holy books because they fear persecution bytheir Moslem neighbors. Tibetans use a kind of cipher called \"rin- spuns\"for official correspondence; it is named for its inventor Rin-c'(hhen-)spuns(-pa), who lived in the 1300s. The Nsibidi secret society of Nigeriakeeps its pictographic script from Europeans as much as possiblebecause it is used chiefly to express love in rather direct imagery, andsamples appear to be at least as pornographic as they are cryptographic.The cryptography of Thailand developed under Indian influence. Anembryonic study of the subject even appears in a grammatical workentitled Poranavakya by Hluang Prasot Aksaraniti (Phe). One system,called \"the erring Siamese,\" substitutes one delicate Siamese letter foranother. In another system, consonants are divided into seven groups of five letters;a letter is indicated by writing the Siamese number of its group andplacing vertical dots under it equal in number to the letter's place in itsgroup. A system called \"the hermit metamorphosing letters\" writes thetext backwards.In the Europe of the Latin alphabet—from which modern cryptologywould spring—cryptography flickered weakly. With the collapse of theRoman empire, Europe had plunged into the obscurity of the Dark Ages.Literacy had all but disappeared. Arts and sciences were forgotten, andcryptography was not excepted. Only during the Middle Ages occasionalmanuscripts, with an infrequent signature or gloss or \"deo gratias\" that abored monk put into cipher to amuse himself, fitfully illuminate thecryptologic darkness, and, like a single candle guttering in a greatmedieval hall, their feeble flarings only emphasize the gloom.The systems used were simple in the extreme. Phrases were writtenvertically or backwards; dots were substituted for vowels;foreign alphabets, as Greek, Hebrew, and Armenian, were used; eachletter of the plaintext was replaced by the one that follows it; in the mostadvanced system, special signs substituted for letters. For almost athousand years, from before 500 to 1400, the cryptology of Westerncivilization stagnated.";
{StringLength[m], Length[StringToByteArray[m, "UTF-8"]]}
StringTake[m, 120]

(* ================= Task 2: RSA signature with MD6-128 ================= *)

(* RSA, step 1: the hash of m. Wolfram has no MD6, so MD6-128 was computed on browserling.com *)
(* and converted with rapidtables.com; here the hex value is turned into a decimal number   *)
hHex = "3e88c059b530d221905b3919b0b19e23";
h = FromDigits[hHex, 16]
BitLength[h]

(* RSA, step 2: two random primes of 1536 bits, so that n = p q has exactly 3072 bits *)
p = RandomPrime[{Ceiling[Sqrt[2] 2^1535], 2^1536 - 1}];
q = RandomPrime[{Ceiling[Sqrt[2] 2^1535], 2^1536 - 1}];
{PrimeQ[p], PrimeQ[q], p != q, BitLength[p], BitLength[q]}

(* RSA, step 3: modulus n and Euler's function phi(n) *)
n = p q;
phi = (p - 1) (q - 1);
{BitLength[n], IntegerLength[n]}

(* RSA, step 4: public exponent e and private exponent d = e^-1 mod phi(n) *)
e = 65537;
d = PowerMod[e, -1, phi];
{GCD[e, phi], Mod[e d, phi], BitLength[d]}

(* RSA, step 5: signing with the private key (d, n): s = h^d mod n *)
s = PowerMod[h, d, n];
{BitLength[s], StringTake[ToString[s], 40] <> "..."}

(* RSA, step 6: verification with the public key (e, n): h' = s^e mod n must equal h *)
hCheck = PowerMod[s, e, n]
hCheck == h

(* RSA, step 7: a changed message (1400 -> 1401) has another MD6-128 hash; the signature is rejected *)
hFake = FromDigits["2f67384bcc6b28855f6a4eec64edfb93", 16]
PowerMod[s, e, n] == hFake

(* ================= Task 3: ElGamal signature with MD2 ================= *)

(* ElGamal, step 1: the MD2 hash of m, computed in Wolfram and compared with browserling.com *)
h2Hex = Hash[StringToByteArray[m, "UTF-8"], "MD2", "HexString"]
h2Hex == "746c214a8b536598b97055f06f4578c1"
h2 = FromDigits[h2Hex, 16]

(* ElGamal, step 2: the given 2048-bit prime p and the generator g = 2 *)
pp = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
{PrimeQ[pp], BitLength[pp], PrimeQ[(pp - 1)/2], h2 < pp - 1}

(* ElGamal, step 3: private key x, 1 < x < p - 1, and public key y = g^x mod p *)
x = RandomInteger[{2, pp - 2}];
y = PowerMod[g, x, pp];
{BitLength[x], BitLength[y]}

(* ElGamal, step 4: a random session key k with gcd(k, p - 1) = 1 *)
k = RandomInteger[{2, pp - 2}];
While[GCD[k, pp - 1] != 1, k = RandomInteger[{2, pp - 2}]];
{GCD[k, pp - 1], BitLength[k]}

(* ElGamal, step 5: signature (r, s): r = g^k mod p, s = (h - x r) k^-1 mod (p - 1) *)
r = PowerMod[g, k, pp];
kInv = PowerMod[k, -1, pp - 1];
sE = Mod[(h2 - x r) kInv, pp - 1];
{BitLength[r], BitLength[sE]}

(* ElGamal, step 6: verification: 0 < r < p and y^r r^s mod p == g^h mod p *)
left = Mod[PowerMod[y, r, pp] PowerMod[r, sE, pp], pp];
right = PowerMod[g, h2, pp];
{0 < r < pp, left == right}

(* ElGamal, step 7: the changed message (1400 -> 1401) gives another MD2 hash; the signature is rejected *)
mFake = StringReplace[m, "1400" -> "1401"];
h2Fake = FromDigits[Hash[StringToByteArray[mFake, "UTF-8"], "MD2", "HexString"], 16]
Mod[PowerMod[y, r, pp] PowerMod[r, sE, pp], pp] == PowerMod[g, h2Fake, pp]
