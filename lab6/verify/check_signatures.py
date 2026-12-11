"""Independent check of the Lab 6 results obtained in Wolfram Cloud.

Reads the values printed by the last notebook cell (wolfram_values.txt) and
re-checks every step of the RSA and ElGamal signatures with plain Python
integers. MD6-128 uses md6.py (own implementation), MD2 uses pycryptodome
if it is installed.
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from md6 import md6  # noqa: E402

P_GIVEN = int(
    "3231700607131100730015351347782516336248805713348907517458843413926980683413621000279205636264016468545855635793533081692882902308057347262527355474246124574102620252791657297286270630032526342821314576693141422365422094111134862999165747826803423055308634905063555771221918789033272956969612974385624174123623722519734640269185579776797682301462539793305801522685873076119753243646747585546071504389684494036613049769781285429595865959756705128385213278446852292550456827287911372009893187395914337417583782600027803497319855206060753323412260325468408812003110590748428100399496695611969695624862903233807283912703"
    "9")


def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    import random
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def check(name, cond):
    print(("OK   " if cond else "FAIL ") + name)
    return cond


def main():
    m = (HERE.parent / "message_m.txt").read_bytes()
    m_fake = m.replace(b"1400", b"1401")
    p, q, n, e, d, s, x, y, k, r, sE = map(int, (HERE / "wolfram_values.txt").read_text().strip().split(";"))
    ok = True

    print("--- RSA signature, MD6-128 ---")
    h = int(md6(m, 128), 16)
    h_fake = int(md6(m_fake, 128), 16)
    ok &= check("h = MD6-128(m) = 3e88c059...9e23", h == 0x3e88c059b530d221905b3919b0b19e23)
    ok &= check("p, q prime, 1536 bits each", is_probable_prime(p) and is_probable_prime(q)
                and p.bit_length() == q.bit_length() == 1536 and p != q)
    ok &= check("n = p*q, 3072 bits", n == p * q and n.bit_length() == 3072)
    phi = (p - 1) * (q - 1)
    ok &= check("e*d = 1 mod phi(n)", e * d % phi == 1)
    ok &= check("s = h^d mod n", s == pow(h, d, n))
    ok &= check("s^e mod n == h (signature valid)", pow(s, e, n) == h)
    ok &= check("s^e mod n != MD6-128(changed m) (rejected)", pow(s, e, n) != h_fake)

    print("--- ElGamal signature, MD2 ---")
    try:
        from Crypto.Hash import MD2
        h2 = int(MD2.new(m).hexdigest(), 16)
        h2_fake = int(MD2.new(m_fake).hexdigest(), 16)
        ok &= check("h = MD2(m) = 746c214a...78c1", h2 == 0x746c214a8b536598b97055f06f4578c1)
    except ImportError:
        h2 = 0x746c214a8b536598b97055f06f4578c1
        h2_fake = 0x84a197005e6ae22dbfd7a1f218d7d41a
        print("(pycryptodome not installed: MD2 values taken from browserling.com)")
    pp, g = P_GIVEN, 2
    ok &= check("given p is a 2048-bit safe prime", pp.bit_length() == 2048 and is_probable_prime(pp)
                and is_probable_prime((pp - 1) // 2))
    ok &= check("1 < x < p-1 and y = g^x mod p", 1 < x < pp - 1 and y == pow(g, x, pp))
    from math import gcd
    ok &= check("gcd(k, p-1) = 1", gcd(k, pp - 1) == 1)
    ok &= check("r = g^k mod p", r == pow(g, k, pp))
    ok &= check("s = (h - x r) k^-1 mod (p-1)", sE == (h2 - x * r) * pow(k, -1, pp - 1) % (pp - 1))
    ok &= check("y^r r^s = g^h (mod p) (signature valid)",
                pow(y, r, pp) * pow(r, sE, pp) % pp == pow(g, h2, pp))
    ok &= check("changed message is rejected",
                pow(y, r, pp) * pow(r, sE, pp) % pp != pow(g, h2_fake, pp))
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
