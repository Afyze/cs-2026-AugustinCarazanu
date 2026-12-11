"""MD6 hash (Rivest et al., 2008), default mode: L = 64 (tree), no key, r = 40 + d/4.

A small, readable implementation used only to check independently the MD6-128
value obtained on the website. Words are 64-bit, bytes are read big-endian.
"""

MASK = (1 << 64) - 1
N_WORDS, C_WORDS, B_WORDS = 89, 16, 64          # compression input / output / data block
Q = [0x7311c2812425cfa0, 0x6432286434aac8e7, 0xb60450e9ef68b7c1, 0xe8fb23908d9f06f1,
     0xdd2e76cba691e5bf, 0x0cd0d63b2c30bc41, 0x1f8ccf6823058f8a, 0x54e5ed5b88e3775d,
     0x4ad12aae0a6d6031, 0x3e7f16bb88222e0d, 0x8af8671d3fb50c2c, 0x995ad1178bd25c31,
     0xc878c1dd04c4b633, 0x3b72066c7a1552ac, 0x0d6f3522631effcb]
T0, T1, T2, T3, T4 = 17, 18, 21, 31, 67           # tap positions (t5 = n = 89)
RS = [10, 5, 13, 10, 11, 12, 2, 7, 14, 15, 7, 13, 11, 7, 6, 12]
LS = [11, 24, 9, 16, 15, 9, 27, 15, 6, 2, 29, 8, 15, 5, 31, 9]
S0, SMASK = 0x0123456789abcdef, 0x7311c2812425cfa0


def compress(block_words, ell, i, r, L, z, p, d, key_words, keylen):
    U = ((ell & 0xff) << 56) | (i & ((1 << 56) - 1))
    V = (r << 48) | (L << 40) | (z << 36) | (p << 20) | (keylen << 12) | d
    A = Q + key_words + [U, V] + block_words
    S = S0
    for step in range(r * 16):
        j = step % 16
        if step and j == 0:
            S = (((S << 1) | (S >> 63)) & MASK) ^ (S & SMASK)
        k = len(A)
        x = S ^ A[k - N_WORDS] ^ A[k - T0]
        x ^= (A[k - T1] & A[k - T2]) ^ (A[k - T3] & A[k - T4])
        x ^= x >> RS[j]
        A.append((x ^ (x << LS[j])) & MASK)
    return A[-C_WORDS:]


def to_words(data):
    return [int.from_bytes(data[k:k + 8], "big") for k in range(0, len(data), 8)]


def md6(message: bytes, d: int = 128, L: int = 64) -> str:
    r = 40 + d // 4
    key_words, keylen = [0] * 8, 0
    data, ell = message, 0
    while True:
        ell += 1
        chunk = B_WORDS * 8                     # 512 bytes per block
        blocks = [data[k:k + chunk] for k in range(0, len(data), chunk)] or [b""]
        z = 1 if len(blocks) == 1 else 0
        out = b""
        for i, blk in enumerate(blocks):
            p = (chunk - len(blk)) * 8          # number of padding bits
            words = to_words(blk + b"\0" * (chunk - len(blk)))
            cv = compress(words, ell, i, r, L, z, p, d, key_words, keylen)
            out += b"".join(w.to_bytes(8, "big") for w in cv)
        if z == 1:
            full = int.from_bytes(out, "big")
            return format(full & ((1 << d) - 1), "0%dx" % (d // 4))
        data = out


if __name__ == "__main__":
    import sys
    for s in sys.argv[1:] or ["abc"]:
        print(s[:40], md6(s.encode(), 128), md6(s.encode(), 256))
