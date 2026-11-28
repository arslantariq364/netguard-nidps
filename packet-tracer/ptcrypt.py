"""Pure-Python Twofish-128 + EAX, and the Packet Tracer file wrapping (as documented by pka2xml).

  ptcrypt.py dec IN OUT [key iv]   decrypt a .pkt/.pka/.pts to its XML
  ptcrypt.py enc IN OUT [key iv]   encrypt XML back to the binary format
"""

import struct
import sys
import zlib

# ---------------------------------------------------------------- Twofish
Q0_T = [[0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA]]
Q1_T = [[0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA]]


def _ror4(x, n):
    return ((x >> n) | (x << (4 - n))) & 0xF


def _q(t, x):
    a0, b0 = x >> 4, x & 15
    a1 = a0 ^ b0
    b1 = a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 15)
    a2, b2 = t[0][a1], t[1][b1]
    a3 = a2 ^ b2
    b3 = a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 15)
    a4, b4 = t[2][a3], t[3][b3]
    return (b4 << 4) | a4


Q0 = [_q(Q0_T, i) for i in range(256)]
Q1 = [_q(Q1_T, i) for i in range(256)]


def _gf(a, b, p):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= p
        b >>= 1
    return r


MDS = [[0x01, 0xEF, 0x5B, 0x5B], [0x5B, 0xEF, 0xEF, 0x01], [0xEF, 0x5B, 0x01, 0xEF], [0xEF, 0x01, 0xEF, 0x5B]]
RS = [[0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E], [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
      [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19], [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03]]
MDS_T = [[[_gf(MDS[i][j], x, 0x169) for x in range(256)] for j in range(4)] for i in range(4)]
M32 = 0xFFFFFFFF


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def _ror(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _b(w, i):
    return (w >> (8 * i)) & 0xFF


def _h(x, L):
    y = [_b(x, i) for i in range(4)]
    y[0] = Q1[Q0[Q0[y[0]] ^ _b(L[1], 0)] ^ _b(L[0], 0)]
    y[1] = Q0[Q0[Q1[y[1]] ^ _b(L[1], 1)] ^ _b(L[0], 1)]
    y[2] = Q1[Q1[Q0[y[2]] ^ _b(L[1], 2)] ^ _b(L[0], 2)]
    y[3] = Q0[Q1[Q1[y[3]] ^ _b(L[1], 3)] ^ _b(L[0], 3)]
    z = 0
    for i in range(4):
        zi = MDS_T[i][0][y[0]] ^ MDS_T[i][1][y[1]] ^ MDS_T[i][2][y[2]] ^ MDS_T[i][3][y[3]]
        z |= zi << (8 * i)
    return z


class Twofish128:
    def __init__(self, key: bytes):
        assert len(key) == 16
        m = list(struct.unpack("<4I", key))
        me, mo = [m[0], m[2]], [m[1], m[3]]
        s = []
        for i in range(2):
            kb = key[8 * i:8 * i + 8]
            w = 0
            for r in range(4):
                v = 0
                for c in range(8):
                    v ^= _gf(RS[r][c], kb[c], 0x14D)
                w |= v << (8 * r)
            s.append(w)
        self.S = [s[1], s[0]]
        rho = 0x01010101
        self.K = []
        for i in range(20):
            a = _h((2 * i * rho) & M32, me)
            b = _rol(_h(((2 * i + 1) * rho) & M32, mo), 8)
            self.K.append((a + b) & M32)
            self.K.append(_rol((a + 2 * b) & M32, 9))
        # precompute g as 4 byte tables (key-dependent S-boxes folded with MDS)
        L = self.S
        boxes = [
            lambda v: Q1[Q0[Q0[v] ^ _b(L[1], 0)] ^ _b(L[0], 0)],
            lambda v: Q0[Q0[Q1[v] ^ _b(L[1], 1)] ^ _b(L[0], 1)],
            lambda v: Q1[Q1[Q0[v] ^ _b(L[1], 2)] ^ _b(L[0], 2)],
            lambda v: Q0[Q1[Q1[v] ^ _b(L[1], 3)] ^ _b(L[0], 3)],
        ]
        self.G = [[0] * 256 for _ in range(4)]
        for pos in range(4):
            for byte in range(256):
                y = boxes[pos](byte)
                self.G[pos][byte] = sum(MDS_T[i][pos][y] << (8 * i) for i in range(4))

    def _g(self, x):
        G = self.G
        return G[0][x & 255] ^ G[1][(x >> 8) & 255] ^ G[2][(x >> 16) & 255] ^ G[3][x >> 24]

    def encrypt(self, block: bytes) -> bytes:
        K = self.K
        r0, r1, r2, r3 = struct.unpack("<4I", block)
        r0 ^= K[0]
        r1 ^= K[1]
        r2 ^= K[2]
        r3 ^= K[3]
        for r in range(16):
            t0 = self._g(r0)
            t1 = self._g(_rol(r1, 8))
            f0 = (t0 + t1 + K[2 * r + 8]) & M32
            f1 = (t0 + 2 * t1 + K[2 * r + 9]) & M32
            r2 = _ror(r2 ^ f0, 1)
            r3 = _rol(r3, 1) ^ f1
            r0, r1, r2, r3 = r2, r3, r0, r1
        return struct.pack("<4I", r2 ^ K[4], r3 ^ K[5], r0 ^ K[6], r1 ^ K[7])


# ---------------------------------------------------------------- EAX (CMAC/OMAC1 + CTR)
def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def _dbl(b):
    n = int.from_bytes(b, "big") << 1
    if n >> 128:
        n = (n & ((1 << 128) - 1)) ^ 0x87
    return n.to_bytes(16, "big")


def _cmac(c, msg):
    k1 = _dbl(c.encrypt(bytes(16)))
    k2 = _dbl(k1)
    if msg and len(msg) % 16 == 0:
        blocks = [msg[i:i + 16] for i in range(0, len(msg), 16)]
        blocks[-1] = _xor(blocks[-1], k1)
    else:
        pad = msg + b"\x80" + bytes(15 - len(msg) % 16)
        blocks = [pad[i:i + 16] for i in range(0, len(pad), 16)]
        blocks[-1] = _xor(blocks[-1], k2)
    x = bytes(16)
    for bl in blocks:
        x = c.encrypt(_xor(x, bl))
    return x


def _omac(c, t, msg):
    return _cmac(c, bytes(15) + bytes([t]) + msg)


def _ctr(c, n, data):
    ctr = int.from_bytes(n, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = c.encrypt(ctr.to_bytes(16, "big"))
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks[:len(chunk)], strict=True))
        ctr = (ctr + 1) & ((1 << 128) - 1)
    return bytes(out)


def eax_decrypt(key, nonce, data, verify=True):
    c = Twofish128(key)
    ct, tag = data[:-16], data[-16:]
    n = _omac(c, 0, nonce)
    if verify:
        want = _xor(_xor(n, _omac(c, 1, b"")), _omac(c, 2, ct))
        if want != tag:
            raise ValueError("EAX tag mismatch")
    return _ctr(c, n, ct)


def eax_encrypt(key, nonce, pt):
    c = Twofish128(key)
    n = _omac(c, 0, nonce)
    ct = _ctr(c, n, pt)
    tag = _xor(_xor(n, _omac(c, 1, b"")), _omac(c, 2, ct))
    return ct + tag


# ---------------------------------------------------------------- Packet Tracer wrapping
def pt_decrypt(data, key=bytes([137] * 16), iv=bytes([16] * 16)):
    L = len(data)
    stage1 = bytes(data[L - 1 - i] ^ ((L - i * L) & 0xFF) for i in range(L))
    stage2 = eax_decrypt(key, iv, stage1)
    n = len(stage2)
    stage3 = bytes(stage2[i] ^ ((n - i) & 0xFF) for i in range(n))
    size = struct.unpack(">I", stage3[:4])[0]
    out = zlib.decompress(stage3[4:])
    assert len(out) == size, (len(out), size)
    return out


def pt_encrypt(xml, key=bytes([137] * 16), iv=bytes([16] * 16)):
    stage3 = struct.pack(">I", len(xml)) + zlib.compress(xml)
    n = len(stage3)
    stage2 = bytes(stage3[i] ^ ((n - i) & 0xFF) for i in range(n))
    stage1 = eax_encrypt(key, iv, stage2)
    L = len(stage1)
    out = bytearray(L)
    for i in range(L):
        out[L - 1 - i] = stage1[i] ^ ((L - i * L) & 0xFF)
    return bytes(out)


if __name__ == "__main__":
    t = Twofish128(bytes(16))
    assert t.encrypt(bytes(16)).hex().upper() == "9F589F5CF6122C32B6BFEC2F2AE8C35A", "Twofish self-test failed"
    if len(sys.argv) >= 4:
        mode, src, dst = sys.argv[1:4]
        kw = {}
        if len(sys.argv) == 6:
            kw = {"key": bytes([int(sys.argv[4])] * 16), "iv": bytes([int(sys.argv[5])] * 16)}
        data = open(src, "rb").read()
        open(dst, "wb").write(pt_decrypt(data, **kw) if mode == "dec" else pt_encrypt(data, **kw))
        print("ok", dst)
    else:
        print("Twofish self-test passed")
