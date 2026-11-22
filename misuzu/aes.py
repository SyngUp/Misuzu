"""Pure-Python AES-128/192/256 with CBC helpers.

Misuzu vendors its own AES so that the whole content-key to template chain has
no third-party dependency. The implementation is the textbook Rijndael cipher
operating on a flat 16-byte state laid out as s[r + 4c]; it is small, audited
against the FIPS-197 vectors and fast enough for the 28-block payloads the
Apple persistent key carries.
"""

from __future__ import annotations

from .errors import MisuzuError

__all__ = [
    "AES",
    "SBOX",
    "INV_SBOX",
    "expand_key",
    "encrypt_block",
    "decrypt_block",
    "cbc_encrypt",
    "cbc_decrypt",
]


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _gen_sbox() -> list[int]:
    """Generate the AES substitution box from its algebraic definition."""
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = (
            ((q << 1) | (q >> 7))
            ^ ((q << 2) | (q >> 6))
            ^ ((q << 3) | (q >> 5))
            ^ ((q << 4) | (q >> 4))
            ^ q
        )
        sbox[p] = (rot ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _gen_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

_MUL2 = [_xtime(i) for i in range(256)]
_MUL3 = [_MUL2[i] ^ i for i in range(256)]
_MUL4 = [_MUL2[_MUL2[i]] for i in range(256)]
_MUL8 = [_MUL2[_MUL4[i]] for i in range(256)]
_MUL9 = [_MUL8[i] ^ i for i in range(256)]
_MUL11 = [_MUL8[i] ^ _MUL2[i] ^ i for i in range(256)]
_MUL13 = [_MUL8[i] ^ _MUL4[i] ^ i for i in range(256)]
_MUL14 = [_MUL8[i] ^ _MUL4[i] ^ _MUL2[i] for i in range(256)]


def expand_key(key: bytes) -> tuple[list[list[int]], int]:
    """Return (round_keys, rounds) for a 16/24/32-byte key."""
    nk = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise MisuzuError("AES key must be 16, 24 or 32 bytes, got %d" % len(key))
    nr = nk + 6
    w = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    rcon = 0x01
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _add_round_key(s: list[int], w: list[list[int]], rnd: int) -> None:
    base = rnd * 4
    for c in range(4):
        k = w[base + c]
        i = 4 * c
        s[i] ^= k[0]
        s[i + 1] ^= k[1]
        s[i + 2] ^= k[2]
        s[i + 3] ^= k[3]


def _shift_rows(s: list[int]) -> None:
    for r in range(1, 4):
        row = [s[r + 4 * c] for c in range(4)]
        row = row[r:] + row[:r]
        for c in range(4):
            s[r + 4 * c] = row[c]


def _inv_shift_rows(s: list[int]) -> None:
    for r in range(1, 4):
        row = [s[r + 4 * c] for c in range(4)]
        row = row[-r:] + row[:-r]
        for c in range(4):
            s[r + 4 * c] = row[c]


def _mix_columns(s: list[int]) -> None:
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        s[i] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
        s[i + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
        s[i + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
        s[i + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]


def _inv_mix_columns(s: list[int]) -> None:
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
        s[i] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
        s[i + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
        s[i + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
        s[i + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]


class AES:
    """A single AES key schedule usable for both directions."""

    __slots__ = ("key", "round_keys", "rounds")

    def __init__(self, key: bytes):
        self.key = bytes(key)
        self.round_keys, self.rounds = expand_key(self.key)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise MisuzuError("AES block must be 16 bytes, got %d" % len(block))
        s = list(block)
        w = self.round_keys
        _add_round_key(s, w, 0)
        for rnd in range(1, self.rounds):
            s[:] = [SBOX[b] for b in s]
            _shift_rows(s)
            _mix_columns(s)
            _add_round_key(s, w, rnd)
        s[:] = [SBOX[b] for b in s]
        _shift_rows(s)
        _add_round_key(s, w, self.rounds)
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise MisuzuError("AES block must be 16 bytes, got %d" % len(block))
        s = list(block)
        w = self.round_keys
        _add_round_key(s, w, self.rounds)
        for rnd in range(self.rounds - 1, 0, -1):
            _inv_shift_rows(s)
            s[:] = [INV_SBOX[b] for b in s]
            _add_round_key(s, w, rnd)
            _inv_mix_columns(s)
        _inv_shift_rows(s)
        s[:] = [INV_SBOX[b] for b in s]
        _add_round_key(s, w, 0)
        return bytes(s)


def encrypt_block(key: bytes, block: bytes) -> bytes:
    return AES(key).encrypt_block(block)


def decrypt_block(key: bytes, block: bytes) -> bytes:
    return AES(key).decrypt_block(block)


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise MisuzuError("IV must be 16 bytes, got %d" % len(iv))
    if len(data) % 16:
        raise MisuzuError("CBC plaintext must be a multiple of 16 bytes")
    aes = AES(key)
    out = bytearray()
    prev = bytes(iv)
    for off in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[off : off + 16], prev))
        prev = aes.encrypt_block(blk)
        out += prev
    return bytes(out)


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise MisuzuError("IV must be 16 bytes, got %d" % len(iv))
    if len(data) % 16:
        raise MisuzuError("CBC ciphertext must be a multiple of 16 bytes")
    aes = AES(key)
    out = bytearray()
    prev = bytes(iv)
    for off in range(0, len(data), 16):
        blk = data[off : off + 16]
        plain = aes.decrypt_block(blk)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = blk
    return bytes(out)
