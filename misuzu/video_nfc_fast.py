"""Pure-Python NfcR replacement: AES-128-CBC with cbcs 1:9 pattern.

``solve`` is the validated lifting of the NfcR selector-4 VM for the
challenge payload domain.  ``decrypt_cbcs_region`` is the HLS-facing helper:
it accepts arbitrary-length protected ranges, supports per-track AES keys,
and decrypts every complete encrypted 16-byte block (including a trailing
block that ends exactly at the end of the region).
"""
from __future__ import annotations

_KEY = bytes.fromhex("7dba0311ee31b98e0ea8c804862a9020")
_IV = bytes.fromhex("6529d8dd36a7d4c73f60390a839b21df")


def _init_aes(key: bytes):
    def gm(a: int, b: int) -> int:
        r = 0
        for _ in range(8):
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11B) if (a & 0x80) else (a << 1)
            b >>= 1
        return r

    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = exp[i + 255] = x
        log[x] = i
        x = gm(x, 3)

    sbox = [0] * 256
    isbox = [0] * 256
    for i in range(256):
        y = 0 if i == 0 else exp[255 - log[i]]
        s = (y ^ ((y << 1) | (y >> 7)) ^ ((y << 2) | (y >> 6)) ^ ((y << 3) | (y >> 5)) ^ ((y << 4) | (y >> 4)) ^ 0x63) & 0xFF
        sbox[i] = s
        isbox[s] = i

    def ror(w: int, n: int) -> int:
        return ((w >> n) | (w << (32 - n))) & 0xFFFFFFFF

    td0 = [
        (gm(14, isbox[i]) << 24) | (gm(9, isbox[i]) << 16) | (gm(13, isbox[i]) << 8) | gm(11, isbox[i])
        for i in range(256)
    ]
    td1 = [ror(w, 8) for w in td0]
    td2 = [ror(w, 16) for w in td0]
    td3 = [ror(w, 24) for w in td0]

    # Standard AES-128 key expansion
    rk = list(key)
    rc = 1
    for _ in range(10):
        t = [sbox[rk[-3]] ^ rc, sbox[rk[-2]], sbox[rk[-1]], sbox[rk[-4]]]
        rc = ((rc << 1) ^ 0x11B) if (rc & 0x80) else (rc << 1)
        for _ in range(4):
            t = [rk[-16 + k] ^ t[k] for k in range(4)]
            rk.extend(t)

    # Convert to Equivalent Inverse Cipher round keys (big-endian 32-bit words, reverse round order)
    drk: list[int] = []
    for rnd in range(10, -1, -1):
        off = rnd * 16
        for c in range(4):
            a, b, d, e = rk[off + 4 * c : off + 4 * c + 4]
            if 0 < rnd < 10:
                a, b, d, e = (
                    gm(14, a) ^ gm(11, b) ^ gm(13, d) ^ gm(9, e),
                    gm(9, a) ^ gm(14, b) ^ gm(11, d) ^ gm(13, e),
                    gm(13, a) ^ gm(9, b) ^ gm(14, d) ^ gm(11, e),
                    gm(11, a) ^ gm(13, b) ^ gm(9, d) ^ gm(14, e),
                )
            drk.append((a << 24) | (b << 16) | (d << 8) | e)

    return isbox, td0, td1, td2, td3, drk


_ISBOX, _TD0, _TD1, _TD2, _TD3, _DRK = _init_aes(_KEY)


def _aes_dec_block(blk: bytes, cipher=None) -> bytes:
    if cipher is None:
        isbox, td0, td1, td2, td3, rk = _ISBOX, _TD0, _TD1, _TD2, _TD3, _DRK
    else:
        isbox, td0, td1, td2, td3, rk = cipher

    s0 = ((blk[0] << 24) | (blk[1] << 16) | (blk[2] << 8) | blk[3]) ^ rk[0]
    s1 = ((blk[4] << 24) | (blk[5] << 16) | (blk[6] << 8) | blk[7]) ^ rk[1]
    s2 = ((blk[8] << 24) | (blk[9] << 16) | (blk[10] << 8) | blk[11]) ^ rk[2]
    s3 = ((blk[12] << 24) | (blk[13] << 16) | (blk[14] << 8) | blk[15]) ^ rk[3]

    for r in range(4, 40, 4):
        t0 = td0[(s0 >> 24) & 0xFF] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ rk[r]
        t1 = td0[(s1 >> 24) & 0xFF] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ rk[r + 1]
        t2 = td0[(s2 >> 24) & 0xFF] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ rk[r + 2]
        t3 = td0[(s3 >> 24) & 0xFF] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ rk[r + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3

    w0 = ((isbox[(s0 >> 24) & 0xFF] << 24) | (isbox[(s3 >> 16) & 0xFF] << 16) | (isbox[(s2 >> 8) & 0xFF] << 8) | isbox[s1 & 0xFF]) ^ rk[40]
    w1 = ((isbox[(s1 >> 24) & 0xFF] << 24) | (isbox[(s0 >> 16) & 0xFF] << 16) | (isbox[(s3 >> 8) & 0xFF] << 8) | isbox[s2 & 0xFF]) ^ rk[41]
    w2 = ((isbox[(s2 >> 24) & 0xFF] << 24) | (isbox[(s1 >> 16) & 0xFF] << 16) | (isbox[(s0 >> 8) & 0xFF] << 8) | isbox[s3 & 0xFF]) ^ rk[42]
    w3 = ((isbox[(s3 >> 24) & 0xFF] << 24) | (isbox[(s2 >> 16) & 0xFF] << 16) | (isbox[(s1 >> 8) & 0xFF] << 8) | isbox[s0 & 0xFF]) ^ rk[43]

    return (
        w0.to_bytes(4, "big")
        + w1.to_bytes(4, "big")
        + w2.to_bytes(4, "big")
        + w3.to_bytes(4, "big")
    )


def solve(payload: bytes) -> bytes:
    """Return the decrypted payload matching ``reference_nfc.decrypt_payload``."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError("payload must be bytes-like")
    data = bytes(payload)
    n = len(data)
    if n < 32 or n % 8 != 0:
        raise ValueError("payload length must be >= 32 and a multiple of 8")

    out = bytearray(data)
    prev = _IV
    off = 0
    while off + 16 < n:
        blk = data[off : off + 16]
        dec = _aes_dec_block(blk)
        for i in range(16):
            out[off + i] = dec[i] ^ prev[i]
        prev = blk
        off += 160
    return bytes(out)

_KEY_CACHE: dict[bytes, tuple] = {bytes(_KEY): (_ISBOX, _TD0, _TD1, _TD2, _TD3, _DRK)}


def _cipher_for(key: bytes) -> tuple:
    key = bytes(key)
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    cipher = _KEY_CACHE.get(key)
    if cipher is None:
        cipher = _init_aes(key)
        _KEY_CACHE[key] = cipher
    return cipher


def decrypt_cbcs_region(
    region: bytes,
    *,
    key: bytes | None = None,
    iv: bytes | None = None,
) -> bytes:
    """Decrypt one cbcs protected range using AES-128-CBC, 1:9 pattern.

    The cbcs pattern starts at the first byte of the protected range and
    repeats every 160 bytes (16-byte encrypted block + 144 skipped bytes).
    CBC chaining advances across encrypted blocks.  A final complete 16-byte
    encrypted block is decrypted even when it ends exactly at ``len(region)``.
    """
    if not isinstance(region, (bytes, bytearray, memoryview)):
        raise TypeError("region must be bytes-like")
    data = bytes(region)
    use_key = _KEY if key is None else bytes(key)
    use_iv = _IV if iv is None else bytes(iv)
    if len(use_iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")
    cipher = _cipher_for(use_key)
    out = bytearray(data)
    prev = use_iv
    off = 0
    n = len(data)
    while off + 16 <= n:
        blk = data[off:off + 16]
        dec = _aes_dec_block(blk, cipher)
        for i in range(16):
            out[off + i] = dec[i] ^ prev[i]
        prev = blk
        off += 160
    return bytes(out)
