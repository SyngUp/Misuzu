"""KD permutation core used to derive the per-key S-box.

f_init and round_step are the byte-mixing rounds; eleven of them are applied
per index to build the 256-byte permutation consumed by the S1 table lookup.
"""

from __future__ import annotations

from .errors import MisuzuError

__all__ = ["f_init", "round_step", "gen_rsi_perm", "ROUNDS", "REQUIRED_TABLES"]

ROUNDS = range(0xA, -1, -1)
REQUIRED_TABLES = ("S29D0", "S2AD0", "S2BD0", "S2CD0", "S3840")


def f_init(rdi_low: int) -> int:
    """Initial per-index accumulator seed."""
    cl = (2 * rdi_low + 0xFE) & 0xFF
    cl &= 0xBC
    return (rdi_low - cl + 0xDD) & 0xFF


def round_step(rsi: int, cl: int, r13: int, r15: int, T) -> int:
    """One mixing round; T is a mapping of the five 256-byte tables."""
    eax = rsi & 0xFF
    rdi = eax ^ 0xC1
    esi = (1 << cl) & 0xFFFFFFFF
    esi = (esi - ((2 * esi) & 0xF0CE1E3A) + 0x78670F1D) & 0xFFFFFFFF
    edx = T["S2CD0"][rdi & 0xFF]
    rax = eax ^ 0x6E
    esi = (esi ^ 0xF1D) & 0xFFFFFFFF
    edi = esi & r13
    ebx = (2 * edi) & 0xFBF3B50C
    dl = (edx ^ 0x75) & 0xFF
    eax2 = T["S2BD0"][rax & 0xFF]
    al2 = (eax2 ^ 0xF7) & 0xFF
    esi2 = esi & r15
    r9d = (2 * esi2) & 0x4A8B2102
    edx2 = al2 if edi == ebx else dl
    edx3 = T["S2AD0"][(edx2 ^ 0x42) & 0xFF]
    eax3 = T["S29D0"][(edx2 ^ 0xEE) & 0xFF]
    al3 = (eax3 ^ 0x77) & 0xFF
    dl4 = (edx3 ^ 0xD7) & 0xFF
    return al3 if esi2 == r9d else dl4


def gen_rsi_perm(r13: int, r15: int, T) -> bytes:
    """Build the 256-byte permutation for one (r13, r15) key pair."""
    missing = [name for name in REQUIRED_TABLES if name not in T]
    if missing:
        raise MisuzuError("missing KD tables: %s" % ", ".join(missing))
    perm = bytearray(256)
    for i in range(256):
        rsi = f_init((0x81 + i) & 0xFF)
        for cl in ROUNDS:
            rsi = round_step(rsi, cl, r13, r15, T)
        perm[i] = rsi & 0xFF
    return bytes(perm)
