"""kdContext construction: the 32 KiB table image the state program runs on.

The context is a fixed 32 KiB asset except for two regions:

* 0x0000..0x0010 - the album tag,
* 0x2EE0..0x2FE0 - a 256-byte S-box selected by the (r13, rax) pair the arena
  yields.

The pair is derived with two multiply-xor-shift obfuscations and reduced modulo
1027 (r13) and 1025 (rax).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from . import kdperm
from .errors import MisuzuError

__all__ = [
    "CTX_SIZE",
    "S1_OFF",
    "S1_LEN",
    "S1_CONST",
    "TABLE_OFFSETS",
    "ContextBundle",
    "load_template_ctx",
    "slice_tables",
    "mba1",
    "mba2",
    "pair_from_arena",
    "derive_s1",
    "build_ctx",
]

M32 = 0xFFFFFFFF
CTX_SIZE = 0x8000
S1_OFF = 0x2EE0
S1_LEN = 0x100
S1_CONST = 0x5E
PAIR_SALT = 0x7B8CFEAC

TABLE_OFFSETS = {
    "S29D0": 0x29D0,
    "S2AD0": 0x2AD0,
    "S2BD0": 0x2BD0,
    "S2CD0": 0x2CD0,
    "S2DD0": 0x2DD0,
    "S3840": 0x3840,
    "S4180": 0x4180,
    "S5300": 0x5300,
}

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
CTX_CONST_PATH = os.path.join(DATA_DIR, "ctx_const.bin")


def load_template_ctx() -> bytes:
    """Return a fresh mutable copy of the constant context image."""
    with open(CTX_CONST_PATH, "rb") as fh:
        data = fh.read()
    if len(data) != CTX_SIZE:
        raise MisuzuError(
            "ctx_const.bin must be %d bytes, got %d" % (CTX_SIZE, len(data))
        )
    return bytearray(data)


def slice_tables(ctx: bytes) -> dict:
    """Cut the eight 256-byte tables out of a context image."""
    return {name: bytes(ctx[off : off + 0x100]) for name, off in TABLE_OFFSETS.items()}


def mba1(a: int) -> int:
    return (a * 0x742E4AD9 - ((a * 0xE85C95B2) & 0x36A850C4) + 0x1B542862) & M32


def mba2(b: int) -> int:
    return (b * 0xE71CD9EB - ((b * 0xCE39B3D6) & 0xC1B1AD9C) + 0x60D8D6CE) & M32


def _fast_mod(value: int, multiplier: int, shift: int, modulus: int) -> int:
    """Reciprocal-multiply reduction, with an exact fallback correction."""
    quotient = (value * multiplier) >> shift
    rem = value - quotient * modulus
    while rem >= modulus:
        rem -= modulus
    while rem < 0:
        rem += modulus
    return rem


def pair_from_arena(slot_a: int, slot_b: int) -> tuple[int, int]:
    """Map the two arena words to the (r13, rax) selector pair."""
    v = (mba2(slot_b) ^ mba1(slot_a) ^ PAIR_SALT) & M32
    r13 = _fast_mod(v, 0xFF408F95, 42, 0x403)
    rax = _fast_mod(v, 0xFFC00FFD, 42, 1025)
    return r13, rax


def derive_s1(r13: int, rax: int, tables: dict) -> bytes:
    """Build the 256-byte per-key S-box from the permutation and S3840."""
    perm = kdperm.gen_rsi_perm(r13, rax, tables)
    table = tables["S3840"]
    return bytes(table[b ^ S1_CONST] for b in perm)


@dataclass(frozen=True)
class ContextBundle:
    """A finished context image plus the selector pair that produced it."""

    ctx: bytes
    r13: int
    rax: int
    tag: bytes

    @property
    def pair(self) -> tuple[int, int]:
        return (self.r13, self.rax)

    def __str__(self) -> str:
        return "ContextBundle(pair=(%d,%d), tag=%s)" % (self.r13, self.rax, self.tag.hex())


def build_ctx(tag: bytes, slot_a: int, slot_b: int) -> ContextBundle:
    """Assemble the context image for one (tag, arena pair)."""
    tag = bytes(tag)
    if len(tag) != 16:
        raise MisuzuError("tag must be 16 bytes, got %d" % len(tag))
    ctx = load_template_ctx()
    tables = slice_tables(ctx)
    r13, rax = pair_from_arena(slot_a, slot_b)
    s1 = derive_s1(r13, rax, tables)
    ctx[0:16] = tag
    ctx[S1_OFF : S1_OFF + S1_LEN] = s1
    return ContextBundle(ctx=bytes(ctx), r13=r13, rax=rax, tag=tag)
