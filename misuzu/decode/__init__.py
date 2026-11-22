"""Pure Python decoder: a template (ctx + state + header) decrypts a sample.

The four round functions implement the KD decoder body: the whole chain
reproduces the reference decoder byte for byte.  Only the wiring lives here:
how the template pieces feed the rounds.

A template is self contained.  Given ``ctx`` (32 KiB), ``state`` (8448 B) and
the five header words, decoding a 16-byte block needs nothing else::

    st = st_from_state(state)
    plaintext = decrypt_sample(ctx, st, ciphertext, header_to_r1_entry(header))
"""

from __future__ import annotations

import struct
from typing import Dict, Mapping, Optional, Sequence

from . import round1_mid as R1MID
from . import round1_tail as R1TAIL
from .round2_port import (
    B0,
    B1,
    B2,
    HB,
    T2ff0,
    T3950,
    T46a0,
    T4ac0,
    T4,
    round2_sub6400,
    u32,
)
from .round3_port import round3_sub8000

__all__ = [
    "BLOCK",
    "CTX_BASE",
    "DEFAULT_R1_ENTRY",
    "RBP",
    "decrypt_block",
    "decrypt_sample",
    "decrypt_template",
    "header_to_r1_entry",
    "st_from_state",
]

BLOCK = 16
SLOT_SPAN = 0x2000
CTX_BASE = 0x800000002DF0
RBP = 0x80000000D810

CTX_OFFSET = 0x0030
CTX_LEN = 0x8000
STATE_OFFSET = 0x8030
ST_LEN = 0x2100
HEADER_OFFSET = 0x0008

DEFAULT_R1_ENTRY: Dict[str, int] = {
    "rdx": 0x2EF0,
    "rcx": 0x0081,
    "rax": 0x0081,
    "r9": CTX_BASE,
    "rbp": RBP,
}


def st_from_state(state: bytes) -> Dict[int, int]:
    """Unpack the 0x2100-byte state frame into the dict the rounds use.

    The frame stores the slots in reverse: slot ``off`` lives at byte
    ``((0x2000 - off) & 0x1FFF) & ~3``, little endian.
    """
    if len(state) < SLOT_SPAN:
        raise ValueError("state must be at least %d bytes, got %d" % (SLOT_SPAN, len(state)))
    slots: Dict[int, int] = {}
    for off in range(0, SLOT_SPAN, 4):
        index = ((SLOT_SPAN - off) & 0x1FFF) & ~3
        slots[off] = int.from_bytes(state[index:index + 4], "little")
    return slots


def header_to_r1_entry(header: Sequence[int]) -> Dict[str, int]:
    """Map the template header (rcx, rax, rdx, r9, rbp) onto round-one inputs."""
    values = list(header) + [0, 0, 0, 0, 0]
    return {
        "rcx": values[0] & 0xFFFFFFFFFFFFFFFF,
        "rax": values[1] & 0xFFFFFFFFFFFFFFFF,
        "rdx": values[2] & 0xFFFFFFFFFFFFFFFF,
        "r9": values[3] & 0xFFFFFFFFFFFFFFFF,
        "rbp": values[4] & 0xFFFFFFFFFFFFFFFF,
    }


def decrypt_block(
    ctx: bytes,
    st: Dict[int, int],
    ciphertext: bytes,
    index: int,
    r1_entry: Optional[Mapping[str, int]] = None,
) -> bytes:
    """Decrypt one 16-byte block in place, advancing ``st`` for the next one."""
    entry = DEFAULT_R1_ENTRY if r1_entry is None else r1_entry
    regs = {
        "rdi": 0x1EB2C6B4 ^ (index << 4),
        "rsi": 0x8 + index * BLOCK,
        "rdx": entry["rdx"],
        "rcx": entry["rcx"],
        "r9": entry["r9"],
        "rax": entry["rax"],
        "rbx": 0,
        "r8": 0,
        "r10": 0,
        "r11": 0,
        "r12": 0,
        "r13": 0,
        "r14": 0,
        "r15": 0,
        "rbp": entry["rbp"],
    }
    mid = R1MID.round1_mid(ctx, st, ciphertext, regs)
    tail = R1TAIL.round1_tail(
        ctx,
        st,
        mid["rax"],
        mid["r13"] & 0xFF,
        mid["r15"] & 0xFF,
        mid["r8"] & 0xFF,
        mid["r14"] & 0xFF,
    )
    st2, ck2, cur = round2_sub6400(
        ctx,
        st,
        tail["rdi"],
        tail["rsi"],
        tail["rdx"],
        tail["rcx"],
        tail["r8"],
        tail["r9"],
        tail["rax"],
        tail["rbx"],
        tail["r10"],
        tail["r11"],
        tail["r13"],
        tail["r14"],
        tail["r15"],
        0,
    )
    cp12 = ck2["cp12"]
    r8p = cp12.get(0x290, 0) ^ st2.get(0x5B8, 0) ^ cp12.get(0x250, 0)
    v6 = (
        T4(ctx, T46a0, u32(st2.get(0x390, 0)) ^ 0x2B)
        ^ u32(st2.get(0x5F0, 0))
        ^ T4(ctx, T4ac0, HB(r8p) ^ 0x29)
        ^ T4(ctx, T2ff0, B2(st2.get(0x298, 0)) ^ 0xD6)
    )
    v9 = (
        T4(ctx, T4ac0, cp12.get(0x48, 0))
        ^ u32(st2.get(0x540, 0))
        ^ T4(ctx, T2ff0, B2(cur["v171"]) ^ 0x69)
    )
    v11 = (
        T4(ctx, T3950, B0(st2.get(0x298, 0)) ^ 0x57)
        ^ u32(st2.get(0x538, 0))
        ^ T4(ctx, T46a0, B1(r8p) ^ 0x2F)
    )
    out_st, vals = round3_sub8000(
        ctx,
        st2,
        st2.get(0x270, 0),
        cur["v189"],
        B0(r8p),
        (r8p >> 16) & 0xFFFF,
        st2.get(0x280, 0),
        v6,
        B2(r8p),
        v9,
        B0(cur["v187"]),
        v11,
        cur["v189"],
    )
    plain = vals["pt"]
    base = min(plain.keys())
    block = bytes(plain.get(base + i, 0) for i in range(BLOCK))
    st[0x108] = out_st.get(0x180, 0)
    st[0x220] = st.get(0x220, 0) + BLOCK
    return block


def decrypt_sample(
    ctx: bytes,
    st: Dict[int, int],
    ciphertext: bytes,
    r1_entry: Optional[Mapping[str, int]] = None,
) -> bytes:
    """Decrypt a whole sample, chaining the per-block state updates."""
    if len(ciphertext) % BLOCK:
        raise ValueError("ciphertext must be a multiple of %d bytes" % BLOCK)
    out = bytearray()
    for index in range(len(ciphertext) // BLOCK):
        out += decrypt_block(ctx, st, ciphertext, index, r1_entry)
    return bytes(out)


def split_template(blob: bytes):
    """Extract (ctx, state, header) from a serialised template."""
    if len(blob) < STATE_OFFSET + ST_LEN:
        raise ValueError("template too short: %d bytes" % len(blob))
    ctx = bytes(blob[CTX_OFFSET:CTX_OFFSET + CTX_LEN])
    state = bytes(blob[STATE_OFFSET:STATE_OFFSET + ST_LEN])
    header = struct.unpack_from("<5Q", blob, HEADER_OFFSET)
    return ctx, state, header


def decrypt_template(blob: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a sample straight from a serialised template."""
    ctx, state, header = split_template(blob)
    return decrypt_sample(ctx, st_from_state(state), ciphertext, header_to_r1_entry(header))
