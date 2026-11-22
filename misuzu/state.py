"""State finalisation and template assembly constants.

The band program leaves almost the entire 0x2100-byte state in place; only
three fields are patched afterwards, and they are what makes the blob a usable
template:

* 0x1DE0  u64 constant 8,
* 0x1E78  the low byte of the interpreter pseudo-register v18,
* 0x1BF0  a context byte XOR 0x44, selected by ctx[0x0E].
"""

from __future__ import annotations

import struct

from .errors import MisuzuError

__all__ = ["ST_LEN", "CTX_LEN", "ST_MAGIC", "ST_V18_OFF", "ST_TABLE_OFF", "CTX_SELECTOR", "finalize_state"]

ST_LEN = 0x2100
CTX_LEN = 0x8000
ST_MAGIC = 8
ST_MAGIC_OFF = 0x1DE0
ST_V18_OFF = 0x1E78
ST_TABLE_OFF = 0x1BF0
CTX_SELECTOR = 0x4180
CTX_XOR = 0x44
CTX_INDEX_XOR = 0x23


def finalize_state(state: bytes, ctx: bytes, v18: int = 0) -> bytes:
    """Apply the three post-processing patches and return the final state."""
    st = bytearray(state)
    if len(st) != ST_LEN:
        raise MisuzuError("state must be %d bytes, got %d" % (ST_LEN, len(st)))
    if len(ctx) != CTX_LEN:
        raise MisuzuError("context must be %d bytes, got %d" % (CTX_LEN, len(ctx)))
    struct.pack_into("<Q", st, ST_MAGIC_OFF, ST_MAGIC)
    st[ST_V18_OFF] = v18 & 0xFF
    index = CTX_SELECTOR + ((ctx[0x0E] ^ CTX_INDEX_XOR) & 0xFF)
    st[ST_TABLE_OFF] = ctx[index] ^ CTX_XOR
    return bytes(st)
