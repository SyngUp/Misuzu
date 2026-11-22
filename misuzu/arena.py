"""The KD arena image (10684 bytes) and its two meaningful slots.

Only two little-endian u32 words inside the arena actually influence the
derivation; every other byte is read back unchanged by the band program. The
pair (word at 0x18F0, word at 0x12C) is what selects the per-key S-box, so an
8-byte seed is enough to describe a device.

The image is not shipped data: :meth:`Arena.from_content_key` derives it
from a content key with the bundled AOT kernel (about 3 ms).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from .errors import ArenaError

__all__ = ["Arena", "ARENA_SIZE", "SLOT_A", "SLOT_B"]

ARENA_SIZE = 0x29BC  # 10684 bytes
SLOT_A = 0x18F0      # feeds the r13 selector
SLOT_B = 0x012C      # feeds the rax selector


@dataclass(frozen=True)
class Arena:
    """A validated KD arena image."""

    raw: bytes

    def __post_init__(self) -> None:
        raw = bytes(self.raw)
        if len(raw) != ARENA_SIZE:
            raise ArenaError(
                "arena must be %d bytes, got %d" % (ARENA_SIZE, len(raw))
            )
        object.__setattr__(self, "raw", raw)

    @classmethod
    def from_bytes(cls, data: bytes) -> "Arena":
        return cls(bytes(data))

    @classmethod
    def from_file(cls, path) -> "Arena":
        with open(os.fspath(path), "rb") as fh:
            return cls(fh.read())

    @classmethod
    def from_content_key(
        cls,
        content_key,
        *,
        identity=None,
        key1=None,
        tail1=None,
        **identity_kwargs,
    ) -> "Arena":
        """Derive the arena from a content key.

        The arena is not shipped data: it follows from the content key.  The
        bundled kernel derives it in about 3 ms and needs no extra data.
        """
        from .deep import deep_inputs, derive_arena

        inputs = deep_inputs(
            content_key,
            identity=identity,
            key1=key1,
            tail1=tail1,
            **identity_kwargs,
        )
        return cls(derive_arena(inputs))

    @classmethod
    def from_pair(cls, slot_a: int, slot_b: int) -> "Arena":
        """Synthesise a minimal arena from the two significant words."""
        image = bytearray(ARENA_SIZE)
        struct.pack_into("<I", image, SLOT_A, slot_a & 0xFFFFFFFF)
        struct.pack_into("<I", image, SLOT_B, slot_b & 0xFFFFFFFF)
        return cls(bytes(image))

    @classmethod
    def from_seed(cls, seed: bytes) -> "Arena":
        """Build an arena from an 8-byte seed (first word, then second)."""
        seed = bytes(seed)
        if len(seed) != 8:
            raise ArenaError("arena seed must be 8 bytes, got %d" % len(seed))
        a, b = struct.unpack("<II", seed)
        return cls.from_pair(a, b)

    @classmethod
    def from_seed_hex(cls, text: str) -> "Arena":
        try:
            return cls.from_seed(bytes.fromhex(text.strip()))
        except ValueError as exc:
            raise ArenaError("arena seed is not valid hex: %s" % exc) from exc

    @property
    def slot_a(self) -> int:
        return struct.unpack_from("<I", self.raw, SLOT_A)[0]

    @property
    def slot_b(self) -> int:
        return struct.unpack_from("<I", self.raw, SLOT_B)[0]

    @property
    def pair(self) -> tuple[int, int]:
        return (self.slot_a, self.slot_b)

    def seed(self) -> bytes:
        return struct.pack("<II", self.slot_a, self.slot_b)

    def __len__(self) -> int:
        return len(self.raw)

    def __str__(self) -> str:
        return "Arena(a=0x%08x, b=0x%08x)" % self.pair
