"""The Apple content key (persistentKey) container.

Layout of the 452-byte blob, verified across every fixture in the corpus::

    0x000  2   format tag, always b"\\x00\\x05"
    0x002  2   big-endian payload length, always 0x01c0 (448)
    0x004  448 CKC payload, 28 AES blocks

The payload is not self-describing: its meaning depends on the device key
material (Android ID, device serial and the FairPlay certificate extension)
that was used to wrap it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from dataclasses import dataclass

from .errors import ContentKeyError

__all__ = ["ContentKey", "MAGIC", "HEADER_LEN", "BODY_LEN", "TOTAL_LEN"]

MAGIC = b"\x00\x05"
HEADER_LEN = 4
BODY_LEN = 448
TOTAL_LEN = HEADER_LEN + BODY_LEN  # 452


@dataclass(frozen=True)
class ContentKey:
    """An immutable, validated 452-byte content key."""

    raw: bytes

    def __post_init__(self) -> None:
        raw = bytes(self.raw)
        if len(raw) != TOTAL_LEN:
            raise ContentKeyError(
                "content key must be %d bytes, got %d" % (TOTAL_LEN, len(raw))
            )
        object.__setattr__(self, "raw", raw)
        if raw[:2] != MAGIC:
            raise ContentKeyError(
                "unexpected content key magic %s (want %s)"
                % (raw[:2].hex(), MAGIC.hex())
            )
        declared = int.from_bytes(raw[2:4], "big")
        if declared != BODY_LEN:
            raise ContentKeyError(
                "content key declares a %d-byte payload, expected %d"
                % (declared, BODY_LEN)
            )

    @classmethod
    def from_bytes(cls, data: bytes) -> "ContentKey":
        """Parse raw binary bytes."""
        return cls(bytes(data))

    @classmethod
    def from_base64(cls, text) -> "ContentKey":
        """Parse a base64 text form, tolerant of whitespace."""
        if isinstance(text, bytes):
            try:
                text = text.decode("ascii", "strict")
            except UnicodeDecodeError as exc:
                raise ContentKeyError(
                    "content key is neither raw bytes nor base64 text"
                ) from exc
        compact = "".join(text.split())
        padded = compact + "=" * (-len(compact) % 4)
        try:
            data = base64.b64decode(padded, validate=False)
        except (binascii.Error, ValueError) as exc:
            raise ContentKeyError("content key is not valid base64: %s" % exc) from exc
        return cls(data)

    @classmethod
    def parse(cls, obj) -> "ContentKey":
        """Accept another instance, raw bytes, base64 text or a path."""
        if isinstance(obj, ContentKey):
            return obj
        if isinstance(obj, (bytes, bytearray)):
            data = bytes(obj)
            if len(data) == TOTAL_LEN:
                return cls(data)
            return cls.from_base64(data)
        if not isinstance(obj, str):
            raise ContentKeyError(
                "cannot interpret %s as a content key" % type(obj).__name__
            )
        if os.path.exists(obj):
            with open(obj, "rb") as fh:
                data = fh.read()
            try:
                return cls(data)
            except ContentKeyError:
                return cls.from_base64(data)
        return cls.from_base64(obj)

    @property
    def body(self) -> bytes:
        """The 448-byte wrapped payload."""
        return self.raw[HEADER_LEN:TOTAL_LEN]

    @property
    def declared_length(self) -> int:
        return int.from_bytes(self.raw[2:4], "big")

    @property
    def key_id(self) -> bytes:
        """A stable 16-byte identifier for this key (does not reveal it)."""
        return hashlib.sha256(self.raw).digest()[:16]

    def to_base64(self) -> str:
        return base64.b64encode(self.raw).decode("ascii")

    def __bytes__(self) -> bytes:
        return self.raw

    def __len__(self) -> int:
        return len(self.raw)

    def __str__(self) -> str:
        return "ContentKey(%s, %d bytes)" % (self.key_id.hex()[:16], len(self.raw))
