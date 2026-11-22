"""Closed form of the 90-byte input the KD deep stage consumes.

The deep stage reads exactly four regions; every other byte it sees is a
constant:

    MAT[0:16]   16 B   k2b ^ C_MAT                       key material
    MAT[16:64]  48 B   (plain[0x50:0x80] ^ 0x01) ^ K16    TLV tag 0x11
    MAT[64:67]   3 B   (plain[0x80:0x83] ^ 0x01) ^ K64    TLV tag 0x11
    B1[0:23]    23 B   (plain[0x23:0x3a] ^ 0x01) ^ K1     TLV tag 0x05

`plain` is the decoded TLV blob returned by :func:`misuzu.tag.unwrap` and
`k2b` is that block decrypted under IV2A, so all four regions follow from the content key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import tag as tagmod
from ..contentkey import ContentKey
from ..errors import TagError

__all__ = [
    "C_MAT",
    "C_BLK",
    "C_A",
    "K16",
    "K64",
    "K1",
    "DeepInputs",
    "from_unwrapped",
    "deep_inputs",
]

# Constant masks, recovered from the deep stage itself and verified on every
# fixture album (18/18) plus the probe material.
C_MAT = bytes.fromhex("fa1942e2dc4f1dbeff81643079eeae8b")
C_BLK = bytes.fromhex("4af72672b3ee41ae8f98dfebfca26e51")
C_A = bytes.fromhex("b0ee64906fa15c107019bbdb854cc0da")  # C_MAT == C_BLK ^ C_A
K16 = bytes.fromhex(
    "fe99f526893a4cd5b51df202129a9213"
    "9998b4ba502cef1687f6f2a527ba37ed"
    "126a294e781a33b049475804344498e6"
)
K64 = bytes.fromhex("8482be")
K1 = bytes.fromhex("c9d018095a85dc23820713c2264a8cac330453453a0169")

PLAIN_MIN = 0x83


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _unmask(chunk: bytes, mask: bytes) -> bytes:
    return _xor(bytes(b ^ 0x01 for b in chunk), mask)


@dataclass(frozen=True)
class DeepInputs:
    """The four variable regions of the deep stage, plus what produced them."""

    mat16: bytes
    mat16_67: bytes
    b1: bytes
    k2b: bytes
    plain: bytes
    tag: bytes

    def __post_init__(self) -> None:
        if len(self.mat16) != 16:
            raise TagError("mat16 must be 16 bytes, got %d" % len(self.mat16))
        if len(self.mat16_67) != 51:
            raise TagError("mat16_67 must be 51 bytes, got %d" % len(self.mat16_67))
        if len(self.b1) != 23:
            raise TagError("b1 must be 23 bytes, got %d" % len(self.b1))

    def regions(self):
        """Yield (label, bytes) in the order the stage reads them."""
        return (
            ("mat16", self.mat16),
            ("mat16_67", self.mat16_67),
            ("b1", self.b1),
        )

    def summary(self) -> str:
        return "tag=%s mat16=%s b1=%s" % (
            self.tag.hex(),
            self.mat16.hex(),
            self.b1.hex(),
        )


def from_unwrapped(unwrapped) -> DeepInputs:
    """Map a :class:`misuzu.tag.UnwrappedKey` onto the deep stage inputs."""
    plain = bytes(unwrapped.plain)
    if len(plain) < PLAIN_MIN:
        raise TagError(
            "decoded TLV payload is only %d bytes, need at least %d"
            % (len(plain), PLAIN_MIN)
        )
    mat16 = _xor(bytes(unwrapped.key3), C_MAT)
    mat16_67 = _unmask(plain[0x50:0x80], K16) + _unmask(plain[0x80:0x83], K64)
    b1 = _unmask(plain[0x23:0x3A], K1)
    return DeepInputs(
        mat16=mat16,
        mat16_67=mat16_67,
        b1=b1,
        k2b=bytes(unwrapped.key3),
        plain=plain,
        tag=bytes(unwrapped.tag),
    )


def deep_inputs(
    content_key,
    *,
    identity=None,
    key1: Optional[bytes] = None,
    tail1: Optional[bytes] = None,
    **identity_kwargs,
) -> DeepInputs:
    """content key (+ device identity) -> the deep stage input."""
    ck = ContentKey.parse(content_key)
    if key1 is None:
        ident = (
            identity
            if identity is not None
            else tagmod.DeviceIdentity.load(**identity_kwargs)
        )
        key1 = tagmod.derive_key1(ident, tail1=tail1)
    return from_unwrapped(tagmod.unwrap(ck, key1))
