"""Tag derivation: content key -> unwrapped K -> 16-byte tag.

The chain:

    SHA1_1 = SHA1(tail1 || cert_oid_part2)                  # 20 B
    KEY1   = SHA1(SEC16 || key1_salt_8B || SHA1_1)[0:16]    # 16 B
    p1     = AES-128-CBC-Dec(KEY1,  IV1,  body[0:448])       # 28 blocks
    key3   = AES-128-CBC-Dec(p1[432:448], IV2A, p1[0:16])    # 1 block
    plain  = AES-128-CBC-Dec(key3,  IV2B, p1[16:432])        # 26 blocks
    K      = plain[61:77]
    tag[i] = (K[i] - ((2 * K[i]) & 0x46) + 0x23) & 0xFF

Everything here is pure Python; the two-stage white-box PRF that yields
tail1 lives in :mod:misuzu.prf.
"""

from __future__ import annotations

import hashlib
import re
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass

from . import aes, prf
from .contentkey import ContentKey
from .errors import TagError

__all__ = [
    "SEC16",
    "IV1",
    "IV2A",
    "IV2B",
    "FAIRPLAY_CERT_OID_DER",
    "DeviceIdentity",
    "UnwrappedKey",
    "UnwrappedVideoKey",
    "extract_cert_oid",
    "derive_key1",
    "k_to_tag",
    "tag_to_k",
    "unwrap",
    "unwrap_video_persistent_key",
    "derive_tag",
]

# Fixed constants of the derivation.
SEC16 = bytes.fromhex("3698614a5c8133d892ef5da2c4b578df")
IV1 = bytes.fromhex("e4fb0362d65c695199176c5334409100")
IV2A = bytes.fromhex("97b800cd3169371853afe5c7ed14c874")
IV2B = bytes.fromhex("2b4489b87a404d08aab8c9142aaca2d4")

# FairPlay certificate extension OID 1.2.840.113635.100.6.13.1.3 (DER).
FAIRPLAY_CERT_OID_DER = bytes.fromhex("060b2a864886f76364060d0103")

@dataclass(frozen=True)
class DeviceIdentity:
    """The three pieces of key material the unwrap chain needs.

    ``key1_salt`` is the 8-byte salt at bytes 16..23 of the KEY1
    SHA-1 input. In libCoreLSKD.so it is a build-time constant (eight
    xor-immediate instructions in .text at 0x228c85..0x228ec2), not a value
    read from Settings.Secure.ANDROID_ID.
    """

    key1_salt: bytes
    device_id: bytes
    cert_part2: bytes

    def __post_init__(self) -> None:
        if len(self.key1_salt) != 8:
            raise TagError(
                "key1_salt must decode to 8 bytes, got %d" % len(self.key1_salt)
            )
        if not 8 <= len(self.device_id) <= 80:
            raise TagError(
                "device_id must be 8..80 bytes, got %d" % len(self.device_id)
            )
        if len(self.cert_part2) != 20:
            raise TagError(
                "cert OID part 2 must be 20 bytes, got %d" % len(self.cert_part2)
            )

    @classmethod
    def load(
        cls,
        key1_salt=None,
        device_id=None,
        cert_part2=None,
        cert_path=None,
    ) -> "DeviceIdentity":
        """Build an identity from explicit, caller-supplied device material.

        Nothing here has a default: the package intentionally carries no
        built-in device identity.  A borrowed or guessed key1_salt or
        certificate payload still produces a well-formed tag, just the wrong
        one, so every piece has to come from the device under test.
        """
        if device_id is None:
            raise TagError(
                "device_id is required (the device_infos string, 8..80 bytes); "
                "pass DeviceIdentity.load(device_id=...), or a whole identity "
                "with DeviceIdentity.from_json(path)"
            )
        if key1_salt is None:
            raise TagError("key1_salt is required (16 hex characters: bytes 16..23 of the "
                "KEY1 SHA-1 input)")
        if cert_part2 is None and cert_path is None:
            raise TagError(
                "certificate material is required: pass cert_part2 (20 bytes) "
                "or cert_path (a DER certificate carrying the FairPlay extension)"
            )
        if isinstance(key1_salt, str):
            aid = bytes.fromhex(key1_salt.strip())
        else:
            aid = bytes(key1_salt)
        if isinstance(device_id, str):
            dev = device_id.encode("ascii")
        else:
            dev = bytes(device_id)
        if cert_part2 is not None:
            oid = bytes(cert_part2)
        else:
            oid = extract_cert_oid(cert_path)
        return cls(key1_salt=aid, device_id=dev, cert_part2=oid)

    @classmethod
    def from_json(cls, source) -> "DeviceIdentity":
        """Load an identity from a JSON file, or from an already-parsed mapping.

        Accepted keys are key1_salt (hex), device_id (text) and either
        cert_oid (hex, optionally named cert_part2) or cert (a path to a DER
        certificate, resolved relative to the JSON file).
        """
        if isinstance(source, Mapping):
            data = dict(source)
            base = os.getcwd()
        elif isinstance(source, (str, os.PathLike)):
            with open(source, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            base = os.path.dirname(os.path.abspath(source))
        else:
            raise TagError("identity source must be a path or a mapping")
        if not isinstance(data, dict):
            raise TagError("identity file must contain a JSON object")
        cert = data.get("cert")
        cert_path = os.path.join(base, cert) if cert else None
        over = data.get("cert_oid", data.get("cert_part2"))
        return cls.load(
            key1_salt=data.get("key1_salt"),
            device_id=data.get("device_id"),
            cert_part2=bytes.fromhex(over) if isinstance(over, str) else over,
            cert_path=cert_path,
        )

    def to_json(self) -> dict:
        """The identity as a JSON-ready mapping (see from_json)."""
        return {
            "key1_salt": self.key1_salt.hex(),
            "device_id": self.device_id.decode("ascii", "replace"),
            "cert_oid": self.cert_part2.hex(),
        }


def extract_cert_oid(source) -> bytes:
    """Pull the 20-byte FairPlay extension payload out of a DER certificate."""
    if isinstance(source, (bytes, bytearray)):
        der = bytes(source)
    elif isinstance(source, os.PathLike) or isinstance(source, str):
        with open(source, "rb") as fh:
            der = fh.read()
    else:
        raise TagError("certificate must be DER bytes or a path")
    idx = der.rfind(FAIRPLAY_CERT_OID_DER)
    if idx < 0:
        raise TagError(
            "FairPlay cert OID 1.2.840.113635.100.6.13.1.3 not found"
        )
    p = idx + len(FAIRPLAY_CERT_OID_DER)
    if der[p] == 0x01 and der[p + 1] == 0x01:
        p += 3  # skip the X.509 Extension.critical BOOLEAN
    if der[p] != 0x04:
        raise TagError(
            "expected OCTET STRING (0x04) after the OID, got 0x%02x" % der[p]
        )
    ext_len = der[p + 1]
    value = der[p + 2 : p + 2 + ext_len]
    if len(value) < 21:
        raise TagError("certificate extension payload too short: %d" % len(value))
    return value[1:21]


def derive_key1(identity: DeviceIdentity, tail1: bytes | None = None) -> bytes:
    """Derive the 16-byte AES key that unwraps the CKC payload."""
    if tail1 is None:
        tail1 = prf.derive_tail1(identity.device_id)
    sha1_1 = hashlib.sha1(tail1 + identity.cert_part2).digest()
    return hashlib.sha1(SEC16 + identity.key1_salt + sha1_1).digest()[:16]


def k_to_tag(k: bytes) -> bytes:
    """Map the unwrapped 16-byte key to its on-wire tag."""
    return bytes((b - ((2 * b) & 0x46) + 0x23) & 0xFF for b in k)


def tag_to_k(tag: bytes) -> bytes:
    """Invert :func:k_to_tag."""
    inv = {(b - ((2 * b) & 0x46) + 0x23) & 0xFF: b for b in range(256)}
    return bytes(inv[b] for b in tag)


@dataclass(frozen=True)
class UnwrappedKey:
    """Every intermediate of the unwrap chain, kept for auditing."""

    key1: bytes
    stage1: bytes
    key2: bytes
    key3: bytes
    plain: bytes
    key: bytes
    tag: bytes
    skd_uri: str


def unwrap(ck: ContentKey, key1: bytes) -> UnwrappedKey:
    """Run the three CBC passes and return all intermediates."""
    ck = ContentKey.parse(ck)
    if len(key1) != 16:
        raise TagError("KEY1 must be 16 bytes, got %d" % len(key1))
    body = ck.body
    stage1 = aes.cbc_decrypt(key1, IV1, body)
    key2 = stage1[432:448]
    key3 = aes.cbc_decrypt(key2, IV2A, stage1[0:16])
    plain = aes.cbc_decrypt(key3, IV2B, stage1[16:432])
    key = plain[61:77]
    tag = k_to_tag(key)
    skd_pos = plain.find(b"skd://")
    if skd_pos >= 0:
        skd_uri = plain[skd_pos : skd_pos + 64].split(b"\x00", 1)[0].decode(
            "ascii", "replace"
        )
    else:
        skd_uri = ""
    return UnwrappedKey(
        key1=key1,
        stage1=stage1,
        key2=key2,
        key3=key3,
        plain=plain,
        key=key,
        tag=tag,
        skd_uri=skd_uri,
    )


@dataclass(frozen=True)
class UnwrappedVideoKey:
    """Every intermediate of the extended 820-byte video persistent-key unwrap."""

    key1: bytes
    stage1: bytes
    key2: bytes
    key3: bytes
    plain: bytes
    skd_uri: str


def unwrap_video_persistent_key(content_key: bytes, key1: bytes) -> UnwrappedVideoKey:
    """Unwrap an 820-byte video persistent key (``00050330``) with ``KEY1``.

    This is the same three-pass AES-128-CBC construction as the 452-byte
    content key, generalized to 51 blocks: the 816-byte body decrypts to
    ``stage1``; its last block is ``key2``; ``key3`` is the CBC decrypt of the
    first block under ``key2``/``IV2A``; and the 784-byte TLV payload is the
    CBC decrypt of ``stage1[16:-16]`` under ``key3``/``IV2B``.
    """
    raw = bytes(content_key)
    key = bytes(key1)
    if len(key) != 16:
        raise TagError("KEY1 must be 16 bytes, got %d" % len(key))
    if len(raw) != 820 or raw[:4] != b"\x00\x05\x03\x30":
        raise TagError(
            "video persistent key must be 820 bytes with header 00050330, got %d bytes"
            % len(raw)
        )
    stage1 = aes.cbc_decrypt(key, IV1, raw[4:])
    key2 = stage1[-16:]
    key3 = aes.cbc_decrypt(key2, IV2A, stage1[:16])
    plain = aes.cbc_decrypt(key3, IV2B, stage1[16:-16])
    match = re.search(rb"skd://[\x21-\x7e]+", plain)
    skd_uri = match.group(0).decode("ascii", "replace") if match else ""
    return UnwrappedVideoKey(
        key1=key,
        stage1=stage1,
        key2=key2,
        key3=key3,
        plain=plain,
        skd_uri=skd_uri,
    )


def derive_tag(
    ck,
    identity: DeviceIdentity | None = None,
    key1: bytes | None = None,
    tail1: bytes | None = None,
    **identity_kwargs,
) -> bytes:
    """content key (+ explicit device identity, or a ready key1) -> 16-byte tag."""
    ck = ContentKey.parse(ck)
    if key1 is None:
        ident = identity if identity is not None else DeviceIdentity.load(**identity_kwargs)
        key1 = derive_key1(ident, tail1=tail1)
    return unwrap(ck, key1).tag
