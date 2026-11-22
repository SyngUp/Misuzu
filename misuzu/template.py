"""The 41,264-byte template blob.

Layout, byte for byte:

    0x0000  8   magic b"TMPL0001"
    0x0008  40  five little-endian u64 header words (rcx, rax, rdx, r9, rbp)
    0x0030  32768  the kdContext image, whose first 16 bytes are the tag
    0x8030  8448   the decryption state

The two live header words are chosen from the finished state and context:
rcx = state[0x1C60] and rax = ctx[0x2EE0 + state[0x1960]].
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .errors import TemplateError

__all__ = [
    "Template",
    "MAGIC",
    "TAG_OFF",
    "CTX_OFF",
    "CTX_LEN",
    "STATE_OFF",
    "ST_LEN",
    "TOTAL_LEN",
    "HEADER_NAMES",
    "compute_header",
]

MAGIC = b"TMPL0001"
HEADER_OFF = 0x08
HEADER_LEN = 40
TAG_OFF = 0x30
CTX_OFF = TAG_OFF
CTX_LEN = 0x8000
STATE_OFF = CTX_OFF + CTX_LEN  # 0x8030
ST_LEN = 0x2100
TOTAL_LEN = STATE_OFF + ST_LEN  # 41264

HEADER_NAMES = ("rcx", "rax", "rdx", "r9", "rbp")

S1_OFF = 0x2EE0
ST_RCX_OFF = 0x1C60
ST_SELECT_OFF = 0x1960


def compute_header(ctx: bytes, state: bytes) -> tuple[int, int, int, int, int]:
    """Derive the five header words from a finished (ctx, state) pair."""
    rcx = struct.unpack_from("<Q", state, ST_RCX_OFF)[0]
    index = S1_OFF + (state[ST_SELECT_OFF] & 0xFF)
    rax = ctx[index]
    return (rcx, rax, 0x40, 0, 0)


@dataclass(frozen=True)
class Template:
    """A parsed or freshly built template."""

    ctx: bytes
    state: bytes
    header: tuple[int, int, int, int, int] = field(default=(0, 0, 0x40, 0, 0))

    def __post_init__(self) -> None:
        ctx = bytes(self.ctx)
        state = bytes(self.state)
        if len(ctx) != CTX_LEN:
            raise TemplateError("context must be %d bytes, got %d" % (CTX_LEN, len(ctx)))
        if len(state) != ST_LEN:
            raise TemplateError("state must be %d bytes, got %d" % (ST_LEN, len(state)))
        object.__setattr__(self, "ctx", ctx)
        object.__setattr__(self, "state", state)
        object.__setattr__(self, "header", tuple(int(x) for x in self.header))

    @classmethod
    def build(cls, ctx: bytes, state: bytes) -> "Template":
        """Assemble a template, computing the header from its payload."""
        return cls(ctx=bytes(ctx), state=bytes(state), header=compute_header(ctx, state))

    @classmethod
    def parse(cls, data: bytes) -> "Template":
        """Parse a serialised template, validating magic and length."""
        blob = bytes(data)
        if len(blob) != TOTAL_LEN:
            raise TemplateError(
                "template must be %d bytes, got %d" % (TOTAL_LEN, len(blob))
            )
        if blob[:8] != MAGIC:
            raise TemplateError(
                "bad template magic %r (want %r)" % (blob[:8], MAGIC)
            )
        header = struct.unpack_from("<5Q", blob, HEADER_OFF)
        return cls(
            ctx=blob[CTX_OFF:STATE_OFF],
            state=blob[STATE_OFF:TOTAL_LEN],
            header=header,
        )

    @classmethod
    def from_file(cls, path) -> "Template":
        with open(path, "rb") as fh:
            return cls.parse(fh.read())

    def to_bytes(self) -> bytes:
        return (
            MAGIC
            + struct.pack("<5Q", *self.header)
            + self.ctx
            + self.state
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt a sample with this template, in pure Python."""
        from .decode import decrypt_template

        return decrypt_template(self.to_bytes(), ciphertext)

    @property
    def tag(self) -> bytes:
        """The 16-byte album tag stored at the head of the context."""
        return self.ctx[0:16]

    def header_dict(self) -> dict:
        return dict(zip(HEADER_NAMES, self.header))

    def summary(self) -> str:
        return (
            "tag=%s rcx=0x%016x rax=0x%02x ctx=%d state=%d total=%d"
            % (
                self.tag.hex(),
                self.header[0],
                self.header[1],
                len(self.ctx),
                len(self.state),
                len(self.to_bytes()),
            )
        )

    def __len__(self) -> int:
        return TOTAL_LEN
