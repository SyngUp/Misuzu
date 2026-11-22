"""The end-to-end Misuzu pipeline: content key + arena -> template.

This module is the only place that wires the stages together:

    ContentKey --> tag.derive_tag  (tail1 PRF + AES unwrap + g)  --> 16-byte tag
    Arena      --> ctx.build_ctx   (mba pair -> S-box)          --> 32 KiB ctx
    (ctx, arena) --> band.run_state                             --> 0x2100 state
    (ctx, state) --> state.finalize_state + Template.build      --> 41264 B blob

An arena can be supplied by the caller or derived from the content key
(:meth:misuzu.Arena.from_content_key), which replays the captured deep stage.

A finished template is self contained: the decode package turns it back into
plaintext.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from . import ctx as ctxmod
from . import state as statemod
from . import tag as tagmod
from .arena import Arena
from .contentkey import ContentKey
from .errors import MisuzuError
from .template import Template

__all__ = [
    "BuildResult",
    "build_template",
    "build_template_bytes",
]

@dataclass(frozen=True)
class BuildResult:
    """A finished template together with the material that produced it."""

    template: Template
    tag: bytes
    key1: bytes
    pair: Tuple[int, int]
    derived_arena: bool = False

    def to_bytes(self) -> bytes:
        return self.template.to_bytes()

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.template.decrypt(ciphertext)

    def summary(self) -> str:
        origin = "derived arena" if self.derived_arena else "given arena"
        return "pair=(%d,%d) %s (%s)" % (
            self.pair[0], self.pair[1], self.template.summary(), origin
        )


def build_template(
    content_key,
    arena=None,
    *,
    tag: Optional[bytes] = None,
    identity=None,
    key1: Optional[bytes] = None,
    tail1: Optional[bytes] = None,
    **identity_kwargs,
) -> BuildResult:
    """Run every stage and return the assembled template.

    ``tag`` bypasses tag derivation entirely, which is useful when the album
    tag is already known from another source.

    The arena may be an Arena, a raw 10684-byte image, or None. With None the
    deep stage derives it from the content key in about 3 ms.
    """
    ck = ContentKey.parse(content_key)
    derived = arena is None
    if derived:
        arena = Arena.from_content_key(
            ck,
            identity=identity,
            key1=key1 if key1 and len(key1) == 16 else None,
            tail1=tail1,
            **identity_kwargs,
        )
    elif not isinstance(arena, Arena):
        arena = Arena.from_bytes(arena)

    if tag is not None:
        tag = bytes(tag)
        if len(tag) != 16:
            raise MisuzuError("tag must be 16 bytes, got %d" % len(tag))
        key1 = key1 if key1 is not None else b""
    else:
        if key1 is None:
            ident = (
                identity
                if identity is not None
                else tagmod.DeviceIdentity.load(**identity_kwargs)
            )
            key1 = tagmod.derive_key1(ident, tail1=tail1)
        tag = tagmod.derive_tag(ck, key1=key1)

    bundle = ctxmod.build_ctx(tag, *arena.pair)
    run = ctxmod_run(bundle.ctx, arena.raw)
    final_state = statemod.finalize_state(run.state, bundle.ctx, run.v18)
    template = Template.build(bundle.ctx, final_state)
    return BuildResult(
        template=template,
        tag=tag,
        key1=key1,
        pair=bundle.pair,
        derived_arena=derived,
    )


def ctxmod_run(ctx: bytes, arena: bytes):
    """Indirection kept separate so the band dependency stays lazy."""
    from .band import run_state

    return run_state(ctx, arena)


def build_template_bytes(content_key, arena, **kwargs) -> bytes:
    """Convenience wrapper returning the serialised template."""
    return build_template(content_key, arena, **kwargs).to_bytes()
