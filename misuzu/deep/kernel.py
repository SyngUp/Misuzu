"""Arena derivation backed by the bundled compiled kernel.

    from misuzu.deep import deep_inputs, derive_arena
    inputs = deep_inputs("probe.key")
    arena_bytes = derive_arena(inputs)

The kernel is plain Python shipped inside the package: no external data files,
no native library and no CPU emulator are involved.
"""

from __future__ import annotations

from ..errors import ArenaError

__all__ = ["DEFAULT_ENGINE", "ENGINES", "derive_arena"]

ENGINES = ("aot",)
DEFAULT_ENGINE = "aot"


def derive_arena(inputs, *, engine: str = DEFAULT_ENGINE) -> bytes:
    """Derive the 10,684-byte arena for a DeepInputs bundle.

    The engine name is validated so an unsupported selector fails loudly
    instead of silently falling back to the default.
    """
    if engine not in ENGINES:
        raise ArenaError(
            "unknown engine %r (expected one of %s)" % (engine, ", ".join(ENGINES))
        )
    from . import arena_kernel

    return arena_kernel.derive_arena_fast(inputs.mat16, inputs.mat16_67, inputs.b1)
