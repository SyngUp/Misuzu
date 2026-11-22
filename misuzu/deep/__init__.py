"""Deep stage: content key -> 10,684-byte kdContext arena.

    from misuzu.deep import deep_inputs, derive_arena
    inputs = deep_inputs("probe.key")
    arena_bytes = derive_arena(inputs)

deep_inputs is pure arithmetic on the content key.  derive_arena evaluates the
bundled compiled kernel (about 3 ms) with no external data, native code or
emulator.
"""

from __future__ import annotations

from .inputs import C_A, C_BLK, C_MAT, K1, K16, K64, DeepInputs, deep_inputs, from_unwrapped
from .kernel import DEFAULT_ENGINE, ENGINES, derive_arena

__all__ = [
    "C_A",
    "C_BLK",
    "C_MAT",
    "DEFAULT_ENGINE",
    "DeepInputs",
    "ENGINES",
    "K1",
    "K16",
    "K64",
    "deep_inputs",
    "derive_arena",
    "from_unwrapped",
]
