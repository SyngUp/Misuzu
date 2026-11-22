"""The state program: (context, arena) -> 8,448-byte decryption state."""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import BandError
from .state_kernel import CTX_LEN, RBPS, ST_LEN
from .state_kernel import run_state as _run_state

__all__ = ["CTX_LEN", "RBPS", "ST_LEN", "BandRun", "run_state"]


@dataclass(frozen=True)
class BandRun:
    """The state bytes and the program's final dispatch value."""

    state: bytes
    v18: int = 0


def run_state(ctx: bytes, arena: bytes) -> BandRun:
    """Run the state program over one (context, arena) pair."""
    try:
        state, v18 = _run_state(ctx, arena)
    except (TypeError, ValueError) as exc:
        raise BandError(str(exc)) from exc
    return BandRun(state=state, v18=v18)
