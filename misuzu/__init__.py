"""Misuzu - derive Apple KD decryption templates from a content key.

One call does everything::

    import misuzu
    template = misuzu.build_template("probe.key", "device.arena").to_bytes()
    derived = misuzu.build_template("probe.key").to_bytes()  # arena from ck
    plaintext = misuzu.decrypt_template(template, sample)

The package is pure Python: no native libraries, no emulators, no subprocesses.
"""

from __future__ import annotations

from .arena import Arena
from .contentkey import ContentKey
from .deep import DeepInputs, deep_inputs, derive_arena
from .decode import decrypt_sample, decrypt_template, st_from_state
from .errors import (
    ArenaError,
    BandError,
    ContentKeyError,
    MisuzuError,
    TagError,
    TemplateError,
)
from .pipeline import (
    BuildResult,
    build_template,
    build_template_bytes,
)
from .video_hls import HlsSample, decrypt_hls_samples, decrypt_samples as decrypt_video_samples
from .video_kd_fast import derive_video_key, solve as solve_video_state
from .video_nfc_fast import decrypt_cbcs_region, solve as solve_nfc_payload
from .tag import (
    DeviceIdentity,
    derive_key1,
    derive_tag,
    k_to_tag,
    tag_to_k,
    unwrap,
    unwrap_video_persistent_key,
    UnwrappedVideoKey,
)
from .template import Template

__version__ = "1.2.0"

__all__ = [
    "Arena",
    "ArenaError",
    "BandError",
    "BuildResult",
    "ContentKey",
    "ContentKeyError",
    "DeepInputs",
    "DeviceIdentity",
    "MisuzuError",
    "TagError",
    "Template",
    "TemplateError",
    "build_template",
    "build_template_bytes",
    "decrypt_sample",
    "decrypt_template",
    "decrypt_video_samples",
    "solve_video_state",
    "derive_video_key",
    "solve_nfc_payload",
    "decrypt_cbcs_region",
    "decrypt_hls_samples",
    "HlsSample",
    "deep_inputs",
    "derive_arena",
    "derive_key1",
    "derive_tag",
    "k_to_tag",
    "st_from_state",
    "tag_to_k",
    "unwrap",
    "UnwrappedVideoKey",
    "unwrap_video_persistent_key",
    "__version__",
]
