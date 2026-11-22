"""Exception hierarchy for misuzu."""


class MisuzuError(Exception):
    """Base class for every error raised by the package."""


class ContentKeyError(MisuzuError):
    """The supplied content key is malformed or of the wrong size."""


class ArenaError(MisuzuError):
    """The supplied KD arena image cannot be used."""


class TagError(MisuzuError):
    """Tag derivation failed (bad certificate, wrong key material, ...)."""


class BandError(MisuzuError):
    """The band interpreter could not evaluate the state program."""


class TemplateError(MisuzuError):
    """The template blob is malformed or fails its structural checks."""
