"""Public API for the keyprism package."""

from . import errors
from .container import Container
from .errors import (
    ConfigurationError,
    ContainerFormatError,
    ContainerStateError,
    InvalidPassphraseError,
    KeyPrismError,
    NoAvailableSlotError,
    PaddingError,
    PlaintextTooLargeError,
)

__all__ = [
    "ConfigurationError",
    "Container",
    "ContainerFormatError",
    "ContainerStateError",
    "KeyPrismError",
    "InvalidPassphraseError",
    "NoAvailableSlotError",
    "PaddingError",
    "PlaintextTooLargeError",
    "errors",
]

__version__ = "0.1.0"
