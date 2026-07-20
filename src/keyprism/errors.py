"""Typed exceptions raised by keyprism.

Exception messages are deliberately static and never interpolate passphrases,
derived keys, plaintext, or encrypted slot contents.
"""


class KeyPrismError(Exception):
    """Base class for all keyprism-specific exceptions."""


class ConfigurationError(KeyPrismError):
    """Raised when container dimensions are invalid or unsupported."""


class ContainerFormatError(KeyPrismError):
    """Raised when serialized container framing is malformed or unsupported."""


class ContainerStateError(KeyPrismError):
    """Raised when an operation is not allowed in the container's current state."""


class InvalidPassphraseError(KeyPrismError):
    """Raised when a passphrase cannot safely be used by the API."""


class NoAvailableSlotError(ContainerStateError):
    """Raised when every writable slot has already been assigned."""


class PaddingError(KeyPrismError):
    """Raised when an authenticated slot contains invalid internal framing."""


class PlaintextTooLargeError(KeyPrismError):
    """Raised when plaintext does not fit in a fixed-size slot."""
