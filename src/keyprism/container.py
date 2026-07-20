"""Fixed-size plausibly-deniable multi-secret containers."""

from __future__ import annotations

import os
import secrets
import struct
from pathlib import Path
from typing import Self

from cryptography.exceptions import InvalidTag

from .crypto import (
    MAX_SLOT_CAPACITY,
    MIN_SLOT_CAPACITY,
    _decrypt_slot,
    _encrypt_slot,
    _maximum_plaintext_size,
    _validate_passphrase,
    _validate_slot_capacity,
)
from .errors import (
    ConfigurationError,
    ContainerFormatError,
    ContainerStateError,
    NoAvailableSlotError,
    PaddingError,
)

FORMAT_VERSION = 1
DEFAULT_NUM_SLOTS = 4
DEFAULT_SLOT_CAPACITY = 4096

# The version byte is encoded in the magic. The only other header value is the
# slot capacity needed to recover fixed-size framing. Slot count is not stored.
_FORMAT_MAGIC = b"KPR\x01"
_HEADER = struct.Struct(">4sI")
HEADER_SIZE = _HEADER.size


class Container:
    """An in-memory keyprism container.

    Instances must be created with :meth:`create` or :meth:`load`. A newly
    created instance accepts writes until it is finalized or saved. A loaded
    instance is read-only because the format intentionally contains no marker
    identifying which physical slots are available.
    """

    __slots__ = ("_finalized", "_num_slots", "_slot_capacity", "_slots", "_writable")

    _finalized: bool
    _num_slots: int
    _slot_capacity: int
    _slots: list[bytes | None]
    _writable: bool

    def __init__(self) -> None:
        raise TypeError("use Container.create() or Container.load()")

    @classmethod
    def _new(
        cls,
        *,
        num_slots: int,
        slot_capacity: int,
        slots: list[bytes | None],
        writable: bool,
        finalized: bool,
    ) -> Self:
        instance = object.__new__(cls)
        instance._num_slots = num_slots
        instance._slot_capacity = slot_capacity
        instance._slots = slots
        instance._writable = writable
        instance._finalized = finalized
        return instance

    @classmethod
    def create(
        cls,
        num_slots: int = DEFAULT_NUM_SLOTS,
        slot_capacity: int = DEFAULT_SLOT_CAPACITY,
    ) -> Self:
        """Create a writable in-memory container with fixed-size slots."""

        if isinstance(num_slots, bool) or not isinstance(num_slots, int):
            raise TypeError("num_slots must be an integer")
        if num_slots < 1:
            raise ConfigurationError("num_slots must be at least one")
        _validate_slot_capacity(slot_capacity)
        if num_slots > ((1 << 63) - HEADER_SIZE) // slot_capacity:
            raise ConfigurationError("container dimensions are too large")
        return cls._new(
            num_slots=num_slots,
            slot_capacity=slot_capacity,
            slots=[None] * num_slots,
            writable=True,
            finalized=False,
        )

    @classmethod
    def load(cls, path: str | Path) -> Self:
        """Load and validate a serialized container from *path*."""

        data = Path(path).read_bytes()
        if len(data) < HEADER_SIZE:
            raise ContainerFormatError("invalid container framing")
        magic, slot_capacity = _HEADER.unpack_from(data)
        if magic != _FORMAT_MAGIC:
            raise ContainerFormatError("invalid container framing")
        if not MIN_SLOT_CAPACITY <= slot_capacity <= MAX_SLOT_CAPACITY:
            raise ContainerFormatError("invalid container framing")
        payload = data[HEADER_SIZE:]
        if not payload or len(payload) % slot_capacity != 0:
            raise ContainerFormatError("invalid container framing")
        num_slots = len(payload) // slot_capacity
        slots: list[bytes | None] = [
            payload[offset : offset + slot_capacity]
            for offset in range(0, len(payload), slot_capacity)
        ]
        return cls._new(
            num_slots=num_slots,
            slot_capacity=slot_capacity,
            slots=slots,
            writable=False,
            finalized=True,
        )

    @property
    def num_slots(self) -> int:
        """Return the observable number of physical slots."""

        return self._num_slots

    @property
    def slot_capacity(self) -> int:
        """Return the total serialized size of each physical slot."""

        return self._slot_capacity

    @property
    def max_plaintext_size(self) -> int:
        """Return the maximum plaintext bytes that fit in one slot."""

        return _maximum_plaintext_size(self._slot_capacity)

    @property
    def finalized(self) -> bool:
        """Return whether all in-memory slots have serialized bytes."""

        return self._finalized

    @property
    def serialized_size(self) -> int:
        """Return the exact number of bytes written by :meth:`save`."""

        return HEADER_SIZE + self._num_slots * self._slot_capacity

    def write_slot(self, passphrase: str, plaintext: bytes) -> None:
        """Encrypt *plaintext* into a randomly selected unwritten slot."""

        if not self._writable:
            raise ContainerStateError("container is not writable")
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        _validate_passphrase(passphrase)
        available = [index for index, slot in enumerate(self._slots) if slot is None]
        if not available:
            raise NoAvailableSlotError("no writable slot is available")
        selected_index = available[secrets.randbelow(len(available))]
        encrypted = _encrypt_slot(passphrase, plaintext, self._slot_capacity)
        self._slots[selected_index] = encrypted

    def finalize(self) -> None:
        """Fill every unwritten slot with CSPRNG bytes and prevent more writes."""

        if self._finalized:
            return
        for index, slot in enumerate(self._slots):
            if slot is None:
                self._slots[index] = secrets.token_bytes(self._slot_capacity)
        self._finalized = True
        self._writable = False

    def save(self, path: str | Path) -> None:
        """Finalize and persist the encrypted container to *path*."""

        data = self._to_bytes()
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        descriptor = os.open(os.fspath(Path(path)), flags, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)

    def open(self, passphrase: str) -> bytes | None:
        """Try *passphrase* against every slot and return one matching plaintext.

        The method never returns early. Wrong passphrases and an absence of a
        matching slot both produce ``None``.
        """

        _validate_passphrase(passphrase)
        attempt_slots = [
            slot if slot is not None else secrets.token_bytes(self._slot_capacity)
            for slot in self._slots
        ]
        found_plaintext: bytes | None = None
        for slot in attempt_slots:
            try:
                candidate = _decrypt_slot(passphrase, slot, self._slot_capacity)
            except (InvalidTag, PaddingError):
                candidate = None
            if candidate is not None and found_plaintext is None:
                found_plaintext = candidate
        return found_plaintext

    def _to_bytes(self) -> bytes:
        self.finalize()
        serialized_slots: list[bytes] = []
        for slot in self._slots:
            if slot is None:  # pragma: no cover - finalize() invariant guard
                raise RuntimeError("container finalization invariant failed")
            serialized_slots.append(slot)
        return _HEADER.pack(_FORMAT_MAGIC, self._slot_capacity) + b"".join(serialized_slots)

    def __repr__(self) -> str:
        return (
            "Container("
            f"num_slots={self._num_slots}, "
            f"slot_capacity={self._slot_capacity}, "
            f"finalized={self._finalized}"
            ")"
        )
