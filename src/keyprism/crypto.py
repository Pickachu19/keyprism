"""Internal cryptographic operations for fixed-size keyprism slots.

Only vetted implementations supplied by ``argon2-cffi`` and ``cryptography``
are used. The functions in this module are intentionally private; callers use
the misuse-resistant :class:`keyprism.Container` API instead.
"""

from __future__ import annotations

import secrets

from argon2.low_level import ARGON2_VERSION, Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .errors import (
    ConfigurationError,
    InvalidPassphraseError,
    PaddingError,
    PlaintextTooLargeError,
)

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
AEAD_TAG_SIZE = 16
LENGTH_FIELD_SIZE = 4
SLOT_OVERHEAD = SALT_SIZE + NONCE_SIZE + AEAD_TAG_SIZE + LENGTH_FIELD_SIZE
MIN_SLOT_CAPACITY = SLOT_OVERHEAD
MAX_SLOT_CAPACITY = (1 << 32) - 1

# These parameters are part of format version 1 and must not be silently changed
# for existing containers. They target at least roughly 250 ms per slot on
# commodity hardware; applications should benchmark on their deployment class.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 128 * 1024
ARGON2_PARALLELISM = 1

_SLOT_AAD_PREFIX = b"keyprism-slot-v1\x00"


def _validate_slot_capacity(slot_capacity: int) -> None:
    if isinstance(slot_capacity, bool) or not isinstance(slot_capacity, int):
        raise TypeError("slot_capacity must be an integer")
    if not MIN_SLOT_CAPACITY <= slot_capacity <= MAX_SLOT_CAPACITY:
        raise ConfigurationError("slot_capacity is outside the supported range")


def _validate_passphrase(passphrase: str) -> None:
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a string")
    if not passphrase:
        raise InvalidPassphraseError("passphrase must not be empty")


def _maximum_plaintext_size(slot_capacity: int) -> int:
    _validate_slot_capacity(slot_capacity)
    return slot_capacity - SLOT_OVERHEAD


def _slot_aad(slot_capacity: int) -> bytes:
    return _SLOT_AAD_PREFIX + slot_capacity.to_bytes(4, "big")


def _derive_key(
    passphrase: str,
    salt: bytes,
    *,
    time_cost: int | None = None,
    memory_cost_kib: int | None = None,
    parallelism: int | None = None,
) -> bytes:
    """Derive a 256-bit slot key using Argon2id version 1.3."""

    _validate_passphrase(passphrase)
    # Argon2 permits salts of eight bytes or more. Real slot construction
    # separately enforces this format's exact 16-byte per-slot salt.
    if len(salt) < 8:
        raise ValueError("invalid salt length")
    selected_time_cost = ARGON2_TIME_COST if time_cost is None else time_cost
    selected_memory_cost = ARGON2_MEMORY_COST_KIB if memory_cost_kib is None else memory_cost_kib
    selected_parallelism = ARGON2_PARALLELISM if parallelism is None else parallelism
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=selected_time_cost,
        memory_cost=selected_memory_cost,
        parallelism=selected_parallelism,
        hash_len=KEY_SIZE,
        type=Type.ID,
        version=ARGON2_VERSION,
    )


def _pad_plaintext(plaintext: bytes, slot_capacity: int) -> bytes:
    """Frame plaintext with an encrypted length and random length-hiding padding."""

    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    maximum_size = _maximum_plaintext_size(slot_capacity)
    if len(plaintext) > maximum_size:
        raise PlaintextTooLargeError("plaintext exceeds the slot maximum")
    random_padding = secrets.token_bytes(maximum_size - len(plaintext))
    return len(plaintext).to_bytes(LENGTH_FIELD_SIZE, "big") + plaintext + random_padding


def _unpad_plaintext(padded_plaintext: bytes, slot_capacity: int) -> bytes:
    """Validate and remove the authenticated internal length framing."""

    expected_size = slot_capacity - SALT_SIZE - NONCE_SIZE - AEAD_TAG_SIZE
    if len(padded_plaintext) != expected_size or len(padded_plaintext) < LENGTH_FIELD_SIZE:
        raise PaddingError("invalid authenticated payload framing")
    plaintext_size = int.from_bytes(padded_plaintext[:LENGTH_FIELD_SIZE], "big")
    if plaintext_size > expected_size - LENGTH_FIELD_SIZE:
        raise PaddingError("invalid authenticated payload framing")
    start = LENGTH_FIELD_SIZE
    return padded_plaintext[start : start + plaintext_size]


def _aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Thin ChaCha20-Poly1305 wrapper kept separate for RFC vector tests."""

    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def _aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


def _encrypt_slot(
    passphrase: str,
    plaintext: bytes,
    slot_capacity: int,
    *,
    salt: bytes | None = None,
    nonce: bytes | None = None,
    time_cost: int | None = None,
    memory_cost_kib: int | None = None,
    parallelism: int | None = None,
) -> bytes:
    """Create one fixed-size real slot.

    Salt, nonce, and KDF overrides exist only for deterministic internal tests.
    They are not reachable through the public package API.
    """

    _validate_slot_capacity(slot_capacity)
    salt_bytes = secrets.token_bytes(SALT_SIZE) if salt is None else salt
    nonce_bytes = secrets.token_bytes(NONCE_SIZE) if nonce is None else nonce
    if len(salt_bytes) != SALT_SIZE:
        raise ValueError("invalid salt length")
    if len(nonce_bytes) != NONCE_SIZE:
        raise ValueError("invalid nonce length")
    key = _derive_key(
        passphrase,
        salt_bytes,
        time_cost=time_cost,
        memory_cost_kib=memory_cost_kib,
        parallelism=parallelism,
    )
    padded_plaintext = _pad_plaintext(plaintext, slot_capacity)
    ciphertext_and_tag = _aead_encrypt(
        key,
        nonce_bytes,
        padded_plaintext,
        _slot_aad(slot_capacity),
    )
    slot = salt_bytes + nonce_bytes + ciphertext_and_tag
    if len(slot) != slot_capacity:  # pragma: no cover - invariant guard
        raise RuntimeError("slot construction invariant failed")
    return slot


def _decrypt_slot(
    passphrase: str,
    slot: bytes,
    slot_capacity: int,
    *,
    time_cost: int | None = None,
    memory_cost_kib: int | None = None,
    parallelism: int | None = None,
) -> bytes:
    """Authenticate and decrypt one fixed-size slot."""

    _validate_slot_capacity(slot_capacity)
    if len(slot) != slot_capacity:
        raise ValueError("invalid slot length")
    salt = slot[:SALT_SIZE]
    nonce_start = SALT_SIZE
    ciphertext_start = SALT_SIZE + NONCE_SIZE
    nonce = slot[nonce_start:ciphertext_start]
    ciphertext_and_tag = slot[ciphertext_start:]
    key = _derive_key(
        passphrase,
        salt,
        time_cost=time_cost,
        memory_cost_kib=memory_cost_kib,
        parallelism=parallelism,
    )
    padded_plaintext = _aead_decrypt(
        key,
        nonce,
        ciphertext_and_tag,
        _slot_aad(slot_capacity),
    )
    return _unpad_plaintext(padded_plaintext, slot_capacity)
