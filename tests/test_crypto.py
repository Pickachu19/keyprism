from __future__ import annotations

import base64

import pytest
from cryptography.exceptions import InvalidTag

from keyprism.crypto import (
    ARGON2_MEMORY_COST_KIB,
    ARGON2_TIME_COST,
    MIN_SLOT_CAPACITY,
    _aead_decrypt,
    _aead_encrypt,
    _decrypt_slot,
    _derive_key,
    _encrypt_slot,
    _maximum_plaintext_size,
    _pad_plaintext,
    _unpad_plaintext,
)
from keyprism.errors import (
    ConfigurationError,
    InvalidPassphraseError,
    PaddingError,
    PlaintextTooLargeError,
)


def test_argon2id_cross_implementation_known_answer() -> None:
    # Published lua-argon2 Argon2id vector: v=19, m=4096, t=3, p=1.
    expected = base64.b64decode("qLml5cbqFAO6YxVHhrSBHP0UWdxrIxkNcM8aMX3blzU=")
    actual = _derive_key(
        "password",
        b"somesalt",
        time_cost=3,
        memory_cost_kib=4096,
        parallelism=1,
    )
    assert actual == expected


def test_rfc_8439_chacha20_poly1305_vector() -> None:
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plaintext = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
        b"for the future, sunscreen would be it."
    )
    expected = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "61161ae10b594f09e26a7e902ecbd0600691"
    )
    encrypted = _aead_encrypt(key, nonce, plaintext, aad)
    assert encrypted == expected
    assert _aead_decrypt(key, nonce, encrypted, aad) == plaintext


@pytest.mark.parametrize("slot_capacity", [MIN_SLOT_CAPACITY, 64, 4096])
def test_slot_round_trip_at_boundaries(slot_capacity: int) -> None:
    maximum = _maximum_plaintext_size(slot_capacity)
    for plaintext in (b"", b"x" * maximum):
        slot = _encrypt_slot(
            "correct horse battery staple",
            plaintext,
            slot_capacity,
            salt=b"s" * 16,
            nonce=b"n" * 12,
            time_cost=1,
            memory_cost_kib=8,
            parallelism=1,
        )
        assert len(slot) == slot_capacity
        assert (
            _decrypt_slot(
                "correct horse battery staple",
                slot,
                slot_capacity,
                time_cost=1,
                memory_cost_kib=8,
                parallelism=1,
            )
            == plaintext
        )


def test_padding_is_fixed_size_randomized_and_validated() -> None:
    first = _pad_plaintext(b"secret", 80)
    second = _pad_plaintext(b"secret", 80)
    assert len(first) == len(second) == 36
    assert first != second
    assert _unpad_plaintext(first, 80) == b"secret"
    with pytest.raises(PaddingError):
        _unpad_plaintext(b"short", 80)
    with pytest.raises(PaddingError):
        _unpad_plaintext(b"\xff" * 36, 80)


def test_authentication_and_size_failures_are_safe() -> None:
    slot = _encrypt_slot(
        "right",
        b"payload",
        80,
        time_cost=1,
        memory_cost_kib=8,
        parallelism=1,
    )
    with pytest.raises(InvalidTag):
        _decrypt_slot(
            "wrong",
            slot,
            80,
            time_cost=1,
            memory_cost_kib=8,
            parallelism=1,
        )
    tampered = slot[:-1] + bytes([slot[-1] ^ 1])
    with pytest.raises(InvalidTag):
        _decrypt_slot(
            "right",
            tampered,
            80,
            time_cost=1,
            memory_cost_kib=8,
            parallelism=1,
        )
    with pytest.raises(PlaintextTooLargeError):
        _pad_plaintext(b"x", MIN_SLOT_CAPACITY)


def test_crypto_input_validation() -> None:
    with pytest.raises(ConfigurationError):
        _maximum_plaintext_size(MIN_SLOT_CAPACITY - 1)
    with pytest.raises(TypeError):
        _maximum_plaintext_size(True)
    with pytest.raises(InvalidPassphraseError):
        _derive_key("", b"s" * 16)
    with pytest.raises(ValueError):
        _derive_key("pass", b"short")
    with pytest.raises(TypeError):
        _pad_plaintext("text", 80)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        _encrypt_slot("pass", b"", 80, salt=b"short")
    with pytest.raises(ValueError):
        _encrypt_slot("pass", b"", 80, nonce=b"short")
    with pytest.raises(ValueError):
        _decrypt_slot("pass", b"short", 80)


def test_published_kdf_defaults_are_not_test_settings() -> None:
    # The fixture patches runtime globals; import-time names preserve the real defaults.
    assert ARGON2_TIME_COST == 3
    assert ARGON2_MEMORY_COST_KIB == 128 * 1024
