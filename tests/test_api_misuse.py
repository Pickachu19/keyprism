from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import keyprism
from keyprism import Container
from keyprism.errors import ContainerStateError, InvalidPassphraseError


def test_public_api_has_no_nonce_offset_or_raw_slot_controls() -> None:
    assert list(inspect.signature(Container.write_slot).parameters) == [
        "self",
        "passphrase",
        "plaintext",
    ]
    assert not hasattr(Container, "replace_slot")
    assert not hasattr(Container, "slots")
    assert keyprism.__all__ == [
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


def test_constructor_and_secret_types_are_guarded() -> None:
    with pytest.raises(TypeError, match="Container.create"):
        Container()
    container = Container.create(1, 80)
    with pytest.raises(InvalidPassphraseError):
        container.write_slot("", b"secret")
    with pytest.raises(TypeError):
        container.write_slot("passphrase", "secret")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        container.open(b"passphrase")  # type: ignore[arg-type]


def test_loaded_container_cannot_silently_overwrite_unknown_slots(tmp_path: Path) -> None:
    path = tmp_path / "container.kpr"
    container = Container.create(1, 80)
    container.save(path)
    loaded = Container.load(path)
    with pytest.raises(ContainerStateError):
        loaded.write_slot("passphrase", b"secret")


def test_exception_messages_never_contain_secret_material() -> None:
    secret_passphrase = "do-not-leak-this-passphrase"
    secret_plaintext = b"do-not-leak-this-plaintext"
    container = Container.create(1, 80)
    with pytest.raises(Exception) as captured:
        container.write_slot(secret_passphrase, secret_plaintext * 4)
    message = str(captured.value)
    assert secret_passphrase not in message
    assert secret_plaintext.decode() not in message
