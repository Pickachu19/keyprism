from __future__ import annotations

import stat
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from keyprism import Container
from keyprism.container import HEADER_SIZE
from keyprism.errors import (
    ConfigurationError,
    ContainerFormatError,
    ContainerStateError,
    NoAvailableSlotError,
    PlaintextTooLargeError,
)


def test_create_write_save_load_open_round_trip(tmp_path: Path) -> None:
    container = Container.create(num_slots=4, slot_capacity=128)
    assert container.max_plaintext_size == 80
    container.write_slot("first passphrase", b"first secret")
    container.write_slot("second passphrase", b"second secret")

    path = tmp_path / "notes.kpr"
    container.save(path)
    assert container.finalized
    assert path.stat().st_size == HEADER_SIZE + 4 * 128
    if hasattr(stat, "S_IMODE"):
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0

    loaded = Container.load(path)
    assert loaded.num_slots == 4
    assert loaded.slot_capacity == 128
    assert loaded.serialized_size == path.stat().st_size
    assert loaded.open("first passphrase") == b"first secret"
    assert loaded.open("second passphrase") == b"second secret"
    assert loaded.open("not a passphrase") is None
    assert "first secret" not in repr(loaded)


def test_finalize_is_idempotent_and_prevents_writes() -> None:
    container = Container.create(2, 80)
    container.finalize()
    container.finalize()
    with pytest.raises(ContainerStateError):
        container.write_slot("passphrase", b"secret")


def test_full_container_rejects_another_secret() -> None:
    container = Container.create(1, 80)
    container.write_slot("passphrase", b"secret")
    with pytest.raises(NoAvailableSlotError):
        container.write_slot("another passphrase", b"other")


def test_load_rejects_malformed_framing(tmp_path: Path) -> None:
    path = tmp_path / "bad.kpr"
    for content in (
        b"short",
        b"BAD!" + (80).to_bytes(4, "big") + b"x" * 80,
        b"KPR\x01" + (47).to_bytes(4, "big") + b"x" * 47,
        b"KPR\x01" + (80).to_bytes(4, "big"),
        b"KPR\x01" + (80).to_bytes(4, "big") + b"unaligned",
    ):
        path.write_bytes(content)
        with pytest.raises(ContainerFormatError, match="invalid container framing"):
            Container.load(path)


def test_create_validation_and_plaintext_limit() -> None:
    with pytest.raises(TypeError):
        Container.create(True, 80)
    with pytest.raises(ConfigurationError):
        Container.create(0, 80)
    with pytest.raises(ConfigurationError):
        Container.create(1, 47)
    container = Container.create(1, 80)
    with pytest.raises(PlaintextTooLargeError):
        container.write_slot("passphrase", b"x" * 33)


def test_open_attempts_every_slot_without_early_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    container = Container.create(4, 80)
    container.finalize()
    calls = 0

    def fake_decrypt(passphrase: str, slot: bytes, slot_capacity: int) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            return b"matched"
        raise InvalidTag

    monkeypatch.setattr("keyprism.container._decrypt_slot", fake_decrypt)
    assert container.open("passphrase") == b"matched"
    assert calls == container.num_slots
