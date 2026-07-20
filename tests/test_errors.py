from __future__ import annotations

import pytest

import keyprism
from keyprism.errors import (
    ConfigurationError,
    ContainerFormatError,
    ContainerStateError,
    InvalidPassphraseError,
    KeyPrismError,
    NoAvailableSlotError,
    PaddingError,
    PlaintextTooLargeError,
)


@pytest.mark.parametrize(
    "error_type",
    [
        KeyPrismError,
        ConfigurationError,
        ContainerFormatError,
        ContainerStateError,
        InvalidPassphraseError,
        NoAvailableSlotError,
        PaddingError,
        PlaintextTooLargeError,
    ],
)
def test_public_exception_types(error_type: type[KeyPrismError]) -> None:
    error = error_type("safe diagnostic")
    assert isinstance(error, KeyPrismError)
    assert str(error) == "safe diagnostic"


def test_package_version_is_public_and_populated() -> None:
    assert keyprism.__version__ == "0.1.0"
