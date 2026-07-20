from __future__ import annotations

import pytest

from keyprism import crypto


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit tests fast without weakening the library's published defaults."""

    monkeypatch.setattr(crypto, "ARGON2_TIME_COST", 1)
    monkeypatch.setattr(crypto, "ARGON2_MEMORY_COST_KIB", 8)
    monkeypatch.setattr(crypto, "ARGON2_PARALLELISM", 1)
