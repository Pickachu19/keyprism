from __future__ import annotations

import statistics
import time

import pytest

from keyprism import Container, crypto


def _correlation(left: list[float], right: list[float]) -> float:
    left_mean = statistics.mean(left)
    right_mean = statistics.mean(right)
    numerator = sum(
        (left_value - left_mean) * (right_value - right_mean)
        for left_value, right_value in zip(left, right, strict=True)
    )
    denominator = (
        sum((value - left_mean) ** 2 for value in left)
        * sum((value - right_mean) ** 2 for value in right)
    ) ** 0.5
    return 0.0 if denominator == 0 else numerator / denominator


def test_open_runtime_does_not_correlate_with_matching_slot_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "ARGON2_MEMORY_COST_KIB", 2048)
    slot_count = 8
    containers: list[Container] = []
    for selected_index in range(slot_count):
        container = Container.create(slot_count, 80)

        def select_slot(_: int, index: int = selected_index) -> int:
            return index

        monkeypatch.setattr("keyprism.container.secrets.randbelow", select_slot)
        container.write_slot("matching passphrase", b"secret")
        container.finalize()
        containers.append(container)

    for container in containers:
        assert container.open("matching passphrase") == b"secret"

    samples: list[list[float]] = [[] for _ in containers]
    for repetition in range(7):
        for index in range(slot_count):
            selected = (index + repetition * 3) % slot_count
            started = time.perf_counter()
            assert containers[selected].open("matching passphrase") == b"secret"
            samples[selected].append(time.perf_counter() - started)

    medians = [statistics.median(values) for values in samples]
    assert max(medians) / min(medians) < 2.0
    assert abs(_correlation([float(index) for index in range(slot_count)], medians)) < 0.9
