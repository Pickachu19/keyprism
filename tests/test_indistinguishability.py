from __future__ import annotations

import math
import secrets
from collections import Counter

from keyprism.crypto import _encrypt_slot


def _counts(blob: bytes) -> list[int]:
    counter = Counter(blob)
    return [counter.get(value, 0) for value in range(256)]


def _chi_square_uniform(blob: bytes) -> float:
    expected = len(blob) / 256
    return sum((observed - expected) ** 2 / expected for observed in _counts(blob))


def _entropy(blob: bytes) -> float:
    size = len(blob)
    return -sum((count / size) * math.log2(count / size) for count in _counts(blob) if count)


def _total_variation(left: bytes, right: bytes) -> float:
    left_counts = _counts(left)
    right_counts = _counts(right)
    return (
        sum(
            abs(left_count / len(left) - right_count / len(right))
            for left_count, right_count in zip(left_counts, right_counts, strict=True)
        )
        / 2
    )


def test_real_and_empty_slots_have_indistinguishable_byte_distributions() -> None:
    capacity = 256
    real = bytearray()
    empty = bytearray()
    for sample in range(256):
        real.extend(
            _encrypt_slot(
                f"passphrase-{sample}",
                b"repeated plaintext" * (sample % 5),
                capacity,
                time_cost=1,
                memory_cost_kib=8,
                parallelism=1,
            )
        )
        empty.extend(secrets.token_bytes(capacity))

    real_bytes = bytes(real)
    empty_bytes = bytes(empty)
    # df=255: 350 is over four standard deviations above the expected statistic.
    assert _chi_square_uniform(real_bytes) < 350
    assert _chi_square_uniform(empty_bytes) < 350
    assert _entropy(real_bytes) > 7.99
    assert _entropy(empty_bytes) > 7.99
    assert _total_variation(real_bytes, empty_bytes) < 0.05
