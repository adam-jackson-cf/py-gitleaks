"""Shannon entropy calculation matching Gitleaks ``detect/utils.go`` (``shannonEntropy``)."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(data: str) -> float:
    """Compute base-2 Shannon entropy over Unicode codepoints in ``data``."""
    total = len(data)
    if total == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        freq = count / total
        entropy -= freq * math.log2(freq)
    return entropy
