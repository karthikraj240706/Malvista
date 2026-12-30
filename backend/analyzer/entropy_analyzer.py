"""Shannon entropy: 0 = completely predictable, 8 = looks fully random."""
import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    value = -sum((count / total) * math.log2(count / total) for count in Counter(data).values())
    return round(max(0.0, value), 4)


def file_entropy(path) -> float:
    """Entropy of the whole file. Uploads are capped at 20 MB, so reading it all is safe."""
    with open(path, "rb") as f:
        return shannon_entropy(f.read())