import numpy as np

PARTS = ("train", "validation", "test")


def chronological_parts(n):
    a, b = int(n * 0.7), int(n * 0.85)
    return np.repeat(PARTS, [a, b - a, n - b])


def allocate(total, sizes):
    """Largest-remainder allocation preserves the exact overall class count."""
    expected = total * np.asarray(sizes) / sum(sizes)
    counts = np.floor(expected).astype(int)
    for i in np.argsort(-(expected - counts), kind="stable")[: total - sum(counts)]:
        counts[i] += 1
    return counts
