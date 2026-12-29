import numpy as np
from .dataset_splitter import PARTS, allocate

SCENARIOS = (
    "Identity conflict",
    "Shared device",
    "Repeated phone",
    "Inconsistent details",
    "Registration burst",
    "Linked group",
)


def cohorts(parts, total, rng):
    """Place entire simulated rings within chronological partitions."""
    plans = {}
    serial = 0
    sizes = [sum(parts == p) for p in PARTS]
    for part, count in zip(PARTS, allocate(total, sizes)):
        indices = np.flatnonzero(parts == part)
        # Random windows make registrations locally clustered, including genuine peers.
        chunks = list(np.array_split(indices, max(1, len(indices) // 14)))
        for pos in rng.permutation(len(chunks)):
            if count == 0:
                break
            chunk = chunks[pos]
            chosen = sorted(
                rng.choice(
                    chunk,
                    min(count, len(chunk), int(rng.integers(3, 8))),
                    replace=False,
                )
            )
            scenario = SCENARIOS[serial % len(SCENARIOS)]
            for i in chosen:
                plans[int(i)] = (scenario, int(chosen[0]), f"R{serial:06}")
            serial += 1
            count -= len(chosen)
        # High configured prevalence can exhaust the initial windows.
        remaining = [int(i) for i in indices if int(i) not in plans]
        for offset in range(0, count, 5):
            group = remaining[offset : min(offset + 5, count)]
            for i in group:
                plans[i] = (
                    SCENARIOS[serial % len(SCENARIOS)],
                    group[0],
                    f"R{serial:06}",
                )
            serial += 1
    return plans
