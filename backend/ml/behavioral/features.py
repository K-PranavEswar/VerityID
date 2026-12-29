import math
import numpy as np
from app.services.data_pipeline.behavioral_generator import METRICS

COLUMNS = [key + "_deviation" for key in METRICS] + [
    "device_change",
    "login_time_deviation",
    "location_change",
    "failed_attempts",
]


def empty():
    return {
        "count": 0,
        "mean": {key: 0.0 for key in METRICS},
        "m2": {key: 0.0 for key in METRICS},
        "cosine": 0.0,
        "sine": 0.0,
    }


def update(profile, sample, hour):
    import copy

    p = copy.deepcopy(profile)
    p["count"] += 1
    for key in METRICS:
        value = float(sample[key])
        delta = value - p["mean"][key]
        p["mean"][key] += delta / p["count"]
        p["m2"][key] += delta * (value - p["mean"][key])
    p["cosine"] += math.cos(hour * math.pi / 12)
    p["sine"] += math.sin(hour * math.pi / 12)
    return p


def vector(profile, sample, context):
    values = []
    for key in METRICS:
        mean = profile["mean"][key]
        scale = max(
            math.sqrt(max(0, profile["m2"][key] / max(profile["count"] - 1, 1))),
            abs(mean) * 0.15,
            0.01,
        )
        values.append((float(sample[key]) - mean) / scale)
    usual = (math.atan2(profile["sine"], profile["cosine"]) * 12 / math.pi) % 24
    deviation = abs((context["hour"] - usual + 12) % 24 - 12)
    values.extend(
        [
            context["device_change"],
            deviation,
            context["location_change"],
            context["failed_attempts"],
        ]
    )
    result = np.asarray(values, dtype=float)
    if not np.isfinite(result).all():
        raise ValueError("Invalid behavioral measurements")
    return result
