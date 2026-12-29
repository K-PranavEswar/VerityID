import numpy as np
import pandas as pd
from .dataset_splitter import chronological_parts, allocate

METRICS = [
    "typing_speed",
    "key_press_duration",
    "key_press_interval",
    "typing_rhythm_variation",
    "mouse_speed",
    "mouse_distance",
    "click_frequency",
    "session_duration",
]
FLAGS = ["device_change", "unusual_login_time", "location_change", "failed_attempts"]


def sessions(config, identities):
    rng = np.random.default_rng(config.seed + 1)
    n = config.sessions
    parts = chronological_parts(n)
    y = np.zeros(n, dtype=int)
    eval_parts = [np.flatnonzero(parts == p) for p in ("validation", "test")]
    for indices, count in zip(
        eval_parts,
        allocate(
            round(n * config.suspicious_percent / 100), [len(i) for i in eval_parts]
        ),
    ):
        y[rng.choice(indices, count, replace=False)] = 1
    profiles = rng.lognormal(0, 0.26, (len(identities), 5))
    hours = rng.integers(0, 24, len(identities))
    # Some accounts sign in much more frequently than others.
    weights = rng.lognormal(0, 1, len(identities))
    candidates = rng.choice(len(identities), (n, 8), p=weights / weights.sum())
    uids = identities.user_id.to_numpy()
    ids = rng.permutation(n) + 1
    clock = pd.Timestamp(identities.registered_at.max()) + pd.Timedelta(days=1)
    rows, labels = [], []
    # Estimate habitual UTC login hour using observations available before this session.
    circular_history = np.zeros((len(identities), 2))
    for i, choices in enumerate(candidates):
        clock += pd.Timedelta(seconds=int(rng.exponential(70)) + 1)
        distances = abs((clock.hour - hours[choices] + 12) % 24 - 12)
        u = choices[np.argmin(distances)] if rng.random() < 0.77 else choices[0]
        changed = bool(y[i]) and rng.random() < 0.7
        profile = profiles[int(rng.integers(len(uids))) if changed else u]
        fatigue = rng.random() < 0.2
        speed, hold, interval, rhythm, mouse = (
            profile * rng.lognormal(0, 0.17, 5) * [180, 88, 260, 57, 240]
        )
        duration = float(rng.lognormal(4.2, 0.55))
        hour = clock.hour + clock.minute / 60
        cosine, sine = circular_history[u]
        usual = (np.arctan2(sine, cosine) * 12 / np.pi) % 24
        deviation = (
            abs((hour - usual + 12) % 24 - 12) if abs(cosine) + abs(sine) > 1e-8 else 0
        )
        circular_history[u] += [np.cos(hour * np.pi / 12), np.sin(hour * np.pi / 12)]
        uid = uids[u]
        sid = f"S{ids[i]:08}"
        rows.append(
            dict(
                user_id=uid,
                session_id=sid,
                login_at=clock.isoformat(),
                typing_speed=round(speed * (0.8 if fatigue else 1), 3),
                key_press_duration=round(hold * (1.15 if fatigue else 1), 3),
                key_press_interval=round(interval * (1.25 if fatigue else 1), 3),
                typing_rhythm_variation=round(rhythm, 3),
                mouse_speed=round(mouse, 3),
                mouse_distance=round(mouse * duration * rng.uniform(0.05, 0.55), 3),
                click_frequency=round(rng.uniform(0.03, 0.42), 4),
                session_duration=round(duration, 3),
                device_change=int(rng.random() < (0.32 if changed else 0.12)),
                unusual_login_time=int(deviation > 8),
                login_time_deviation=round(deviation, 3),
                location_change=int(rng.random() < (0.24 if changed else 0.08)),
                failed_attempts=int(rng.poisson(0.85 if changed else 0.27)),
            )
        )
        labels.append(dict(session_id=sid, session_label=int(y[i])))
    return pd.DataFrame(rows), pd.DataFrame(labels)
