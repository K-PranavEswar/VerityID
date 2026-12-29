from collections import defaultdict, deque
import numpy as np
import pandas as pd
from .behavioral_generator import METRICS, FLAGS

IDENTITY_NUM = [
    "device_accounts",
    "token_accounts",
    "phone_accounts",
    "ip_accounts",
    "identity_conflicts",
    "registrations_last_hour",
    "connected_devices",
]
BASELINES = {
    "typing_speed": "typing_speed_delta",
    "key_press_duration": "hold_delta",
    "typing_rhythm_variation": "rhythm_delta",
    "mouse_speed": "mouse_speed_delta",
}
BEHAVIOR_NUM = (
    METRICS
    + FLAGS
    + ["login_time_deviation", "prior_sessions"]
    + list(BASELINES.values())
)


def identity_features(raw):
    observed = defaultdict(set)
    details = defaultdict(lambda: [set(), set(), set()])
    windows = defaultdict(deque)
    rows = []
    for r in raw.sort_values("registered_at").itertuples():
        keys = [
            ("device", r.device_id),
            ("token", r.identity_token),
            ("phone", r.phone_id),
            ("ip", r.ip_address),
        ]
        for key in keys:
            observed[key].add(r.user_id)
        if r.previous_device:
            observed["device", r.previous_device].add(r.user_id)
        if r.previous_phone:
            observed["phone", r.previous_phone].add(r.user_id)
        attrs = details[r.identity_token]
        conflict = sum(
            bool(s and v not in s)
            for s, v in zip(attrs, (r.full_name, r.date_of_birth, r.address))
        )
        for s, v in zip(attrs, (r.full_name, r.date_of_birth, r.address)):
            s.add(v)
        stamp = pd.Timestamp(r.registered_at).timestamp()
        window = windows[r.ip_address]
        while window and window[0] <= stamp - 3600:
            window.popleft()
        window.append(stamp)
        rows.append(
            dict(
                user_id=r.user_id,
                **dict(
                    zip(
                        IDENTITY_NUM,
                        [
                            *(len(observed[k]) for k in keys),
                            conflict,
                            len(window),
                            1 + int(bool(r.previous_device)),
                        ],
                    )
                ),
                registration_period="day"
                if 6 <= pd.Timestamp(r.registered_at).hour < 18
                else "night",
            )
        )
        rows[-1]["associated_accounts"] = (
            len(set.union(*(observed[k] for k in keys))) - 1
        )
    return pd.DataFrame(rows)


def behavior_features(raw):
    history = {}
    rows = []
    for r in raw.sort_values("login_at").to_dict("records"):
        uid = r["user_id"]
        count, totals = history.get(uid, (0, np.zeros(len(BASELINES))))
        vals = np.array([r[k] for k in BASELINES], dtype=float)
        # Cold starts use zero deviation; prior_sessions distinguishes them.
        delta = vals - totals / count if count else np.zeros(len(vals))
        rows.append(
            {
                k: r[k]
                for k in ["session_id"] + METRICS + FLAGS + ["login_time_deviation"]
            }
            | dict(prior_sessions=count)
            | dict(zip(BASELINES.values(), delta))
        )
        history[uid] = (count + 1, totals + vals)
    return pd.DataFrame(rows)
