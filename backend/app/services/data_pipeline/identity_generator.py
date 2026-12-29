from datetime import date, timedelta
import hashlib
import hmac
import numpy as np
import pandas as pd
from faker import Faker
from ...config import MATCHING_SECRET
from .dataset_splitter import chronological_parts
from .fraud_simulator import cohorts


def identities(config):
    n = config.accounts
    rng = np.random.default_rng(config.seed)
    fake = Faker("en_IN")
    fake.seed_instance(config.seed)
    ids = rng.permutation(n) + 1
    parts = chronological_parts(n)
    plans = cohorts(parts, round(n * config.fraud_percent / 100), rng)
    rows, labels = [], []
    clock = pd.Timestamp("2023-01-01T00:00:00Z")
    for i, serial in enumerate(ids):
        uid = f"U{serial:07}"
        scenario, anchor, group = plans.get(i, ("Independent", i, "none"))
        number = f"DEMO-SYN-{serial:08}"
        device = f"DEV-{serial:08}"
        phone = f"PHONE-SYN-{serial:08}"
        ip = (
            f"2001:db8:1::{int(serial):x}"
            if serial <= 65535
            else f"2001:db8:2::{int(serial) - 65535:x}"
        )
        name = fake.name()
        dob = (
            date(1950, 1, 1) + timedelta(days=int(rng.integers(0, 19500)))
        ).isoformat()
        address = f"{rng.integers(1, 500)} {fake.color_name()} Lane, Example Township"
        old_device = old_phone = ""
        # Ordinary sharing can also occur in a simulated ring.
        family = i > 0 and rng.random() < 0.14
        campus = rng.random() < 0.22
        if family:
            device = rows[i - 1]["device_id"]
            address = rows[i - 1]["address"]
            if rng.random() < 0.35:
                phone = rows[i - 1]["phone_id"]
        if campus:
            ip = f"2001:db8:ca::{int(rng.integers(1, 21)):x}"
        if i and rng.random() < 0.006:
            number = rows[i - 1]["identity_number"]  # benign clerical collision
        if rng.random() < 0.12:
            old_device = f"DEV-OLD-{serial:08}"
        if rng.random() < 0.07:
            old_phone = f"PHONE-SYN-OLD-{serial:08}"
        if i not in plans:
            scenario = (
                "Family device"
                if family
                else "Campus network"
                if campus
                else "Device change"
                if old_device
                else "Phone change"
                if old_phone
                else "Independent"
            )
        if i != anchor:
            peer = rows[anchor]
            if scenario in (
                "Identity conflict",
                "Inconsistent details",
                "Linked group",
            ):
                number = peer["identity_number"]
            if scenario == "Inconsistent details":
                name = peer["full_name"]
            if scenario in ("Shared device", "Linked group"):
                device = peer["device_id"]
            if scenario in ("Repeated phone", "Linked group"):
                phone = peer["phone_id"]
            if scenario in ("Registration burst", "Linked group"):
                ip = peer["ip_address"]
        gap = int(rng.exponential(12 if scenario == "Registration burst" else 180)) + 1
        clock += pd.Timedelta(seconds=gap)
        token = hmac.new(
            MATCHING_SECRET,
            ("verityid-synthetic-v1:" + number).encode(),
            hashlib.sha256,
        ).hexdigest()
        rows.append(
            dict(
                user_id=uid,
                full_name=name,
                email=f"{uid.lower()}@example.org",
                phone_id=phone,
                identity_number=number,
                identity_token=token,
                date_of_birth=dob,
                address=address,
                device_id=device,
                ip_address=ip,
                previous_device=old_device,
                previous_phone=old_phone,
                registered_at=clock.isoformat(),
            )
        )
        labels.append(
            dict(
                user_id=uid,
                fraud_label=int(i in plans),
                scenario=scenario,
                group_id=group,
            )
        )
    return pd.DataFrame(rows), pd.DataFrame(labels)
