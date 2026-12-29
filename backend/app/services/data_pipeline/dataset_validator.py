import ipaddress
import numpy as np
import pandas as pd
import networkx as nx
from .behavioral_generator import METRICS, FLAGS
from .dataset_splitter import chronological_parts
from .feature_engineering import IDENTITY_NUM, BEHAVIOR_NUM
from .graph_builder import RELATIONS


def valid_ip(value):
    try:
        return ipaddress.ip_address(value) in ipaddress.ip_network("2001:db8::/32")
    except ValueError:
        return False


def validate(frames, metadata):
    a, b, al, bl, af, bf, n, e, s = [
        frames[k]
        for k in (
            "identity",
            "behavioral",
            "identity_labels",
            "behavioral_labels",
            "identity_features",
            "behavioral_features",
            "nodes",
            "edges",
            "splits",
        )
    ]
    checks = {}
    missing = sum(
        int(
            (df.isna() | df.eq(""))
            .drop(columns=["previous_phone", "previous_device"], errors="ignore")
            .sum()
            .sum()
        )
        for df in frames.values()
    )
    keys = {
        "identity": ["user_id"],
        "behavioral": ["session_id"],
        "identity_labels": ["user_id"],
        "behavioral_labels": ["session_id"],
        "identity_features": ["user_id"],
        "behavioral_features": ["session_id"],
        "nodes": ["node_id"],
        "edges": ["source", "target"],
        "splits": ["dataset", "record_id"],
    }
    duplicates = sum(int(df.duplicated(keys[k]).sum()) for k, df in frames.items())
    registered = pd.to_datetime(a.registered_at, utc=True, errors="coerce")
    dates = pd.to_datetime(a.date_of_birth, utc=True, errors="coerce")
    times = pd.to_datetime(b.login_at, utc=True, errors="coerce")
    bad_a = ~(
        a.user_id.str.fullmatch(r"U[0-9]{7}")
        & a.identity_number.str.fullmatch(r"DEMO-SYN-[0-9]{8}")
        & a.phone_id.str.fullmatch(r"PHONE-SYN-[0-9]{8}")
        & a.email.eq(a.user_id.str.lower() + "@example.org")
        & a.identity_token.str.fullmatch(r"[a-f0-9]{64}")
        & a.ip_address.map(valid_ip)
        & (dates < registered)
        & a.device_id.str.fullmatch(r"DEV-[0-9]{8}")
        & a.previous_phone.str.fullmatch(r"(PHONE-SYN-OLD-[0-9]{8})?")
        & a.previous_device.str.fullmatch(r"(DEV-OLD-[0-9]{8})?")
    )
    num = b[METRICS + FLAGS + ["login_time_deviation"]].apply(
        pd.to_numeric, errors="coerce"
    )
    bad_b = ~(
        b.session_id.str.fullmatch(r"S[0-9]{8}")
        & b.user_id.isin(a.user_id)
        & times.notna()
        & (times >= b.user_id.map(dict(zip(a.user_id, registered))))
        & np.isfinite(num).all(axis=1)
        & num.ge(0).all(axis=1)
        & num[FLAGS[:3]].isin([0, 1]).all(axis=1)
        & num.failed_attempts.mod(1).eq(0)
        & num.login_time_deviation.le(12)
    )
    invalid = int(
        bad_a.sum()
        + bad_b.sum()
        + (~al.fraud_label.isin([0, 1])).sum()
        + (~bl.session_label.isin([0, 1])).sum()
    )
    for name, raw, label, feature, key, stamp in [
        ("identity", a, al, af, "user_id", "registered_at"),
        ("behavioral", b, bl, bf, "session_id", "login_at"),
    ]:
        subset = s[s.dataset == name]
        checks[name + "_key_alignment"] = (
            set(raw[key])
            == set(label[key])
            == set(feature[key])
            == set(subset.record_id)
        )
        split_map = dict(zip(subset.record_id, subset.split))
        ordered = raw.sort_values(stamp)[key].map(split_map)
        checks[name + "_chronological_splits"] = bool(
            np.array_equal(ordered, chronological_parts(len(raw)))
        )
        stats = metadata["preprocessing"][name]
        checks[name + "_train_only_transform"] = stats[
            "fit_split"
        ] == "train" and stats["fit_rows"] == int((ordered == "train").sum())
        numbers = feature.drop(columns=[key]).apply(pd.to_numeric, errors="coerce")
        invalid += int((~np.isfinite(numbers).all(axis=1)).sum())
    checks["identity_feature_allowlist"] = set(af.columns) == {
        "user_id",
        *IDENTITY_NUM,
        *[
            "registration_period_" + x
            for x in metadata["preprocessing"]["identity"]["categories"][
                "registration_period"
            ]
        ],
    }
    checks["behavioral_feature_allowlist"] = set(bf.columns) == {
        "session_id",
        *BEHAVIOR_NUM,
    }
    split_labels = al.merge(
        s[s.dataset == "identity"], left_on="user_id", right_on="record_id"
    )
    checks["rings_disjoint"] = bool(
        (
            split_labels[split_labels.fraud_label == 1]
            .groupby("group_id")
            .split.nunique()
            <= 1
        ).all()
    )
    ys = bl.merge(
        s[s.dataset == "behavioral"], left_on="session_id", right_on="record_id"
    )
    checks["normal_only_training"] = bool(
        (ys[ys.split == "train"].session_label == 0).all()
    )
    checks["mixed_evaluation"] = all(
        set(ys[ys.split == part].session_label) == {0, 1}
        for part in ("validation", "test")
    )
    checks["sizes_and_labels"] = (
        len(a) == metadata["config"]["accounts"]
        and len(b) == metadata["config"]["sessions"]
        and int(al.fraud_label.sum())
        == round(len(a) * metadata["config"]["fraud_percent"] / 100)
        and int(bl.session_label.sum())
        == round(len(b) * metadata["config"]["suspicious_percent"] / 100)
    )
    kinds = dict(zip(n.node_id, n.node_type))
    checks["graph_endpoints"] = bool(
        (e.source.map(kinds) == "user").all()
        and (e.target.map(kinds).map(RELATIONS) == e.relation).all()
    )
    checks["typed_indices"] = all(
        sorted(g.node_index) == list(range(len(g))) for _, g in n.groupby("node_type")
    )
    checks["graph_observation_times"] = bool(
        e.observed_at.eq(
            e.source.map(dict(zip("user:" + a.user_id, a.registered_at)))
        ).all()
    )
    expected = set()
    for r in a.itertuples():
        for kind, value in (
            ("device", r.device_id),
            ("ip", r.ip_address),
            ("token", r.identity_token),
            ("phone", r.phone_id),
            ("email", r.email),
            ("device", r.previous_device),
            ("phone", r.previous_phone),
        ):
            if value:
                expected.add(("user:" + r.user_id, kind + ":" + value))
    checks["graph_matches_observations"] = expected == set(
        zip(e.source, e.target)
    ) and set(n.node_id) == set(e.source) | set(e.target)
    g = nx.from_pandas_edgelist(e, "source", "target")
    sizes = [len(c) for c in nx.connected_components(g)]
    summary = dict(
        accounts=len(a),
        genuine=int((al.fraud_label == 0).sum()),
        fraudulent=int((al.fraud_label == 1).sum()),
        nodes=len(n),
        edges=len(e),
        sessions=len(b),
        normal=int((bl.session_label == 0).sum()),
        suspicious=int((bl.session_label == 1).sum()),
    )
    report = dict(
        generated_at=metadata["generated_at"],
        missing_values=missing,
        invalid_records=invalid,
        duplicate_records=duplicates,
        checks=checks,
        components=len(sizes),
        largest_component=max(sizes, default=0),
        splits=s.groupby(["dataset", "split"])
        .size()
        .unstack(fill_value=0)
        .to_dict("index"),
        class_distribution=summary,
        passed=not (missing or duplicates or invalid) and all(checks.values()),
    )
    return summary, report
