from collections import defaultdict
import numpy as np
import torch
from torch_geometric.data import HeteroData
from app.services.data_pipeline.storage import FILES, read, read_json
from app.services.data_pipeline.dataset_validator import validate
from .preprocessing import features, apply

TYPES = ["device", "ip", "phone", "token", "email"]
RELATIONS = [("user", "uses_" + kind, kind) for kind in TYPES]
EDGES = RELATIONS + [(kind, "rev_uses_" + kind, "user") for kind in TYPES]


def load_dataset(path):
    frames = {k: read(path, k) for k, v in FILES.items() if v.endswith(".csv")}
    _, report = validate(frames, read_json(path / FILES["metadata"]))
    if not report["passed"]:
        raise ValueError("Phase 2 dataset validation failed")
    raw = frames["identity"]
    splits = frames["splits"].query("dataset=='identity'").set_index("record_id").split
    return {
        part: raw[raw.user_id.map(splits) == part]
        .sort_values("registered_at")
        .reset_index(drop=True)
        for part in ("train", "validation", "test")
    }


def attributes(r):
    values = {
        "device": [r.device_id, r.previous_device],
        "ip": [r.ip_address],
        "phone": [r.phone_id, r.previous_phone],
        "token": [r.identity_token],
        "email": [r.email],
    }
    return {k: list(dict.fromkeys(v for v in vals if v)) for k, vals in values.items()}


def graphs(raw, preprocessor, limit=24, target=None):
    raw = raw.sort_values(["registered_at", "user_id"]).reset_index(drop=True)
    frame = features(raw)
    matrix = apply(preprocessor, frame).copy()
    # Align matrices to raw records explicitly.
    feature_ids = frame.index
    lookup = dict(zip(feature_ids, range(len(feature_ids))))
    matrix = np.stack([matrix[lookup[u]] for u in raw.user_id])
    history = defaultdict(list)
    result = []
    for i, r in enumerate(raw.itertuples()):
        attrs = attributes(r)
        for kind, values in attrs.items():
            for value in values:
                history[kind, value].append(i)
        if target and r.user_id != target:
            continue
        users = {i}
        for kind, values in attrs.items():
            for value in values:
                users.update(history[kind, value][-limit:])
        users = [i] + sorted(users - {i})
        mapping = {v: j for j, v in enumerate(users)}
        data = HeteroData()
        data["user"].x = torch.tensor(matrix[users])
        data["user"].root = torch.tensor([True] + [False] * (len(users) - 1))
        for kind in TYPES:
            values = attrs[kind]
            data[kind].x = torch.tensor(
                [[np.log1p(len(history[kind, v])), 1.0] for v in values],
                dtype=torch.float32,
            ).reshape(-1, 2)
            links = [
                (mapping[j], k)
                for k, v in enumerate(values)
                for j in history[kind, v][-limit:]
                if j in mapping
            ]
            # Always include the target even with a small neighbor budget.
            edge = torch.tensor(links, dtype=torch.long).reshape(-1, 2).t().contiguous()
            data["user", "uses_" + kind, kind].edge_index = edge
            data[kind, "rev_uses_" + kind, "user"].edge_index = edge.flip(0)
        data.account_id = r.user_id
        result.append(data)
    return result


def attach_labels(items, labels):
    indexed = labels.set_index("user_id").fraud_label
    for graph in items:
        graph.y = torch.tensor([int(indexed[graph.account_id])])
    return items
