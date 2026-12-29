import json
import os
import time
from pathlib import Path
from uuid import uuid4
import pandas as pd
from ...config import BACKEND

FILES = {
    "identity": "raw/synthetic_identity_dataset.csv",
    "identity_labels": "raw/identity_labels.csv",
    "behavioral": "raw/behavioral_dataset.csv",
    "behavioral_labels": "raw/behavioral_labels.csv",
    "identity_features": "processed/identity_features.csv",
    "behavioral_features": "processed/behavioral_features.csv",
    "nodes": "graphs/graph_nodes.csv",
    "edges": "graphs/graph_edges.csv",
    "splits": "splits/dataset_splits.csv",
    "summary": "reports/dataset_summary.json",
    "metadata": "reports/dataset_metadata.json",
    "quality": "reports/quality_report.json",
    "distributions": "reports/behavioral_distributions.png",
}

PARTITIONS = {
    f"{kind}_{part}": f"splits/{kind}_{part}.csv"
    for kind in ("identity", "behavioral")
    for part in ("train", "validation", "test")
}
EXPORTS = FILES | PARTITIONS


def root():
    return Path(os.environ.get("VERITY_DATASET_DIR", BACKEND / "datasets"))


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(uuid4().hex + ".tmp")
    temp.write_text(json.dumps(value, indent=2, allow_nan=False), encoding="utf-8")
    # A simultaneous Windows reader can briefly deny delete sharing on the target.
    for attempt in range(12):
        try:
            os.replace(temp, path)
            break
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(0.015 * (attempt + 1))


def read_json(path):
    for attempt in range(12):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(0.015 * (attempt + 1))


def active():
    pointer = root() / "current.json"
    return (
        root() / "versions" / read_json(pointer)["version"]
        if pointer.exists()
        else None
    )


def read(path, key):
    return pd.read_csv(path / FILES[key], keep_default_na=False)
