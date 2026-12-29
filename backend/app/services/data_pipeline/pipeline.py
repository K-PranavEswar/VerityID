from datetime import datetime, timezone
from shutil import copytree
from threading import Thread
from uuid import uuid4
import numpy as np
import pandas as pd
from filelock import FileLock, Timeout
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .storage import FILES, PARTITIONS, root, active, read, read_json, write_json
from .identity_generator import identities
from .behavioral_generator import sessions
from .preprocessing import prepare
from .dataset_splitter import chronological_parts
from .graph_builder import build
from .dataset_validator import validate


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    accounts: int = Field(10000, ge=100, le=50000)
    sessions: int = Field(20000, ge=100, le=100000)
    fraud_percent: float = Field(10, gt=0, le=50)
    suspicious_percent: float = Field(10, gt=0, le=25)
    seed: int = Field(42, ge=0, le=2**32 - 1)

    @model_validator(mode="after")
    def class_sizes(self):
        if (
            round(self.sessions * self.suspicious_percent / 100) < 2
            or round(self.accounts * self.fraud_percent / 100) < 3
        ):
            raise ValueError(
                "Choose at least two suspicious sessions and three fraudulent accounts"
            )
        return self


class Conflict(ValueError):
    pass


def mark(state, stage, progress):
    write_json(
        root() / "status.json", dict(state=state, stage=stage, progress=progress)
    )


def status():
    path = root() / "status.json"
    result = (
        read_json(path)
        if path.exists()
        else dict(state="idle", stage="Ready", progress=0)
    )
    if result["state"] == "running":
        try:
            with FileLock(root() / "writer.lock", timeout=0):
                result = read_json(path)
                if result["state"] == "running":
                    result = dict(
                        state="failed",
                        stage="Previous job was interrupted. Retry the operation.",
                        progress=0,
                    )
        except Timeout:
            pass
    selected = active()
    return result | {"version": selected.name if selected else None}


def plot(path, b):
    from matplotlib.figure import Figure

    fig = Figure(figsize=(9, 3), layout="constrained")
    for ax, key, unit in zip(
        fig.subplots(1, 3),
        ["typing_speed", "key_press_duration", "mouse_speed"],
        ["presses/min", "ms", "px/s"],
    ):
        ax.hist(b[key], bins=24, color="#556159")
        ax.set_xlabel(key.replace("_", " ") + " (" + unit + ")")
        ax.set_ylabel("Sessions")
    fig.savefig(path / FILES["distributions"], dpi=120)


def run(action, config, current):
    generating = action == "generate"
    version = uuid4().hex
    path = root() / "versions" / version
    if action == "validate":
        path = current
    elif generating:
        for sub in ("raw", "processed", "graphs", "splits", "reports"):
            (path / sub).mkdir(parents=True, exist_ok=True)
    else:
        copytree(current, path)

    def save(key, df):
        df.to_csv(path / FILES[key], index=False)

    if generating:
        mark("running", "Generating fictional identities", 10)
        a, al = identities(config)
        mark("running", "Simulating login sessions", 28)
        b, bl = sessions(config, a)
        for key, df in [
            ("identity", a),
            ("behavioral", b),
            ("identity_labels", al),
            ("behavioral_labels", bl),
        ]:
            save(key, df)
        splits = pd.concat(
            [
                pd.DataFrame(
                    dict(
                        dataset=kind, record_id=ids, split=chronological_parts(len(ids))
                    )
                )
                for kind, ids in [("identity", a.user_id), ("behavioral", b.session_id)]
            ],
            ignore_index=True,
        )
        save("splits", splits)
        metadata = dict(
            schema_version=1,
            generated_at=datetime.now(timezone.utc).isoformat(),
            config=config.model_dump(),
            synthetic=True,
        )
    else:
        metadata = read_json(path / FILES["metadata"])
        a, b = read(path, "identity"), read(path, "behavioral")
    if generating or action == "preprocess":
        mark(
            "running",
            "Computing time-aware features and fitting training transforms",
            48,
        )
        af, bf, metadata["preprocessing"], context = prepare(a, b)
        a = a.set_index("user_id")
        context = context.set_index("user_id")
        a["associated_accounts"] = context.associated_accounts
        a["associated_devices"] = context.connected_devices
        a = a.reset_index()
        save("identity", a)
        save("identity_features", af)
        save("behavioral_features", bf)
    if generating or action == "graph":
        mark("running", "Indexing typed nodes and relationships", 65)
        nodes, edges = build(a)
        save("nodes", nodes)
        save("edges", edges)
    mark("running", "Checking exported files, split boundaries and graph integrity", 80)
    frames = {k: read(path, k) for k, v in FILES.items() if v.endswith(".csv")}
    summary, report = validate(frames, metadata)
    for name, relative in PARTITIONS.items():
        kind, part = name.split("_")
        key = "user_id" if kind == "identity" else "session_id"
        manifest = frames["splits"]
        ids = manifest.loc[
            (manifest.dataset == kind) & (manifest.split == part), "record_id"
        ]
        matrix = frames[kind + "_features"]
        subset = matrix[matrix[key].isin(ids)].reset_index(drop=True)
        target = path / relative
        if action in ("generate", "preprocess"):
            subset.to_csv(target, index=False, float_format="%.17g")
        valid = target.is_file()
        if valid:
            loaded = pd.read_csv(target)
            valid = list(loaded.columns) == list(subset.columns) and loaded[key].equals(
                subset[key]
            )
            if valid:
                valid = bool(
                    np.allclose(
                        loaded.drop(columns=key),
                        subset.drop(columns=key),
                        rtol=1e-12,
                        atol=1e-12,
                    )
                )
        report["checks"][name + "_export"] = valid
        report["passed"] = report["passed"] and valid
    write_json(path / FILES["quality"], report)
    if not report["passed"]:
        raise ValueError(
            "Dataset quality checks failed: "
            + ", ".join(k for k, v in report["checks"].items() if not v)
            + f" (missing {report['missing_values']}, invalid {report['invalid_records']}, duplicates {report['duplicate_records']})"
        )
    if action != "validate":
        if generating:
            plot(path, b)
        write_json(path / FILES["metadata"], metadata)
        write_json(path / FILES["summary"], summary)
        write_json(root() / "current.json", {"version": version})
    return summary


def submit(action, config=None, replace_version=None, background=False):
    root().mkdir(parents=True, exist_ok=True)
    lock = FileLock(root() / "writer.lock", thread_local=False)
    try:
        lock.acquire(timeout=0)
    except Timeout:
        raise Conflict("Another dataset operation is already running")
    try:
        current = active()
        if action == "generate" and current and current.name != replace_version:
            raise Conflict("Confirm replacement of the current dataset")
        if action != "generate" and not current:
            raise Conflict("Generate a dataset first")
        mark("running", "Starting " + action, 2)
    except BaseException:
        lock.release()
        raise

    def job():
        try:
            summary = run(action, config, current)
            mark("complete", action.capitalize() + " completed", 100)
            return summary
        except Exception as exc:
            mark("failed", str(exc), 0)
            if not background:
                raise
        finally:
            lock.release()

    if background:
        Thread(target=job, daemon=True, name="verity-data-pipeline").start()
        return {"state": "accepted"}
    return job()
