from functools import lru_cache
import numpy as np
import pandas as pd
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from ..security import admin
from ..services.data_pipeline import pipeline
from ..services.data_pipeline.storage import EXPORTS, FILES, active, read, read_json
from ..services.data_pipeline.graph_builder import RELATIONS

router = APIRouter(
    prefix="/api/datasets", tags=["AI Data Lab"], dependencies=[Depends(admin)]
)


class Generation(pipeline.Config):
    replace_version: str | None = None


def selected():
    path = active()
    if path is None:
        raise HTTPException(404, "Generate a synthetic dataset first")
    return path


def job(action, config=None, version=None):
    try:
        return pipeline.submit(action, config, version, background=True)
    except pipeline.Conflict as exc:
        raise HTTPException(409, str(exc))


@router.post("/generate", status_code=202)
def generate(body: Generation):
    return job(
        "generate",
        pipeline.Config(**body.model_dump(exclude={"replace_version"})),
        body.replace_version,
    )


@router.post("/preprocess", status_code=202)
def preprocess():
    return job("preprocess")


@router.post("/build-graph", status_code=202)
def build_graph():
    return job("graph")


@router.post("/validate", status_code=202)
def validate():
    return job("validate")


@router.get("/status")
def status():
    return pipeline.status()


@router.get("/summary")
def summary(path=Depends(selected)):
    return read_json(path / FILES["summary"]) | {
        "version": path.name,
        "generated_at": read_json(path / FILES["metadata"])["generated_at"],
    }


@router.get("/quality-report")
def quality(path=Depends(selected)):
    return read_json(path / FILES["quality"])


@lru_cache(maxsize=4)
def joined(path, kind):
    df = read(path, kind)
    key = "user_id" if kind == "identity" else "session_id"
    df = df.merge(read(path, kind + "_labels"), on=key, validate="one_to_one")
    if kind == "identity":
        df["shared_identity"] = df.identity_token.duplicated(keep=False)
    return df


def search(df, query, cols):
    if not query:
        return df
    matches = pd.Series(False, index=df.index)
    for k in cols:
        matches |= df[k].str.contains(query, regex=False, case=False)
    return df[matches]


def page_data(df, page, size):
    return dict(
        total=len(df),
        page=page,
        page_size=size,
        records=df.iloc[(page - 1) * size : page * size].to_dict("records"),
    )


Page = Query(1, ge=1)
Size = Query(25, ge=1, le=100)
Label = Query(None, ge=0, le=1)


@router.get("/identity")
def identity(
    page: int = Page,
    page_size: int = Size,
    q: str = Query("", max_length=120),
    label: int | None = Label,
    scenario: str = "",
    device: str = "",
    shared_identity: bool = False,
    path=Depends(selected),
):
    df = joined(path, "identity")
    scenarios = sorted(df.scenario.unique())
    if label is not None:
        df = df[df.fraud_label == label]
    if scenario:
        df = df[df.scenario == scenario]
    if device:
        df = df[(df.device_id == device) | (df.previous_device == device)]
    if shared_identity:
        df = df[df.shared_identity]
    df = search(
        df,
        q,
        ["user_id", "full_name", "email", "phone_id", "identity_number", "device_id"],
    )
    return page_data(df, page, page_size) | {"scenarios": scenarios}


@router.get("/behavioral")
def behavioral(
    page: int = Page,
    page_size: int = Size,
    q: str = Query("", max_length=120),
    label: int | None = Label,
    path=Depends(selected),
):
    df = joined(path, "behavioral")
    if label is not None:
        df = df[df.session_label == label]
    return page_data(search(df, q, ["user_id", "session_id"]), page, page_size)


@router.get("/behavioral-profile")
def profile(user_id: str = "", path=Depends(selected)):
    df = joined(path, "behavioral")
    if user_id:
        df = df[df.user_id == user_id]
    if df.empty:
        raise HTTPException(404, "No simulated sessions for this user")
    hist = {}
    for k in ("typing_speed", "key_press_duration", "mouse_speed"):
        counts, bins = np.histogram(df[k], bins=12)
        hist[k] = [
            {"range": f"{l:.0f}–{r:.0f}", "sessions": int(count)}
            for l, r, count in zip(bins[:-1], bins[1:], counts)
        ]
    return dict(
        histograms=hist,
        normal=int((df.session_label == 0).sum()),
        suspicious=int(df.session_label.sum()),
        mean_mouse_speed=round(float(df.mouse_speed.mean()), 2),
        mean_mouse_distance=round(float(df.mouse_distance.mean()), 2),
        sessions=len(df),
        user_id=user_id,
    )


@lru_cache(maxsize=2)
def graph_data(path):
    return read(path, "nodes").set_index("node_id"), read(path, "edges")


def neighborhood(path, center, relation, offset, limit):
    nodes, edges = graph_data(path)
    if center not in nodes.index:
        raise HTTPException(404, "Graph node was not found")
    if relation and relation not in RELATIONS.values():
        raise HTTPException(422, "Unknown relationship")
    edges = edges[(edges.source == center) | (edges.target == center)]
    if relation:
        edges = edges[edges.relation == relation]
    subset = edges.iloc[offset : offset + limit]
    keys = sorted({center, *subset.source, *subset.target})
    return dict(
        center=center,
        total=len(edges),
        offset=offset,
        nodes=nodes.loc[keys].reset_index().to_dict("records"),
        edges=subset.to_dict("records"),
    )


@router.get("/graph")
def graph(
    node: str = "",
    relation: str = "",
    offset: int = Query(0, ge=0),
    limit: int = Query(24, ge=1, le=80),
    path=Depends(selected),
):
    center = node or "user:" + joined(path, "identity").user_id.iloc[0]
    return neighborhood(path, center, relation, offset, limit)


@router.get("/graph/{user_id}")
def account_graph(user_id: str, relation: str = "", path=Depends(selected)):
    result = neighborhood(path, "user:" + user_id.upper(), relation, 0, 24)
    user = joined(path, "identity")
    result["simulated_label"] = int(
        user.loc[user.user_id == user_id.upper(), "fraud_label"].iloc[0]
    )
    return result


@router.get("/export/{dataset_type}")
def export(dataset_type: str, path=Depends(selected)):
    if dataset_type not in EXPORTS:
        raise HTTPException(404, "Unknown dataset file")
    file = path / EXPORTS[dataset_type]
    mime = {".csv": "text/csv", ".json": "application/json", ".png": "image/png"}[
        file.suffix
    ]
    return FileResponse(file, filename=file.name, media_type=mime)
