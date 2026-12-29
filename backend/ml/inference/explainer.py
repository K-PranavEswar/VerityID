from ml.data.graph_loader import attributes
from ml.data.preprocessing import features
from app.security import match
import pandas as pd


def masked_node(kind, value):
    return kind + ":" + match("operational-graph:" + kind + ":" + value)[:16]


def explain(raw, user_id):
    current = raw[raw.user_id == user_id].iloc[0]
    attrs = attributes(current)
    related = []
    ordered = raw.sort_values("registered_at", ascending=False)
    ordered = pd.concat(
        [ordered[ordered.user_id == user_id], ordered[ordered.user_id != user_id]]
    )
    for r in ordered.itertuples():
        shared = [
            kind for kind, vals in attributes(r).items() if set(vals) & set(attrs[kind])
        ]
        if r.user_id != user_id and shared:
            related.append({"user_id": r.user_id, "shared_types": shared})
    counts = features(raw).loc[user_id].to_dict()
    return dict(
        observed_counts=counts,
        connected_accounts=related[:100],
        connected_total=len(related),
        note="Observed relationships describe available data. They are not model attribution.",
    )


def graph_view(raw, user_id):
    target = raw[raw.user_id == user_id].iloc[0]
    attrs = attributes(target)
    nodes = {}
    edges = []
    ordered = raw.sort_values("registered_at", ascending=False)
    ordered = pd.concat(
        [ordered[ordered.user_id == user_id], ordered[ordered.user_id != user_id]]
    )
    for r in ordered.itertuples():
        rowattrs = attributes(r)
        shared = [(k, v) for k, vals in rowattrs.items() for v in vals if v in attrs[k]]
        if not shared:
            continue
        nodes[r.user_id] = {
            "node_id": r.user_id,
            "node_type": "user",
            "value": r.user_id,
        }
        for kind, value in shared:
            ident = masked_node(kind, value)
            nodes[ident] = {
                "node_id": ident,
                "node_type": kind,
                "value": kind + " ••••" + ident[-4:],
            }
            edges.append(
                {"source": r.user_id, "target": ident, "relation": "uses_" + kind}
            )
        if len(nodes) > 300:
            break
    return dict(center=user_id, nodes=list(nodes.values()), edges=edges)
