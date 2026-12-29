import networkx as nx
import pandas as pd

RELATIONS = {
    "device": "uses_device",
    "ip": "connects_through",
    "phone": "owns_phone",
    "token": "submits_identity",
    "email": "registers_with",
}


def build(accounts):
    graph = nx.Graph()
    for r in accounts.itertuples():
        source = "user:" + r.user_id
        graph.add_node(source, node_type="user", value=r.user_id)
        for kind, value in [
            ("device", r.device_id),
            ("ip", r.ip_address),
            ("phone", r.phone_id),
            ("token", r.identity_token),
            ("email", r.email),
            ("device", r.previous_device),
            ("phone", r.previous_phone),
        ]:
            if not value:
                continue
            target = kind + ":" + value
            graph.add_node(target, node_type=kind, value=value)
            graph.add_edge(
                source, target, relation=RELATIONS[kind], observed_at=r.registered_at
            )
    nodes = pd.DataFrame(
        [dict(node_id=k, **v) for k, v in sorted(graph.nodes(data=True))]
    )
    nodes["node_index"] = nodes.groupby("node_type").cumcount()
    edges = pd.DataFrame(
        [
            dict(
                source=a if a.startswith("user:") else b,
                target=b if a.startswith("user:") else a,
                **v,
            )
            for a, b, v in graph.edges(data=True)
        ]
    )
    return nodes, edges
