from functools import lru_cache
import joblib
import torch
from torch_geometric.loader import DataLoader
from ml.config import artifacts
from ml.models.graphsage import GraphSAGE
from ml.data.graph_loader import graphs
from ml.training.evaluate import predict
from app.services.data_pipeline.storage import read_json


@lru_cache(maxsize=2)
def load_model(version):
    torch.set_num_threads(2)
    path = artifacts() / version
    config = read_json(path / "model_config.json")
    model = GraphSAGE(config["hidden"], config["dropout"])
    model.load_state_dict(
        torch.load(path / "graphsage_model.pt", map_location="cpu", weights_only=True)
    )
    model.eval()
    return (
        model,
        joblib.load(path / "preprocessing.joblib"),
        read_json(path / "risk_thresholds.json"),
        config,
    )


def infer(raw, user_id, version):
    model, preprocessor, rules, config = load_model(version)
    graph = graphs(raw, preprocessor, config["neighbors"], target=user_id)
    if len(graph) != 1:
        raise ValueError("Target has insufficient observations")
    score = float(predict(model, DataLoader(graph, batch_size=1))[0] * 100)
    level = (
        "High"
        if score >= rules["high"]
        else "Medium"
        if score >= rules["medium"]
        else "Low"
    )
    return score, level
