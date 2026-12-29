import torch
from torch import nn
from torch_geometric.nn import HeteroConv, SAGEConv
from ml.data.graph_loader import TYPES, EDGES
from ml.data.preprocessing import COLUMNS


class GraphSAGE(nn.Module):
    def __init__(self, hidden=64, dropout=0.3):
        super().__init__()
        dims = {"user": len(COLUMNS), **{k: 2 for k in TYPES}}
        self.input = nn.ModuleDict({k: nn.Linear(v, hidden) for k, v in dims.items()})
        self.layers = nn.ModuleList(
            [
                HeteroConv(
                    {e: SAGEConv((hidden, hidden), hidden) for e in EDGES}, aggr="mean"
                )
                for _ in range(2)
            ]
        )
        self.dropout = nn.Dropout(dropout)
        self.classifier = nn.Linear(hidden, 2)

    def forward(self, data):
        x = {k: torch.relu(self.input[k](v)) for k, v in data.x_dict.items()}
        for layer in self.layers:
            x = {
                k: self.dropout(torch.relu(v))
                for k, v in layer(x, data.edge_index_dict).items()
            }
        return self.classifier(x["user"][data["user"].root])
