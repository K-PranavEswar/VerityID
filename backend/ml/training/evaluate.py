import numpy as np
import torch
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    roc_curve,
    precision_recall_curve,
)
from matplotlib.figure import Figure


def metrics(y, p, threshold):
    pred = p >= threshold
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return dict(
        accuracy=float(accuracy_score(y, pred)),
        precision=float(precision_score(y, pred, zero_division=0)),
        recall=float(recall_score(y, pred, zero_division=0)),
        f1_score=float(f1_score(y, pred, zero_division=0)),
        roc_auc=float(roc_auc_score(y, p)),
        pr_auc=float(average_precision_score(y, p)),
        false_positive_rate=float(fp / max(tn + fp, 1)),
        false_negative_rate=float(fn / max(fn + tp, 1)),
        confusion_matrix=[[int(tn), int(fp)], [int(fn), int(tp)]],
        accounts=len(y),
        threshold=float(threshold),
    )


def thresholds(y, p, max_fpr):
    candidates = np.unique(np.r_[0.0, p, 1.0])
    valid = [
        (t, metrics(y, p, t)) for t in candidates if np.mean(p[y == 0] >= t) <= max_fpr
    ]
    high = (
        max(valid, key=lambda x: (x[1]["recall"], x[1]["precision"], x[0]))[0]
        if valid
        else 1.0
    )
    medium = min(0.3, high / 2)
    return dict(
        medium=float(medium * 100),
        high=float(high * 100),
        binary=float(high),
        max_fpr=max_fpr,
        selection="Maximum validation recall within configured FPR budget",
        validation=metrics(y, p, high),
    )


def predict(model, loader, device="cpu"):
    model.eval()
    values = []
    with torch.no_grad():
        for batch in loader:
            values.extend(model(batch.to(device)).softmax(-1)[:, 1].cpu().tolist())
    return np.array(values)


def plots(path, history, y, p, report):
    fig = Figure(figsize=(7, 4), layout="constrained")
    ax = fig.subplots()
    ax.plot([v["train_loss"] for v in history], label="Training")
    ax.plot([v["validation_loss"] for v in history], label="Validation")
    ax.set(xlabel="Epoch", ylabel="Weighted cross-entropy")
    ax.legend()
    fig.savefig(path / "training_curves.png")
    for name, xy in [
        ("roc_curve", roc_curve(y, p)[:2]),
        ("precision_recall_curve", precision_recall_curve(y, p)[:2][::-1]),
    ]:
        fig = Figure(figsize=(5, 4), layout="constrained")
        ax = fig.subplots()
        ax.plot(*xy, color="#536759")
        ax.set(
            xlabel="False positive rate" if name == "roc_curve" else "Recall",
            ylabel="True positive rate" if name == "roc_curve" else "Precision",
        )
        fig.savefig(path / (name + ".png"))
    fig = Figure(figsize=(4, 4), layout="constrained")
    ax = fig.subplots()
    m = report["confusion_matrix"]
    ax.imshow(m, cmap="Greys")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(m[i][j]), ha="center", color="red")
    ax.set(
        xlabel="Predicted class", ylabel="Actual class", xticks=[0, 1], yticks=[0, 1]
    )
    fig.savefig(path / "confusion_matrix.png")
