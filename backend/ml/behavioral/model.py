import os
from pathlib import Path
from functools import lru_cache
import joblib
import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing import Literal
from app.config import BACKEND
from app.services.data_pipeline.storage import read_json
from .features import vector, COLUMNS


def root():
    return Path(
        os.getenv("VERITY_BEHAVIOR_ML_DIR", BACKEND / "ml" / "behavioral_artifacts")
    )


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    n_estimators: int = Field(200, ge=20, le=1000)
    max_samples: Literal["auto"] | int = Field("auto")
    contamination: Literal["auto"] | float = "auto"
    random_state: int = Field(42, ge=0, le=2**31 - 1)
    n_jobs: int = Field(-1, ge=-1, le=16)
    min_samples: int = Field(3, ge=3, le=20)
    high_fpr: float = Field(0.02, gt=0, le=0.1)
    medium_fpr: float = Field(0.1, gt=0, le=0.2)

    @model_validator(mode="after")
    def check(self):
        if self.max_samples != "auto" and self.max_samples < 2:
            raise ValueError("max_samples must be auto or at least 2")
        if self.contamination != "auto" and not 0 < self.contamination <= 0.5:
            raise ValueError("contamination must be auto or within (0, 0.5]")
        if self.n_jobs == 0 or self.high_fpr >= self.medium_fpr:
            raise ValueError("Use nonzero jobs and high_fpr below medium_fpr")
        return self


def risk(anomaly, calibration):
    z = (np.asarray(anomaly) - calibration["center"]) / calibration[
        "scale"
    ] - 1.38629436112
    return 100 / (1 + np.exp(-np.clip(z, -40, 40)))


@lru_cache(maxsize=2)
def load(version):
    path = root() / version
    return (
        joblib.load(path / "isolation_forest.joblib"),
        joblib.load(path / "behavioral_preprocessing.joblib"),
        read_json(path / "behavioral_risk_thresholds.json"),
    )


def infer(version, profile, sample, context):
    model, prep, rules = load(version)
    inputs = vector(profile, sample, context)
    anomaly = float(-model.score_samples(prep.transform(inputs.reshape(1, -1)))[0])
    score = float(risk(anomaly, rules))
    level = (
        "High"
        if score >= rules["high"]
        else "Medium"
        if score >= rules["medium"]
        else "Low"
    )
    return dict(
        model_version=version,
        anomaly_score=anomaly,
        risk_score=score,
        risk_level=level,
        observed_indicators={
            "deviations": dict(
                zip(
                    COLUMNS,
                    inputs.tolist(),
                )
            ),
            "context": context,
            "measurements": sample,
        },
        prediction_status="Scored",
    )
