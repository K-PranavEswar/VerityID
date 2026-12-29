import os
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field
from app.config import BACKEND


def artifacts():
    return Path(os.getenv("VERITY_ML_DIR", BACKEND / "ml" / "artifacts"))


class TrainingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    hidden: int = Field(64, ge=8, le=128)
    dropout: float = Field(0.3, ge=0, le=0.7)
    learning_rate: float = Field(0.001, gt=0, le=0.1)
    epochs: int = Field(100, ge=1, le=200)
    patience: int = Field(15, ge=1, le=40)
    seed: int = Field(42, ge=0, le=2**31 - 1)
    batch_size: int = Field(128, ge=16, le=512)
    neighbors: int = Field(24, ge=1, le=64)
    max_fpr: float = Field(0.05, gt=0, le=0.2)
    device: str = Field("cpu", pattern="^(cpu|cuda)$")
