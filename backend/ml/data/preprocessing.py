import numpy as np
from sklearn.pipeline import make_pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from app.services.data_pipeline.feature_engineering import (
    identity_features,
    IDENTITY_NUM,
)

COLUMNS = IDENTITY_NUM + ["registration_day"]


def features(raw):
    frame = identity_features(raw)
    frame["registration_day"] = (frame.registration_period == "day").astype(float)
    return frame.set_index("user_id")[COLUMNS]


def fit(values):
    if not np.isfinite(values.to_numpy()).all():
        raise ValueError("Invalid training features")
    return make_pipeline(SimpleImputer(strategy="median"), StandardScaler()).fit(values)


def apply(preprocessor, values):
    values = values.replace([np.inf, -np.inf], np.nan)
    return preprocessor.transform(values).astype(np.float32)
