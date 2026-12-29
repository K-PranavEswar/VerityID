import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.impute import SimpleImputer
from .dataset_splitter import chronological_parts
from .feature_engineering import (
    identity_features,
    behavior_features,
    IDENTITY_NUM,
    BEHAVIOR_NUM,
)


def transform(frame, key, numeric, category=None):
    train = chronological_parts(len(frame)) == "train"
    values = frame[numeric].apply(pd.to_numeric, errors="raise")
    if np.isinf(values.to_numpy()).any():
        raise ValueError("Infinite feature value")
    imputer = SimpleImputer(strategy="median", keep_empty_features=True).fit(
        values[train]
    )
    filled = imputer.transform(values)
    scaler = StandardScaler().fit(filled[train])
    result = pd.DataFrame(scaler.transform(filled), columns=numeric)
    metadata = dict(
        numeric=numeric,
        medians=imputer.statistics_.tolist(),
        mean=scaler.mean_.tolist(),
        scale=scaler.scale_.tolist(),
        fit_rows=int(train.sum()),
        fit_split="train",
    )
    if category:
        items = frame[[category]].fillna("unknown")
        enc = OneHotEncoder(handle_unknown="ignore", sparse_output=False).fit(
            items[train]
        )
        result[enc.get_feature_names_out([category])] = enc.transform(items)
        metadata["categories"] = {category: enc.categories_[0].tolist()}
    result.insert(0, key, frame[key].to_numpy())
    return result, metadata


def prepare(accounts, sessions):
    identity = identity_features(accounts)
    personality = behavior_features(sessions)
    a, am = transform(identity, "user_id", IDENTITY_NUM, "registration_period")
    b, bm = transform(personality, "session_id", BEHAVIOR_NUM)
    return a, b, {"identity": am, "behavioral": bm}, identity
