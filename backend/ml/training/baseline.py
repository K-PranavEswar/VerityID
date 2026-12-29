from sklearn.linear_model import LogisticRegression


def fit_baseline(x, y, seed):
    return LogisticRegression(
        class_weight="balanced", max_iter=1500, random_state=seed
    ).fit(x, y)
