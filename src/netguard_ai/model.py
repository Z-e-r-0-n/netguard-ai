"""Training, persistence, and inference for the anomaly detector."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from .features import FEATURE_COLUMNS
from .rules import RuleBaseline


def train_detector(
    features: pd.DataFrame,
    contamination: float = 0.03,
    random_state: int = 42,
) -> dict[str, Any]:
    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be greater than 0 and no more than 0.5")
    if len(features) < 20:
        raise ValueError("At least 20 aggregated device windows are required for training.")

    training = features
    if "label" in training.columns and (training["label"] == 0).sum() >= 20:
        training = training[training["label"] == 0]
    # Isolation Forest subsamples by row position. Sort only on model inputs so
    # identifier pseudonymization or upstream group ordering cannot change the fit.
    training = training.sort_values(FEATURE_COLUMNS, kind="mergesort").reset_index(drop=True)

    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
            (
                "detector",
                IsolationForest(
                    n_estimators=250,
                    contamination=contamination,
                    max_samples="auto",
                    random_state=random_state,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(training[FEATURE_COLUMNS])
    rules = RuleBaseline().fit(training)
    return {
        "pipeline": pipeline,
        "rules": rules,
        "feature_columns": FEATURE_COLUMNS,
        "metadata": {
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "training_windows": int(len(training)),
            "contamination": contamination,
            "random_state": random_state,
        },
    }


def score_features(features: pd.DataFrame, artifact: dict[str, Any]) -> pd.DataFrame:
    pipeline = artifact["pipeline"]
    decision = pipeline.decision_function(features[artifact["feature_columns"]])
    model_alert = (pipeline.predict(features[artifact["feature_columns"]]) == -1).astype(int)
    rule_results = artifact["rules"].score(features)

    scored = pd.concat([features.reset_index(drop=True), rule_results.reset_index(drop=True)], axis=1)
    scored["model_score"] = -decision
    scored["model_alert"] = model_alert
    scored["combined_alert"] = ((scored["model_alert"] == 1) | (scored["rule_alert"] == 1)).astype(int)
    scored["severity"] = scored.apply(_severity, axis=1)
    return scored.sort_values(["combined_alert", "model_score"], ascending=[False, False]).reset_index(drop=True)


def _severity(row: pd.Series) -> str:
    if row["model_alert"] and row["rule_alert"]:
        return "high"
    if row["model_alert"] or row["rule_score"] >= 1.5:
        return "medium"
    if row["rule_alert"]:
        return "low"
    return "normal"


def save_artifact(artifact: dict[str, Any], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, destination)


def load_artifact(path: str | Path) -> dict[str, Any]:
    return joblib.load(path)
